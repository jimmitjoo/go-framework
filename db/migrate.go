package db

import (
	"cmp"
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Migration defines a single schema change that [Migrator.Migrate] runs once
// in ascending name order and records in the migrations table:
//
//	var All = []db.Migration{
//		{Name: "2026_11_10_120000_create_posts_table", Run: createPostsTable},
//	}
//
//	func createPostsTable(ctx context.Context) error {
//		return schema.Create(ctx, "posts", func(table *schema.Blueprint) {
//			table.ID()
//			table.String("title")
//			table.Timestamps()
//		})
//	}
type Migration struct {
	// Name uniquely identifies the migration in the migrations table. Prefixing
	// names with a timestamp ensures they run in creation order.
	Name string
	// Run applies the schema changes. Its ctx is bound to a transaction that
	// also records the migration, so schema calls, queries, and model writes
	// join it and roll back together on failure. On MySQL and MariaDB, DDL
	// statements commit implicitly, so a failing migration can leave earlier
	// DDL statements applied.
	Run func(ctx context.Context) error
	// Down, when non-nil, reverts what [Migration.Run] applied, so
	// [Migrator.Rollback], [Migrator.Reset], and [Migrator.Refresh] can roll
	// the migration back. Its ctx is bound to a transaction that also removes
	// the migration's record, as Run's is to the one that adds it. On MySQL
	// and MariaDB, DDL statements commit implicitly, so a failing Down can
	// leave earlier DDL statements applied while the migration stays
	// recorded. A migration without a Down still migrates, but rolling it
	// back fails with [ErrNoDown].
	Down func(ctx context.Context) error
	// NoTransaction runs the migration on the connection pool instead of inside
	// a transaction. Use it for statements that cannot run in a transaction,
	// such as building a PostgreSQL index with [Index.Online]. Because each
	// statement commits on its own and the migration is recorded only after Run
	// returns nil, write NoTransaction migrations to be idempotent. Down runs
	// on the pool too, and its record is removed only after it returns nil.
	NoTransaction bool
}

// ErrNoDown is the error [Migrator.Rollback], [Migrator.Reset], and
// [Migrator.Refresh] return when a migration they would roll back has no
// [Migration.Down] function. They check every migration before reverting
// any, so the database is unchanged.
var ErrNoDown = errors.New("db: the migration has no Down function")

// Migrator executes pending [Migration] entries against a database connection
// pool:
//
//	ran, err := db.Migrator{DB: conn, Migrations: migrations.All}.Migrate(ctx)
type Migrator struct {
	// DB is the target database connection pool. Passing a transaction causes
	// [Migrator.Migrate], [Migrator.Fresh], [Migrator.Rollback],
	// [Migrator.Reset], and [Migrator.Refresh] to return an error.
	DB *DB
	// Migrations lists the application's migrations in any order.
	Migrations []Migration
	// Starting, when non-nil, is called with each migration's name immediately
	// before it runs.
	Starting func(name string)
	// RollingBack, when non-nil, is called with each migration's name
	// immediately before its [Migration.Down] runs.
	RollingBack func(name string)
	// Schema, when non-nil, is the schema dump that [Migrator.Migrate] and
	// [Migrator.Fresh] load into a database whose migrations table has no
	// rows, such as a new database, before they run the migrations that are
	// still pending. Loading drops the migrations table first, since the dump
	// creates it with the rows of the migrations it squashes.
	Schema *SchemaDump
	// Loading, when non-nil, is called with the path of [Migrator.Schema]
	// immediately before it loads.
	Loading func(path string)
}

// migrationsTable is the table that records which migrations have run.
const migrationsTable = "migrations"

// Migrate runs every pending migration in ascending name order and returns the
// number of migrations applied. All migrations applied in a single call share
// one batch number. If a migration fails, Migrate stops immediately while
// keeping earlier migrations applied.
//
// Migrate acquires a database lock for its duration so concurrent deployments
// do not run the same migration twice: an advisory lock on PostgreSQL, a named
// lock on MySQL and MariaDB (requiring at least two pool connections), and
// SQLite's write lock per migration.
func (m Migrator) Migrate(ctx context.Context) (int, error) {
	return m.migrate(ctx, false)
}

// Fresh drops every table and view in the database using
// [SchemaBuilder.DropAllTables], then runs every migration from scratch and
// returns the number applied. On PostgreSQL, Fresh also drops materialized
// views, foreign tables, types (enums included), domains, functions,
// procedures, aggregates, and sequences that no table owns in the schemas of
// the search path, so migrations and schema dumps can create them again. It
// leaves extensions and their objects.
func (m Migrator) Fresh(ctx context.Context) (int, error) {
	return m.migrate(ctx, true)
}

// migrate runs the pending migrations under the migration lock, after
// dropping everything when fresh is set.
func (m Migrator) migrate(ctx context.Context, fresh bool) (int, error) {
	m.DB = m.DB.Writer()
	unlock, err := m.lock(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()

	if fresh {
		if m.DB.dialect == Postgres {
			if err := m.DB.Schema().dropPostgresAll(ctx); err != nil {
				return 0, err
			}
		} else if err := m.DB.Schema().DropAllTables(ctx); err != nil {
			return 0, err
		}
	}

	return m.pending(ctx)
}

// pending runs the pending migrations. The caller holds the migration lock.
func (m Migrator) pending(ctx context.Context) (int, error) {
	if err := m.createTable(ctx); err != nil {
		return 0, err
	}
	ran, err := m.ran(ctx)
	if err != nil {
		return 0, err
	}
	if len(ran) == 0 && m.Schema != nil {
		if m.Loading != nil {
			m.Loading(m.Schema.Path)
		}
		if ran, err = m.loadSchema(ctx); err != nil {
			return 0, fmt.Errorf("loading the schema dump `%s` failed: %w", m.Schema.Path, err)
		}
	}

	batch := 1
	for _, record := range ran {
		batch = max(batch, record.Batch+1)
	}

	count := 0
	for _, migration := range m.sorted() {
		if _, done := ran[migration.Name]; done {
			continue
		}
		if m.Starting != nil {
			m.Starting(migration.Name)
		}

		switch err := m.run(ctx, migration, batch); {
		case errors.Is(err, errRanElsewhere):
		case err != nil:
			return count, fmt.Errorf("migration `%s` failed: %w", migration.Name, err)
		default:
			count++
		}
	}

	return count, nil
}

// loadSchema loads the schema dump in place of the migrations table, and
// returns the migrations it records.
func (m Migrator) loadSchema(ctx context.Context) (map[string]migrationRecord, error) {
	if err := m.DB.Schema().DropIfExists(ctx, migrationsTable); err != nil {
		return nil, err
	}
	if err := m.DB.loadSchema(ctx, *m.Schema); err != nil {
		return nil, err
	}
	// A dump without migration data may have no migrations table.
	if err := m.createTable(ctx); err != nil {
		return nil, err
	}

	return m.ran(ctx)
}

// errRanElsewhere is a migration that another process ran while this one
// waited for SQLite's write lock.
var errRanElsewhere = errors.New("db: the migration ran in another process")

// run runs one migration and records it with the batch number.
func (m Migrator) run(ctx context.Context, migration Migration, batch int) error {
	record := func(conn *DB) error {
		return Table(migrationsTable).On(conn).Insert(ctx, Values{"migration": migration.Name, "batch": batch})
	}

	if migration.NoTransaction {
		if err := migration.Run(m.DB.Context(ctx)); err != nil {
			return err
		}

		return record(m.DB)
	}

	return m.transaction()(ctx, func(tx *DB) error {
		// On SQLite, the transaction's write lock is what keeps two
		// processes from running one migration, so the record is read again
		// under it.
		if done, err := Table(migrationsTable).On(tx).Where("migration", "=", migration.Name).Exists(ctx); err != nil || done {
			return cmp.Or(err, errRanElsewhere)
		}
		if err := migration.Run(tx.Context(ctx)); err != nil {
			return err
		}

		return record(tx)
	})
}

// Rollback reverts migrations by calling their [Migration.Down] functions,
// newest first, and returns the number reverted. With steps of 0 it reverts
// the last batch: every migration that the most recent [Migrator.Migrate]
// ran. With steps above 0 it reverts that many of the most recent
// migrations, whichever batches they ran in.
//
// Before reverting anything, Rollback checks that each of those migrations
// is registered and has a Down, and returns an error wrapping [ErrNoDown]
// for one that has none. If a Down fails, Rollback stops immediately while
// keeping the later migrations reverted. It holds the same lock as
// [Migrator.Migrate]. Negative steps return an error.
func (m Migrator) Rollback(ctx context.Context, steps int) (int, error) {
	if steps < 0 {
		return 0, fmt.Errorf("db: Rollback takes zero or more steps, not %d", steps)
	}
	unlock, err := m.lockWriter(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()

	return m.rollback(ctx, steps)
}

// Reset reverts every migration the database has run, newest first, as
// [Migrator.Rollback] reverts the last batch, and returns the number
// reverted.
func (m Migrator) Reset(ctx context.Context) (int, error) {
	unlock, err := m.lockWriter(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()

	return m.rollback(ctx, everyMigration)
}

// Refresh reverts every migration, as [Migrator.Reset] does, then runs them
// all again in one batch, as [Migrator.Migrate] does. With steps above 0 it
// reverts and runs again only that many of the most recent migrations. It
// returns the number reverted and the number that ran, which includes
// migrations that were pending before the call. Negative steps return an
// error.
//
// Refresh never loads [Migrator.Schema], because the migrations it reverts
// rebuild what they dropped. To rebuild a database from its schema dump, use
// [Migrator.Fresh].
func (m Migrator) Refresh(ctx context.Context, steps int) (reverted, ran int, err error) {
	if steps < 0 {
		return 0, 0, fmt.Errorf("db: Refresh takes zero or more steps, not %d", steps)
	}
	unlock, err := m.lockWriter(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer unlock()

	if steps == 0 {
		steps = everyMigration
	}
	if reverted, err = m.rollback(ctx, steps); err != nil {
		return reverted, 0, err
	}
	m.Schema = nil
	ran, err = m.pending(ctx)

	return reverted, ran, err
}

// everyMigration is the number of steps that rolls back every migration.
const everyMigration = -1

// lockWriter points the migrator at the writer and takes the migration lock.
func (m *Migrator) lockWriter(ctx context.Context) (unlock func(), err error) {
	m.DB = m.DB.Writer()

	return m.lock(ctx)
}

// rollback reverts the last batch when steps is 0, that many of the most
// recent migrations when it's above 0, and every migration when it's
// everyMigration. The caller holds the migration lock.
func (m Migrator) rollback(ctx context.Context, steps int) (int, error) {
	exists, err := m.DB.Schema().HasTable(ctx, migrationsTable)
	if err != nil || !exists {
		return 0, err
	}
	records, err := Table(migrationsTable).On(m.DB).OrderByDesc("batch").OrderByDesc("migration").Get[migrationRecord](ctx)
	if err != nil {
		return 0, err
	}
	switch {
	case steps > 0:
		records = records[:min(steps, len(records))]
	case steps == 0 && len(records) > 0:
		last := records[0].Batch
		records = slices.DeleteFunc(records, func(record migrationRecord) bool { return record.Batch != last })
	}

	registered := make(map[string]Migration, len(m.Migrations))
	for _, migration := range m.Migrations {
		registered[migration.Name] = migration
	}
	migrations := make([]Migration, len(records))
	for i, record := range records {
		migration, ok := registered[record.Migration]
		switch {
		case !ok:
			return 0, fmt.Errorf("db: the migration `%s` has run but isn't registered, so it can't be rolled back", record.Migration)
		case migration.Down == nil:
			return 0, fmt.Errorf("db: migration `%s` can't be rolled back: %w", record.Migration, ErrNoDown)
		}
		migrations[i] = migration
	}

	count := 0
	for _, migration := range migrations {
		if m.RollingBack != nil {
			m.RollingBack(migration.Name)
		}

		switch err := m.revert(ctx, migration); {
		case errors.Is(err, errRanElsewhere):
		case err != nil:
			return count, fmt.Errorf("rolling back migration `%s` failed: %w", migration.Name, err)
		default:
			count++
		}
	}

	return count, nil
}

// revert runs one migration's Down and removes its record.
func (m Migrator) revert(ctx context.Context, migration Migration) error {
	record := func(conn *DB) *Query {
		return Table(migrationsTable).On(conn).Where("migration", "=", migration.Name)
	}

	if migration.NoTransaction {
		if err := migration.Down(m.DB.Context(ctx)); err != nil {
			return err
		}
		_, err := record(m.DB).Delete(ctx)

		return err
	}

	return m.transaction()(ctx, func(tx *DB) error {
		// As in run, SQLite's write lock is what keeps two processes from
		// reverting one migration.
		if recorded, err := record(tx).Exists(ctx); err != nil || !recorded {
			return cmp.Or(err, errRanElsewhere)
		}
		if err := migration.Down(tx.Context(ctx)); err != nil {
			return err
		}
		_, err := record(tx).Delete(ctx)

		return err
	})
}

// transaction returns the function that runs a migration's transaction.
func (m Migrator) transaction() func(ctx context.Context, fn func(tx *DB) error) error {
	if m.DB.dialect != SQLite {
		return m.DB.transaction
	}

	// SQLite's guide to schema changes turns foreign key checks off, so
	// rebuilding a table doesn't delete the rows that refer to it. The
	// checks run once, before the commit.
	return func(ctx context.Context, fn func(tx *DB) error) error {
		return m.DB.sqliteWithoutForeignKeys(ctx, true, fn)
	}
}

// createTable creates the migrations table, with Laravel's columns, when
// it doesn't exist.
func (m Migrator) createTable(ctx context.Context) error {
	return m.DB.transaction(ctx, func(tx *DB) error {
		exists, err := tx.Schema().HasTable(ctx, migrationsTable)
		if err != nil || exists {
			return err
		}

		return tx.Schema().Create(ctx, migrationsTable, func(table *Blueprint) {
			table.Increments("id")
			table.String("migration")
			table.Integer("batch")
		})
	})
}

type migrationRecord struct {
	Migration string
	Batch     int
}

// ran returns the migrations the database has run, by name.
func (m Migrator) ran(ctx context.Context) (map[string]migrationRecord, error) {
	records, err := Table(migrationsTable).On(m.DB).OrderBy("id").Get[migrationRecord](ctx)
	if err != nil {
		return nil, err
	}

	ran := make(map[string]migrationRecord, len(records))
	for _, record := range records {
		ran[record.Migration] = record
	}

	return ran, nil
}

// sorted returns the migrations in name order.
func (m Migrator) sorted() []Migration {
	return slices.SortedFunc(slices.Values(m.Migrations), func(a, b Migration) int { return strings.Compare(a.Name, b.Name) })
}

// check reports a migration list that can't run: one without a name or a
// function, or two with one name.
func (m Migrator) check() error {
	seen := map[string]bool{}
	for _, migration := range m.Migrations {
		switch {
		case migration.Name == "":
			return errors.New("db: a migration has no name")
		case migration.Run == nil:
			return fmt.Errorf("db: the migration `%s` has no Run function", migration.Name)
		case seen[migration.Name]:
			return fmt.Errorf("db: two migrations are named `%s`", migration.Name)
		}
		seen[migration.Name] = true
	}

	return nil
}

// MigrationStatus reports whether a migration has run and whether it is still
// registered in [Migrator.Migrations].
type MigrationStatus struct {
	// Name is the migration's unique name.
	Name string
	// Batch is the batch number in which the migration ran, or 0 if it is
	// pending.
	Batch int
	// Registered reports whether the migration appears in [Migrator.Migrations].
	// It is false for migrations recorded in the database that are no longer
	// registered, such as a renamed or removed migration.
	Registered bool
}

// Status returns the status of every registered or previously recorded
// migration in ascending name order.
func (m Migrator) Status(ctx context.Context) ([]MigrationStatus, error) {
	if err := m.check(); err != nil {
		return nil, err
	}
	m.DB = m.DB.Writer()

	ran := map[string]migrationRecord{}
	exists, err := m.DB.Schema().HasTable(ctx, migrationsTable)
	if err != nil {
		return nil, err
	}
	if exists {
		if ran, err = m.ran(ctx); err != nil {
			return nil, err
		}
	}

	var statuses []MigrationStatus
	for _, migration := range m.Migrations {
		statuses = append(statuses, MigrationStatus{Name: migration.Name, Batch: ran[migration.Name].Batch, Registered: true})
		delete(ran, migration.Name)
	}
	for name, record := range ran {
		statuses = append(statuses, MigrationStatus{Name: name, Batch: record.Batch})
	}
	slices.SortFunc(statuses, func(a, b MigrationStatus) int { return strings.Compare(a.Name, b.Name) })

	return statuses, nil
}

// migrationLock is the PostgreSQL advisory lock that Migrate holds: laravel
// in ASCII.
const migrationLock = 0x6c61726176656c

// lock takes the migration lock in a transaction of its own, and returns the
// function that releases it. SQLite has no lock that outlives a transaction,
// so there each migration's transaction holds the write lock instead.
func (m Migrator) lock(ctx context.Context) (unlock func(), err error) {
	if err := m.check(); err != nil {
		return nil, err
	}
	d := m.DB
	switch {
	case d.err != nil:
		return nil, d.err
	case d.tx != nil:
		return nil, errors.New("db: migrations need a connection pool, but this DB is a transaction")
	}

	var acquire, release string
	switch d.dialect {
	case Postgres:
		// A pooler such as PgBouncer can run a session lock's unlock on
		// another server connection and leave the lock held. A transaction
		// keeps one server connection, and its lock ends with it. The
		// transaction sits idle while the migrations run, so it turns off
		// the idle-in-transaction timeout.
		acquire = fmt.Sprintf("select 1 from set_config('idle_in_transaction_session_timeout', '0', true), pg_advisory_xact_lock(%d)", migrationLock)
	case MySQL, MariaDB:
		// A named lock is server-wide, so its name includes the database.
		name := "left(concat('laravel_migrations:', database()), 64)"
		acquire, release = "select get_lock("+name+", 86400)", "select release_lock("+name+")"
	default:
		return func() {}, nil
	}
	if d.pool.Stats().MaxOpenConnections == 1 {
		return nil, errors.New("db: migrations need two or more connections, one of them to hold the migration lock: set DB_MAX_CONNECTIONS to 2 or more")
	}

	conn, err := d.pool.Conn(ctx)
	if err != nil {
		return nil, d.wrap("connect", err)
	}
	tx, err := conn.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		_ = conn.Close()

		return nil, d.wrap("begin", err)
	}

	// pg_advisory_xact_lock waits as long as it takes, and get_lock returns
	// 0 when its wait times out.
	acquired := int64(1)
	if err := tx.QueryRowContext(ctx, acquire).Scan(&acquired); err != nil || acquired != 1 {
		_ = tx.Rollback()
		_ = conn.Close()

		return nil, cmp.Or(d.wrap(acquire, err), errors.New("db: another migrate held the migration lock for a day"))
	}

	return func() {
		var err error
		if release != "" {
			_, err = tx.ExecContext(context.WithoutCancel(ctx), release)
		}
		_ = tx.Rollback()
		if err != nil {
			// The lock stays with the connection, so the pool mustn't
			// keep it.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	}, nil
}

// CreateDatabase creates the database named in cfg.URL on its server, using the
// URL's credentials to connect to an administrative database first. The user in
// cfg.URL must have permission to create databases. Because SQLite creates its
// database file automatically when opened, CreateDatabase supports only
// PostgreSQL, MySQL, and MariaDB URLs and returns an error for other schemes.
func CreateDatabase(ctx context.Context, cfg Config, drivers ...Driver) error {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return fmt.Errorf("db: the database URL isn't valid: %w", errors.Unwrap(err))
	}
	name := strings.TrimPrefix(u.Path, "/")
	if name == "" {
		return errors.New("db: the database URL doesn't name a database to create")
	}

	server := *u
	switch strings.ToLower(u.Scheme) {
	case "postgres", "postgresql":
		server.Path = "/postgres"
	case "mysql", "mariadb":
		server.Path = "/"
	default:
		return fmt.Errorf("db: Laravel creates PostgreSQL, MySQL, and MariaDB databases, not %s ones", u.Scheme)
	}

	serverConfig := cfg
	serverConfig.URL = server.String()
	serverConfig.MaxConnections = 1
	conn, err := Open(serverConfig, drivers...)
	if err != nil {
		return err
	}
	defer conn.Close()

	_, err = conn.ExecContext(ctx, "create database "+conn.dialect.quotePart(name))
	if err != nil && reachable(ctx, cfg, drivers) {
		// Another process created it first.
		return nil
	}

	return err
}

func reachable(ctx context.Context, cfg Config, drivers []Driver) bool {
	conn, err := Open(cfg, drivers...)
	if err != nil {
		return false
	}
	defer conn.Close()

	_, err = conn.ExecContext(ctx, "select 1")

	return err == nil
}
