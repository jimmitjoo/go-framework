package db_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"go.laravel.com/db"
)

func dropTable(name string) func(ctx context.Context) error {
	return func(ctx context.Context) error { return db.From(ctx).Schema().Drop(ctx, name) }
}

// reversible returns a migration that creates the table and drops it again.
func reversible(name, table string) db.Migration {
	return db.Migration{Name: name, Run: createTable(table), Down: dropTable(table)}
}

// batches returns the batch of each migration that has run, by name.
func batches(t *testing.T, migrator db.Migrator) map[string]int {
	t.Helper()

	statuses, err := migrator.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ran := map[string]int{}
	for _, status := range statuses {
		if status.Batch > 0 {
			ran[status.Name] = status.Batch
		}
	}

	return ran
}

func hasTables(t *testing.T, conn *db.DB, want map[string]bool) {
	t.Helper()

	for table, want := range want {
		if has, err := conn.Schema().HasTable(t.Context(), table); err != nil || has != want {
			t.Errorf("HasTable(%s) = %t (%v), want %t", table, has, err, want)
		}
	}
}

func TestRollbackRevertsTheLastBatchNewestFirst(t *testing.T) {
	eachIsolatedDatabase(t, func(t *testing.T, conn *db.DB, _ string) {
		ctx := conn.Context(t.Context())
		var rolledBack []string
		migrator := db.Migrator{
			DB:          conn,
			Migrations:  []db.Migration{reversible("2026_11_10_120000_create_users_table", "users")},
			RollingBack: func(name string) { rolledBack = append(rolledBack, name) },
		}

		// Nothing has run, and there's no migrations table to read.
		if reverted, err := migrator.Rollback(ctx, 0); err != nil || reverted != 0 {
			t.Fatalf("Rollback on a new database reverted %d (%v), want 0", reverted, err)
		}

		if _, err := migrator.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		// The comments migration refers to posts, so its table has to go
		// first.
		migrator.Migrations = append(migrator.Migrations,
			reversible("2026_11_11_090000_create_posts_table", "posts"),
			db.Migration{
				Name: "2026_11_11_100000_create_comments_table",
				Run: func(ctx context.Context) error {
					return db.From(ctx).Schema().Create(ctx, "comments", func(table *db.Blueprint) {
						table.ID()
						table.ForeignID("post_id").Constrained()
					})
				},
				Down: dropTable("comments"),
			},
		)
		if _, err := migrator.Migrate(ctx); err != nil {
			t.Fatal(err)
		}

		if reverted, err := migrator.Rollback(ctx, 0); err != nil || reverted != 2 {
			t.Fatalf("Rollback reverted %d (%v), want 2", reverted, err)
		}
		if diff := cmp.Diff([]string{"2026_11_11_100000_create_comments_table", "2026_11_11_090000_create_posts_table"}, rolledBack); diff != "" {
			t.Errorf("rolled back differ (-want +got):\n%s", diff)
		}
		hasTables(t, conn, map[string]bool{"users": true, "posts": false, "comments": false})
		if diff := cmp.Diff(map[string]int{"2026_11_10_120000_create_users_table": 1}, batches(t, migrator)); diff != "" {
			t.Errorf("batches differ (-want +got):\n%s", diff)
		}

		// The migrations are pending again, and run in the batch after the
		// one that remains.
		if ran, err := migrator.Migrate(ctx); err != nil || ran != 2 {
			t.Fatalf("Migrate after Rollback ran %d (%v), want 2", ran, err)
		}
		if got := batches(t, migrator)["2026_11_11_090000_create_posts_table"]; got != 2 {
			t.Errorf("the posts migration ran again in batch %d, want 2", got)
		}
	})
}

func TestRollbackStepsRevertThatManyMigrationsAcrossBatches(t *testing.T) {
	eachIsolatedDatabase(t, func(t *testing.T, conn *db.DB, _ string) {
		ctx := conn.Context(t.Context())
		migrator := db.Migrator{DB: conn}
		for _, migration := range []db.Migration{
			reversible("2026_11_10_120000_create_users_table", "users"),
			reversible("2026_11_11_090000_create_posts_table", "posts"),
			reversible("2026_11_12_090000_create_tags_table", "tags"),
		} {
			// Each migration runs in a batch of its own.
			migrator.Migrations = append(migrator.Migrations, migration)
			if _, err := migrator.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
		}

		if reverted, err := migrator.Rollback(ctx, 2); err != nil || reverted != 2 {
			t.Fatalf("Rollback(2) reverted %d (%v), want 2", reverted, err)
		}
		hasTables(t, conn, map[string]bool{"users": true, "posts": false, "tags": false})

		// More steps than migrations revert what there is.
		if reverted, err := migrator.Rollback(ctx, 5); err != nil || reverted != 1 {
			t.Fatalf("Rollback(5) reverted %d (%v), want 1", reverted, err)
		}
		if _, err := migrator.Rollback(ctx, -1); err == nil {
			t.Error("Rollback(-1) succeeded")
		}
	})
}

func TestRollbackRefusesAMigrationItCannotRevertBeforeRevertingAny(t *testing.T) {
	eachIsolatedDatabase(t, func(t *testing.T, conn *db.DB, _ string) {
		ctx := conn.Context(t.Context())
		migrator := db.Migrator{DB: conn, Migrations: []db.Migration{
			{Name: "2026_11_10_120000_create_users_table", Run: createTable("users")},
			reversible("2026_11_11_090000_create_posts_table", "posts"),
		}}
		if _, err := migrator.Migrate(ctx); err != nil {
			t.Fatal(err)
		}

		reverted, err := migrator.Rollback(ctx, 0)
		if reverted != 0 || !errors.Is(err, db.ErrNoDown) || !strings.Contains(err.Error(), "`2026_11_10_120000_create_users_table`") {
			t.Fatalf("Rollback reverted %d and failed with %v, want ErrNoDown naming the users migration", reverted, err)
		}
		hasTables(t, conn, map[string]bool{"users": true, "posts": true})
		if len(batches(t, migrator)) != 2 {
			t.Errorf("the migrations table holds %v, want both migrations", batches(t, migrator))
		}

		// A step that stops short of the migration without a Down is fine.
		if reverted, err := migrator.Rollback(ctx, 1); err != nil || reverted != 1 {
			t.Fatalf("Rollback(1) reverted %d (%v), want 1", reverted, err)
		}

		// A migration the database ran but the application no longer lists
		// has no function to call.
		migrator.Migrations = nil
		if _, err := migrator.Reset(ctx); err == nil || errors.Is(err, db.ErrNoDown) || !strings.Contains(err.Error(), "isn't registered") {
			t.Errorf("Reset of an unregistered migration failed with %v", err)
		}
	})
}

func TestAFailedDownKeepsTheMigrationRecorded(t *testing.T) {
	eachIsolatedDatabase(t, func(t *testing.T, conn *db.DB, _ string) {
		ctx := conn.Context(t.Context())
		broken := errors.New("the table is in use")
		var inTransaction []bool
		migrator := db.Migrator{DB: conn, Migrations: []db.Migration{
			reversible("2026_11_10_120000_create_users_table", "users"),
			{Name: "2026_11_11_090000_create_posts_table", Run: createTable("posts"), Down: func(ctx context.Context) error {
				inTransaction = append(inTransaction, db.InTransaction(ctx))
				if err := dropTable("posts")(ctx); err != nil {
					return err
				}

				return broken
			}},
			{Name: "2026_11_12_090000_create_tags_table", Run: createTable("tags"), NoTransaction: true, Down: func(ctx context.Context) error {
				inTransaction = append(inTransaction, db.InTransaction(ctx))

				return dropTable("tags")(ctx)
			}},
		}}
		if _, err := migrator.Migrate(ctx); err != nil {
			t.Fatal(err)
		}

		reverted, err := migrator.Reset(ctx)
		if reverted != 1 || !errors.Is(err, broken) || !strings.Contains(err.Error(), "rolling back migration `2026_11_11_090000_create_posts_table` failed") {
			t.Fatalf("Reset reverted %d and failed with %v", reverted, err)
		}
		// Down runs as Run does: in a transaction, unless NoTransaction.
		if diff := cmp.Diff([]bool{false, true}, inTransaction); diff != "" {
			t.Errorf("InTransaction differs (-want +got):\n%s", diff)
		}
		want := map[string]int{"2026_11_10_120000_create_users_table": 1, "2026_11_11_090000_create_posts_table": 1}
		if diff := cmp.Diff(want, batches(t, migrator)); diff != "" {
			t.Errorf("batches differ (-want +got):\n%s", diff)
		}
		// MySQL and MariaDB commit when a statement drops a table.
		if conn.Dialect() != db.MySQL && conn.Dialect() != db.MariaDB {
			hasTables(t, conn, map[string]bool{"posts": true})
		}
		hasTables(t, conn, map[string]bool{"users": true, "tags": false})
	})
}

func TestResetRevertsEveryMigrationAndRefreshRunsThemAgain(t *testing.T) {
	eachIsolatedDatabase(t, func(t *testing.T, conn *db.DB, _ string) {
		ctx := conn.Context(t.Context())
		migrator := db.Migrator{DB: conn}
		for _, migration := range []db.Migration{
			reversible("2026_11_10_120000_create_users_table", "users"),
			reversible("2026_11_11_090000_create_posts_table", "posts"),
			reversible("2026_11_12_090000_create_tags_table", "tags"),
		} {
			migrator.Migrations = append(migrator.Migrations, migration)
			if _, err := migrator.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
		}
		for _, table := range []string{"users", "posts", "tags"} {
			if err := db.Table(table).On(conn).Insert(ctx, db.Values{"name": "Taylor"}); err != nil {
				t.Fatal(err)
			}
		}

		// Refreshing one step rebuilds the newest table and keeps the rest.
		reverted, ran, err := migrator.Refresh(ctx, 1)
		if err != nil || reverted != 1 || ran != 1 {
			t.Fatalf("Refresh(1) reverted %d and ran %d (%v), want 1 and 1", reverted, ran, err)
		}
		for table, want := range map[string]int{"users": 1, "posts": 1, "tags": 0} {
			if count, err := db.Table(table).On(conn).Count(ctx); err != nil || count != want {
				t.Errorf("%d %s (%v) after Refresh(1), want %d", count, table, err, want)
			}
		}

		// A schema dump would replace the tables the migrations rebuild, so
		// Refresh leaves it alone.
		migrator.Schema = &db.SchemaDump{Path: "broken-schema.sql", Contents: []byte("this isn't SQL;")}
		migrator.Loading = func(path string) { t.Errorf("Refresh loaded %s", path) }
		reverted, ran, err = migrator.Refresh(ctx, 0)
		if err != nil || reverted != 3 || ran != 3 {
			t.Fatalf("Refresh reverted %d and ran %d (%v), want 3 and 3", reverted, ran, err)
		}
		if count, err := db.Table("users").On(conn).Count(ctx); err != nil || count != 0 {
			t.Errorf("%d users (%v) after Refresh, want 0", count, err)
		}
		want := map[string]int{
			"2026_11_10_120000_create_users_table": 1,
			"2026_11_11_090000_create_posts_table": 1,
			"2026_11_12_090000_create_tags_table":  1,
		}
		if diff := cmp.Diff(want, batches(t, migrator)); diff != "" {
			t.Errorf("batches differ (-want +got):\n%s", diff)
		}

		migrator.Schema = nil
		if reverted, err := migrator.Reset(ctx); err != nil || reverted != 3 {
			t.Fatalf("Reset reverted %d (%v), want 3", reverted, err)
		}
		hasTables(t, conn, map[string]bool{"users": false, "posts": false, "tags": false, "migrations": true})
		if reverted, err := migrator.Reset(ctx); err != nil || reverted != 0 {
			t.Errorf("a second Reset reverted %d (%v), want 0", reverted, err)
		}
	})
}

func TestAMigrationsTableFromBeforeRollbacksRollsBack(t *testing.T) {
	eachIsolatedDatabase(t, func(t *testing.T, conn *db.DB, _ string) {
		ctx := conn.Context(t.Context())
		// The table and rows are as a release without rollbacks left them.
		create(t, conn, "migrations", func(table *db.Blueprint) {
			table.Increments("id")
			table.String("migration")
			table.Integer("batch")
		})
		create(t, conn, "users", func(table *db.Blueprint) { table.ID() })
		create(t, conn, "posts", func(table *db.Blueprint) { table.ID() })
		for _, row := range []db.Values{
			{"migration": "2026_11_10_120000_create_users_table", "batch": 1},
			{"migration": "2026_11_11_090000_create_posts_table", "batch": 2},
		} {
			if err := db.Table("migrations").On(conn).Insert(ctx, row); err != nil {
				t.Fatal(err)
			}
		}

		migrator := db.Migrator{DB: conn, Migrations: []db.Migration{
			reversible("2026_11_10_120000_create_users_table", "users"),
			reversible("2026_11_11_090000_create_posts_table", "posts"),
		}}
		if reverted, err := migrator.Rollback(ctx, 0); err != nil || reverted != 1 {
			t.Fatalf("Rollback reverted %d (%v), want 1", reverted, err)
		}
		hasTables(t, conn, map[string]bool{"users": true, "posts": false})
	})
}
