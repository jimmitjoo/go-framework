package laravel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.laravel.com/config"
	"go.laravel.com/db"
)

func dropTable(name string) func(ctx context.Context) error {
	return func(ctx context.Context) error { return db.From(ctx).Schema().Drop(ctx, name) }
}

var reversibleMigrations = []db.Migration{
	{Name: "2026_11_10_120000_create_users_table", Run: createTable("users"), Down: dropTable("users")},
	{Name: "2026_11_10_130000_create_posts_table", Run: createTable("posts"), Down: dropTable("posts")},
	{Name: "2026_11_10_140000_create_tags_table", Run: createTable("tags"), Down: dropTable("tags")},
}

// migratedInBatches returns an application on a new database of its own, on
// which each migration has run in a batch of its own.
func migratedInBatches(t *testing.T, databaseURL string, env config.Environment, migrations []db.Migration) *App {
	t.Helper()

	dir := t.TempDir()
	if databaseURL == "" {
		databaseURL = "sqlite:" + filepath.Join(dir, "database.sqlite")
	}
	for i := range migrations {
		if _, _, err := runCommand(t, migratingApp(t, dir, databaseURL, config.Local, migrations[:i+1]), "migrate"); err != nil {
			t.Fatal(err)
		}
	}

	return migratingApp(t, dir, databaseURL, env, migrations)
}

func TestMigrateRollbackRevertsTheLastBatchOrSteps(t *testing.T) {
	eachNewDatabase(t, func(t *testing.T, databaseURL string) {
		app := migratedInBatches(t, databaseURL, config.Local, reversibleMigrations)

		_, stderr, err := runCommand(t, app, "migrate:rollback")
		if err != nil || stderr != "Rolling back `2026_11_10_140000_create_tags_table`...\n1 migration rolled back.\n" {
			t.Errorf("migrate:rollback printed %q with error %v", stderr, err)
		}

		stdout, _, err := runCommand(t, app, "migrate:status")
		want := "" +
			"Migration                             Batch  Status\n" +
			"2026_11_10_120000_create_users_table  1      ran\n" +
			"2026_11_10_130000_create_posts_table  2      ran\n" +
			"2026_11_10_140000_create_tags_table          pending\n"
		if err != nil || stdout != want {
			t.Errorf("migrate:status printed:\n%s\nwith error %v, want:\n%s", stdout, err, want)
		}

		_, stderr, err = runCommand(t, app, "migrate:rollback", "--step", "2")
		want = "Rolling back `2026_11_10_130000_create_posts_table`...\nRolling back `2026_11_10_120000_create_users_table`...\n2 migrations rolled back.\n"
		if err != nil || stderr != want {
			t.Errorf("migrate:rollback --step 2 printed %q with error %v", stderr, err)
		}
		if has, err := db.From(app.Context(t.Context())).Schema().HasTable(t.Context(), "users"); err != nil || has {
			t.Errorf("HasTable(users) = %t (%v) after rolling everything back", has, err)
		}

		if _, stderr, err := runCommand(t, app, "migrate:rollback"); err != nil || stderr != "Nothing to roll back.\n" {
			t.Errorf("migrate:rollback with nothing to do printed %q with error %v", stderr, err)
		}
		if _, _, err := runCommand(t, app, "migrate:rollback", "--step", "-1"); err == nil || !strings.Contains(err.Error(), "`--step`") {
			t.Errorf("migrate:rollback --step -1 failed with %v", err)
		}
	})
}

func TestMigrateRollbackNamesTheMigrationWithoutADown(t *testing.T) {
	// The users migration is as applications wrote it before rollbacks.
	app := migratedInBatches(t, "", config.Local, []db.Migration{commandMigrations[0], reversibleMigrations[1]})

	_, stderr, err := runCommand(t, app, "migrate:reset")
	want := "migration `2026_11_10_120000_create_users_table` can't be rolled back: db: the migration has no Down function"
	if !errors.Is(err, db.ErrNoDown) || err.Error() != want || stderr != "" {
		t.Errorf("migrate:reset printed %q and failed with %v, want %s", stderr, err, want)
	}
	if has, err := db.From(app.Context(t.Context())).Schema().HasTable(t.Context(), "posts"); err != nil || !has {
		t.Errorf("HasTable(posts) = %t (%v), want the failed reset to revert nothing", has, err)
	}

	if _, stderr, err := runCommand(t, app, "migrate:rollback"); err != nil || !strings.HasSuffix(stderr, "1 migration rolled back.\n") {
		t.Errorf("migrate:rollback of a batch with a Down printed %q with error %v", stderr, err)
	}
}

func TestMigrateResetRevertsEveryMigration(t *testing.T) {
	app := migratedInBatches(t, "", config.Local, reversibleMigrations)

	_, stderr, err := runCommand(t, app, "migrate:reset")
	want := "" +
		"Rolling back `2026_11_10_140000_create_tags_table`...\n" +
		"Rolling back `2026_11_10_130000_create_posts_table`...\n" +
		"Rolling back `2026_11_10_120000_create_users_table`...\n" +
		"3 migrations rolled back.\n"
	if err != nil || stderr != want {
		t.Errorf("migrate:reset printed %q with error %v", stderr, err)
	}
	if _, stderr, err := runCommand(t, app, "migrate:reset"); err != nil || stderr != "Nothing to roll back.\n" {
		t.Errorf("a second migrate:reset printed %q with error %v", stderr, err)
	}
}

func TestMigrateRefreshRevertsThenMigratesAndSeeds(t *testing.T) {
	eachNewDatabase(t, func(t *testing.T, databaseURL string) {
		app := migratedInBatches(t, databaseURL, config.Local, reversibleMigrations)
		ctx := app.Context(t.Context())
		for _, table := range []string{"users", "tags"} {
			if err := db.Table(table).Insert(ctx, db.Values{"id": 1}); err != nil {
				t.Fatal(err)
			}
		}

		_, stderr, err := runCommand(t, app, "migrate:refresh", "--step", "1")
		want := "" +
			"Rolling back `2026_11_10_140000_create_tags_table`...\n" +
			"Migrating `2026_11_10_140000_create_tags_table`...\n" +
			"1 migration rolled back and 1 migration ran.\n"
		if err != nil || stderr != want {
			t.Errorf("migrate:refresh --step 1 printed %q with error %v", stderr, err)
		}
		for table, want := range map[string]int{"users": 1, "tags": 0} {
			if count, err := db.Table(table).Count(ctx); err != nil || count != want {
				t.Errorf("%d %s (%v) after migrate:refresh --step 1, want %d", count, table, err, want)
			}
		}

		_, stderr, err = runCommand(t, app, "migrate:refresh")
		if err != nil || !strings.HasSuffix(stderr, "Migrating `2026_11_10_140000_create_tags_table`...\n3 migrations rolled back and 3 migrations ran.\n") {
			t.Errorf("migrate:refresh printed %q with error %v", stderr, err)
		}
		if count, err := db.Table("users").Count(ctx); err != nil || count != 0 {
			t.Errorf("%d users (%v) after migrate:refresh, want 0", count, err)
		}
	})
}

func TestMigrateRefreshRunsTheSeeders(t *testing.T) {
	app := migratedInBatches(t, "", config.Local, reversibleMigrations)
	app.seeders = []Seeder{{Name: "users", Run: func(ctx context.Context) error {
		return db.Table("users").Insert(ctx, db.Values{"id": 7})
	}}}

	if _, _, err := runCommand(t, app, "migrate:refresh", "--seeder", "members"); err == nil {
		t.Error("migrate:refresh --seeder members succeeded")
	}
	if _, _, err := runCommand(t, app, "migrate:refresh", "--seed"); err != nil {
		t.Fatal(err)
	}
	if ids, err := db.Table("users").Pluck[int](app.Context(t.Context()), "id"); err != nil || len(ids) != 1 || ids[0] != 7 {
		t.Errorf("after migrate:refresh --seed, the users are %v (%v), want 7", ids, err)
	}
}

func TestRollbackCommandsAskBeforeChangingAProductionDatabase(t *testing.T) {
	app := migratedInBatches(t, "", config.Production, reversibleMigrations)

	for _, command := range []string{"migrate:rollback", "migrate:reset", "migrate:refresh"} {
		_, stderr, err := answering(t, app, "n\n", command)
		if !errors.Is(err, errCancelled) || !strings.HasPrefix(stderr, "The application is in production.\n") {
			t.Errorf("declining %s printed %q and returned %v", command, stderr, err)
		}
	}
	if has, err := db.From(app.Context(t.Context())).Schema().HasTable(t.Context(), "tags"); err != nil || !has {
		t.Fatalf("HasTable(tags) = %t (%v) after cancelling", has, err)
	}

	if _, stderr, err := answering(t, app, "yes\n", "migrate:rollback"); err != nil || !strings.HasSuffix(stderr, "1 migration rolled back.\n") {
		t.Errorf("migrate:rollback after yes printed %q with error %v", stderr, err)
	}
	if _, stderr, err := runCommand(t, app, "migrate:reset", "--force"); err != nil || strings.Contains(stderr, "production") {
		t.Errorf("migrate:reset --force printed %q with error %v", stderr, err)
	}
}

func TestMakeMigrationWritesADownWhenAsked(t *testing.T) {
	dir := t.TempDir()
	app := migratingApp(t, dir, "", config.Local, nil)
	for _, args := range [][]string{
		{"make:migration", "create_flights_table", "--down"},
		{"make:migration", "add_status_to_flights_table", "--down"},
		{"make:migration", "backfill_statuses", "--down"},
		{"make:migration", "create_tags_table"},
	} {
		if _, _, err := runCommand(t, app, args...); err != nil {
			t.Fatal(err)
		}
	}

	migrations := filepath.Join(dir, "database", "migrations")
	for glob, want := range map[string]string{
		"*_create_flights_table.go":        "\t})\n}\n\nfunc createFlightsTableDown(ctx context.Context) error {\n\treturn schema.Drop(ctx, \"flights\")\n}\n",
		"*_add_status_to_flights_table.go": "\t})\n}\n\nfunc addStatusToFlightsTableDown(ctx context.Context) error {\n\treturn schema.Alter(ctx, \"flights\", func(table *schema.Blueprint) {\n\t})\n}\n",
		"*_backfill_statuses.go":           "func backfillStatuses(ctx context.Context) error {\n\treturn nil\n}\n\nfunc backfillStatusesDown(ctx context.Context) error {\n\treturn nil\n}\n",
	} {
		matches, _ := filepath.Glob(filepath.Join(migrations, glob))
		if len(matches) != 1 {
			t.Fatalf("%s matches %v", glob, matches)
		}
		source, err := os.ReadFile(matches[0])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(string(source), want) {
			t.Errorf("%s is:\n%s\nwant it to end with:\n%s", glob, source, want)
		}
	}

	list, err := os.ReadFile(filepath.Join(migrations, "migrations.go"))
	if err != nil {
		t.Fatal(err)
	}
	entries := regexp.MustCompile(`\{Name: "\d{4}_\d{2}_\d{2}_\d{6}_\w+", (Run: \w+(?:, Down: \w+)?)\},`).FindAllStringSubmatch(string(list), -1)
	var got []string
	for _, entry := range entries {
		got = append(got, entry[1])
	}
	want := "Run: createFlightsTable, Down: createFlightsTableDown; Run: addStatusToFlightsTable, Down: addStatusToFlightsTableDown; Run: backfillStatuses, Down: backfillStatusesDown; Run: createTagsTable"
	if strings.Join(got, "; ") != want {
		t.Errorf("migrations.go lists %v, want %s:\n%s", got, want, list)
	}
}
