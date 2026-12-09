package search_test

import (
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/search"
)

// memo is a searchable model that soft deletes.
type memo struct {
	ID        int64
	Title     string `search:"text"`
	DeletedAt *time.Time
}

func (memo) TableName() string   { return "searchtest_memos" }
func (memo) SearchIndex() string { return "memos" }

// scopedMemo is a memo with a SearchIndexed method that leaves the soft
// deleted rows out, as any query does.
type scopedMemo memo

func (scopedMemo) TableName() string   { return "searchtest_memos" }
func (scopedMemo) SearchIndex() string { return "scoped_memos" }

func (scopedMemo) SearchIndexed(q *model.Builder[scopedMemo]) *model.Builder[scopedMemo] {
	return q.Where("title", "<>", "Hidden")
}

// anyMemo is a memo whose index keeps the soft deleted rows.
type anyMemo memo

func (anyMemo) TableName() string   { return "searchtest_memos" }
func (anyMemo) SearchIndex() string { return "any_memos" }

func (anyMemo) SearchIndexed(q *model.Builder[anyMemo]) *model.Builder[anyMemo] {
	return q.WithTrashed()
}

func memoClient(t *testing.T, cfg *config.Config) *laraveltest.Client {
	t.Helper()

	return laraveltest.New(t, laravel.Options{
		Config:     cfg,
		Drivers:    drivers,
		Searchable: []any{memo{}, scopedMemo{}, anyMemo{}},
	})
}

func TestASoftDeletedModelLeavesTheIndexUntilItIsRestored(t *testing.T) {
	eachDatabase(t, func(t *testing.T, cfg *config.Config, conn *db.DB) {
		client := memoClient(t, cfg)
		index := newMemory(t, client)
		ctx := client.Context()

		plain := memo{Title: "Plain"}
		if err := model.Create(ctx, &plain); err != nil {
			t.Fatal(err)
		}
		index.AssertIndexed(plain)
		if err := model.Delete(ctx, &plain); err != nil {
			t.Fatal(err)
		}
		index.AssertNotIndexed(plain)
		if err := model.Restore(ctx, &plain); err != nil {
			t.Fatal(err)
		}
		index.AssertIndexed(plain)

		// A model with a SearchIndexed method follows the same rule.
		scoped := scopedMemo{Title: "Scoped"}
		if err := model.Create(ctx, &scoped); err != nil {
			t.Fatal(err)
		}
		if err := model.Delete(ctx, &scoped); err != nil {
			t.Fatal(err)
		}
		index.AssertNotIndexed(scoped)
		if err := model.Restore(ctx, &scoped); err != nil {
			t.Fatal(err)
		}
		index.AssertIndexed(scoped)

		// Unless its SearchIndexed asks for the soft deleted rows.
		kept := anyMemo{Title: "Kept"}
		if err := model.Create(ctx, &kept); err != nil {
			t.Fatal(err)
		}
		if err := model.Delete(ctx, &kept); err != nil {
			t.Fatal(err)
		}
		index.AssertIndexed(kept)

		// A force delete removes the document either way.
		if err := model.ForceDelete(ctx, &kept); err != nil {
			t.Fatal(err)
		}
		index.AssertNotIndexed(kept)
	})
}

func TestImportLeavesOutSoftDeletedRows(t *testing.T) {
	eachDatabase(t, func(t *testing.T, cfg *config.Config, conn *db.DB) {
		client := memoClient(t, cfg)
		index := newMemory(t, client)
		ctx := search.Muted(client.Context())

		first, second, trashed := memo{Title: "First"}, memo{Title: "Second"}, memo{Title: "Trashed"}
		for _, m := range []*memo{&first, &second, &trashed} {
			if err := model.Create(ctx, m); err != nil {
				t.Fatal(err)
			}
		}
		if err := model.Delete(ctx, &trashed); err != nil {
			t.Fatal(err)
		}

		client.Command("search:import memo").AssertSuccessful().AssertErrorOutputContains("2 `search_test.memo` rows imported into index `memos`.")
		index.AssertIndexed(first)
		index.AssertNotIndexed(trashed)

		client.Command("search:import scopedMemo").AssertSuccessful().AssertErrorOutputContains("2 `search_test.scopedMemo` rows imported into index `scoped_memos`.")
		index.AssertIndexed(scopedMemo(second))
		index.AssertNotIndexed(scopedMemo(trashed))

		client.Command("search:import anyMemo").AssertSuccessful().AssertErrorOutputContains("3 `search_test.anyMemo` rows imported into index `any_memos`.")
		index.AssertIndexed(anyMemo(trashed))
	})
}
