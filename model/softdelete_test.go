package model_test

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/internal/scope"
	"go.laravel.com/model"
	"go.laravel.com/pagination"
	"go.laravel.com/validation"
)

type Stickable interface{ stickable() }

type Desk struct {
	ID   int64
	Name string

	Folders    []Folder `model:"has_many"`
	Notes      []Note   `model:"has_many_through,through=folders.notes"`
	NotesCount int      `model:"count"`
}

func (Desk) TableName() string { return "trashtest_desks" }

// Folder is a model that soft deletes: it has a DeletedAt field.
type Folder struct {
	ID        int64
	DeskID    int64
	Name      string
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time

	Notes         []Note    `model:"has_many"`
	TrashedNotes  []Note    `model:"has_many,scope=InTrash"`
	AllNotes      []Note    `model:"has_many,scope=WithTrash"`
	AllNotesCount int       `model:"count"`
	LatestOfAll   *Note     `model:"has_one,of_many=latest,scope=WithTrash"`
	NotesCount    int       `model:"count"`
	HasNotes      bool      `model:"exists=notes"`
	NotesStars    int64     `model:"sum=notes.stars"`
	NotesMaxStars *int64    `model:"max=notes.stars"`
	LatestNote    *Note     `model:"has_one,of_many=latest"`
	Labels        []Label   `model:"belongs_to_many,table=trashtest_folder_label"`
	NamedLabels   []Label   `model:"belongs_to_many,table=trashtest_folder_label,scope=Named"`
	Stickers      []Sticker `model:"morph_many,name=stickable"`
}

func (Folder) TableName() string { return "trashtest_folders" }

func (*Folder) stickable() {}

type Note struct {
	ID        int64
	FolderID  int64
	Title     string
	Stars     int64
	Status    string
	DeletedAt *time.Time

	Folder *Folder `model:"belongs_to"`
}

func (Note) TableName() string { return "trashtest_notes" }

// InTrash is a relationship scope that keeps the trashed notes.
func (Note) InTrash(q *model.Builder[Note]) *model.Builder[Note] { return q.OnlyTrashed() }

// WithTrash is a relationship scope that keeps the trashed notes too.
func (Note) WithTrash(q *model.Builder[Note]) *model.Builder[Note] { return q.WithTrashed() }

var errPinned = errors.New("the note is pinned")

// noteHooks records the hooks of a Note in the order they run.
var noteHooks []string

func (n *Note) Deleting(context.Context) error {
	noteHooks = append(noteHooks, "deleting "+n.Title)

	return nil
}

func (n *Note) Restoring(context.Context) error {
	noteHooks = append(noteHooks, "restoring "+n.Title)
	if n.Status == "pinned" {
		return errPinned
	}

	return nil
}

func (n *Note) ForceDeleting(context.Context) error {
	noteHooks = append(noteHooks, "force deleting "+n.Title)
	if n.Status == "pinned" {
		return errPinned
	}

	return nil
}

type Label struct {
	ID        int64
	Name      string
	DeletedAt *time.Time
}

func (Label) TableName() string { return "trashtest_labels" }

// Named is a relationship scope that keeps every label the tests create.
func (Label) Named(q *model.Builder[Label]) *model.Builder[Label] { return q.Where("name", "<>", "") }

type Sticker struct {
	ID            int64
	Text          string
	StickableType string
	StickableID   int64
	DeletedAt     *time.Time

	Stickable Stickable `model:"morph_to"`
}

func (Sticker) TableName() string { return "trashtest_stickers" }

// office is the rows that trashable creates, by name.
type office struct {
	main, side            Desk
	inbox, archive, empty Folder
	alpha, beta, gamma    Note
	old, gone             Note
	work, home            Label
}

// trashable creates the tables of the soft delete tests, fills them, and
// returns conn with Folder as its morph:
//
//   - The desk Main has the folders Inbox, Archive, which is trashed, and
//     Empty. The desk Side has none.
//   - Inbox has the notes Alpha (1 star), Beta (5 stars, trashed), and Gamma
//     (3 stars). Archive has Old (2 stars). Empty has Gone, which is trashed.
//   - Inbox is labeled work and home, and home is trashed.
//   - Inbox has the stickers Urgent and Done, and Done is trashed. Archive
//     has the sticker Dusty.
func trashable(t *testing.T, conn *db.DB) (*db.DB, office) {
	t.Helper()
	ctx := conn.Context(t.Context())
	conn = conn.WithMorphs(Folder{})

	schema := conn.Schema()
	tables := []struct {
		name   string
		define func(table *db.Blueprint)
	}{
		{"trashtest_desks", func(table *db.Blueprint) { table.ID(); table.String("name") }},
		{"trashtest_folders", func(table *db.Blueprint) {
			table.ID()
			table.ForeignID("desk_id")
			table.String("name")
			table.Timestamps()
			table.SoftDeletes()
		}},
		{"trashtest_notes", func(table *db.Blueprint) {
			table.ID()
			table.ForeignID("folder_id")
			table.String("title").Unique()
			table.Integer("stars")
			table.String("status").Default("")
			table.SoftDeletes()
		}},
		{"trashtest_labels", func(table *db.Blueprint) { table.ID(); table.String("name"); table.SoftDeletes() }},
		{"trashtest_folder_label", func(table *db.Blueprint) { table.ForeignID("folder_id"); table.ForeignID("label_id") }},
		{"trashtest_stickers", func(table *db.Blueprint) {
			table.ID()
			table.String("text")
			table.Morphs("stickable")
			table.SoftDeletes()
		}},
	}
	for _, table := range tables {
		if err := schema.DropIfExists(ctx, table.name); err != nil {
			t.Fatal(err)
		}
		if err := schema.Create(ctx, table.name, table.define); err != nil {
			t.Fatal(err)
		}
	}

	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	var o office
	o.main, o.side = Desk{Name: "Main"}, Desk{Name: "Side"}
	must(model.Create(ctx, &o.main))
	must(model.Create(ctx, &o.side))

	o.inbox = Folder{DeskID: o.main.ID, Name: "Inbox"}
	o.archive = Folder{DeskID: o.main.ID, Name: "Archive", DeletedAt: &at}
	o.empty = Folder{DeskID: o.main.ID, Name: "Empty"}
	for _, f := range []*Folder{&o.inbox, &o.archive, &o.empty} {
		must(model.Create(ctx, f))
	}

	o.alpha = Note{FolderID: o.inbox.ID, Title: "Alpha", Stars: 1}
	o.beta = Note{FolderID: o.inbox.ID, Title: "Beta", Stars: 5, DeletedAt: &at}
	o.gamma = Note{FolderID: o.inbox.ID, Title: "Gamma", Stars: 3}
	o.old = Note{FolderID: o.archive.ID, Title: "Old", Stars: 2}
	o.gone = Note{FolderID: o.empty.ID, Title: "Gone", Stars: 4, DeletedAt: &at}
	for _, n := range []*Note{&o.alpha, &o.beta, &o.gamma, &o.old, &o.gone} {
		must(model.Create(ctx, n))
	}

	o.work, o.home = Label{Name: "work"}, Label{Name: "home", DeletedAt: &at}
	must(model.Create(ctx, &o.work))
	must(model.Create(ctx, &o.home))
	must(db.Table("trashtest_folder_label").On(conn).Insert(ctx,
		db.Values{"folder_id": o.inbox.ID, "label_id": o.work.ID},
		db.Values{"folder_id": o.inbox.ID, "label_id": o.home.ID},
	))

	for _, s := range []Sticker{
		{Text: "Urgent", StickableType: "folder", StickableID: o.inbox.ID},
		{Text: "Done", StickableType: "folder", StickableID: o.inbox.ID, DeletedAt: &at},
		{Text: "Dusty", StickableType: "folder", StickableID: o.archive.ID},
	} {
		must(model.Create(ctx, &s))
	}
	noteHooks = nil

	return conn, o
}

func noteTitle(n Note) string       { return n.Title }
func folderName(f Folder) string    { return f.Name }
func labelName(l Label) string      { return l.Name }
func stickerText(s Sticker) string  { return s.Text }
func deskName(d Desk) string        { return d.Name }
func isNotFound(err error) bool     { return errors.Is(err, sql.ErrNoRows) }
func sorted(list []string) []string { slices.Sort(list); return list }

// clockApp is an application with nothing but a clock, which model writes
// read the time from.
type clockApp struct{ clock *scope.Clock }

func (a clockApp) Clock() *scope.Clock { return a.clock }

// scopedClock returns ctx with an application whose clock is stopped at at.
func scopedClock(ctx context.Context, at time.Time) context.Context {
	clock := &scope.Clock{}
	clock.StopAt(at)

	return scope.With(ctx, clockApp{clock})
}

// trashEvents returns ctx with listeners that record a Note's Deleted,
// Restored, and ForceDeleted events.
func trashEvents(ctx context.Context, heard *[]string) context.Context {
	return withEvents(ctx, []event.Listener{
		event.Listen(func(_ context.Context, e model.Deleted[Note]) error {
			*heard = append(*heard, "deleted "+e.Model.Title)
			return nil
		}),
		event.Listen(func(_ context.Context, e model.Restored[Note]) error {
			*heard = append(*heard, "restored "+e.Model.Title)
			return nil
		}),
		event.Listen(func(_ context.Context, e model.ForceDeleted[Note]) error {
			*heard = append(*heard, "force deleted "+e.Model.Title)
			return nil
		}),
	})
}

func TestDeleteTrashesAModelWithDeletedAt(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		var heard []string
		ctx := trashEvents(conn.Context(t.Context()), &heard)

		if model.Trashed(&o.gamma) {
			t.Error("Trashed reports a note that isn't deleted")
		}
		if err := model.Delete(ctx, &o.gamma); err != nil {
			t.Fatal(err)
		}
		if !model.Trashed(&o.gamma) || o.gamma.DeletedAt == nil {
			t.Errorf("Delete left DeletedAt %v, want the time it was deleted", o.gamma.DeletedAt)
		}

		// The row stays, with the time the model holds.
		stored, err := db.Table("trashtest_notes").On(conn).Where("id", "=", o.gamma.ID).Value[*time.Time](ctx, "deleted_at")
		if err != nil || stored == nil || !stored.Equal(*o.gamma.DeletedAt) {
			t.Errorf("the row's deleted_at is %v (%v), want %v", stored, err, o.gamma.DeletedAt)
		}
		if _, err := model.Find[Note](ctx, o.gamma.ID); !isNotFound(err) {
			t.Errorf("Find of a trashed note returned %v, want not found", err)
		}

		// A trashed model has no row left to delete.
		if err := model.Delete(ctx, &o.gamma); !isNotFound(err) {
			t.Errorf("deleting a trashed note returned %v, want not found", err)
		}
		if diff := cmp.Diff([]string{"deleted Gamma"}, heard); diff != "" {
			t.Errorf("the events differ (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"deleting Gamma", "deleting Gamma"}, noteHooks); diff != "" {
			t.Errorf("the hooks differ (-want +got):\n%s", diff)
		}

		// Trashing touches updated_at.
		before := o.inbox.UpdatedAt
		later := scopedClock(ctx, before.Add(time.Hour))
		if err := model.Delete(later, &o.inbox); err != nil {
			t.Fatal(err)
		}
		if !o.inbox.UpdatedAt.Equal(before.Add(time.Hour)) || !o.inbox.DeletedAt.Equal(before.Add(time.Hour)) {
			t.Errorf("Delete stamped updated_at %v and deleted_at %v, want %v", o.inbox.UpdatedAt, o.inbox.DeletedAt, before.Add(time.Hour))
		}
	})
}

func TestQueriesLeaveOutTrashedModels(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())
		notes := model.Query[Note]()

		all, err := notes.OrderBy("title").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Gamma", "Old"}, names(all, noteTitle)); diff != "" {
			t.Errorf("Get's notes differ (-want +got):\n%s", diff)
		}

		if n, err := notes.Count(ctx); err != nil || n != 3 {
			t.Errorf("Count is %d (%v), want 3", n, err)
		}
		if found, err := notes.Where("title", "=", "Beta").Exists(ctx); err != nil || found {
			t.Errorf("Exists found a trashed note (%v)", err)
		}
		if sum, err := notes.Sum[int64](ctx, "stars"); err != nil || sum != 6 {
			t.Errorf("Sum is %d (%v), want 6", sum, err)
		}
		if max, err := notes.Max[int64](ctx, "stars"); err != nil || max != 3 {
			t.Errorf("Max is %d (%v), want 3", max, err)
		}
		if titles, err := notes.OrderBy("title").Pluck[string](ctx, "title"); err != nil || !slices.Equal(titles, []string{"Alpha", "Gamma", "Old"}) {
			t.Errorf("Pluck returned %v (%v)", titles, err)
		}
		if _, err := notes.Where("title", "=", "Beta").Value[int64](ctx, "stars"); !isNotFound(err) {
			t.Errorf("Value of a trashed note returned %v, want not found", err)
		}
		if _, err := notes.Find(ctx, o.beta.ID); !isNotFound(err) {
			t.Errorf("Find of a trashed note returned %v, want not found", err)
		}
		if _, err := notes.Where("title", "=", "Beta").Sole(ctx); !isNotFound(err) {
			t.Errorf("Sole of a trashed note returned %v, want not found", err)
		}
		many, err := model.FindMany[Note](ctx, []int64{o.alpha.ID, o.beta.ID})
		if err != nil || len(many) != 1 {
			t.Errorf("FindMany returned %d notes (%v), want 1", len(many), err)
		}

		// An OrWhere doesn't let trashed rows back in.
		either, err := notes.Where("title", "=", "Alpha").OrWhere("stars", ">", 3).Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha"}, names(either, noteTitle)); diff != "" {
			t.Errorf("the notes of an OrWhere differ (-want +got):\n%s", diff)
		}

		page, err := notes.OrderBy("id").Paginate(ctx, pagination.Page{Size: 2})
		if err != nil {
			t.Fatal(err)
		}
		if page.Total() != 3 || len(page.Items()) != 2 {
			t.Errorf("Paginate counted %d notes with %d on the page, want 3 and 2", page.Total(), len(page.Items()))
		}
		simple, err := notes.OrderBy("id").SimplePaginate(ctx, pagination.Page{Size: 5})
		if err != nil || len(simple.Items()) != 3 {
			t.Errorf("SimplePaginate returned %v notes (%v), want 3", simple, err)
		}
		cursor, err := notes.CursorPaginate(ctx, pagination.Page{Size: 5})
		if err != nil || len(cursor.Items()) != 3 {
			t.Errorf("CursorPaginate returned %v notes (%v), want 3", cursor, err)
		}

		var lazy, chunked, streamed []string
		for note, err := range notes.LazyByID(ctx, 1) {
			if err != nil {
				t.Fatal(err)
			}
			lazy = append(lazy, note.Title)
		}
		for chunk, err := range notes.Chunk(ctx, 2) {
			if err != nil {
				t.Fatal(err)
			}
			chunked = append(chunked, names(chunk, noteTitle)...)
		}
		for note, err := range notes.Cursor(ctx) {
			if err != nil {
				t.Fatal(err)
			}
			streamed = append(streamed, note.Title)
		}
		for name, got := range map[string][]string{"LazyByID": lazy, "Chunk": chunked, "Cursor": streamed} {
			if diff := cmp.Diff([]string{"Alpha", "Gamma", "Old"}, sorted(got)); diff != "" {
				t.Errorf("%s's notes differ (-want +got):\n%s", name, diff)
			}
		}

		// A subquery and a union leave them out too.
		inFolders, err := notes.WhereIn("folder_id", model.Query[Folder]().Select("id")).Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Gamma"}, names(inFolders, noteTitle)); diff != "" {
			t.Errorf("the notes of live folders differ (-want +got):\n%s", diff)
		}
		union, err := notes.Where("stars", ">=", 4).Union(notes.Where("stars", "<=", 2)).Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Old"}, names(union, noteTitle)); diff != "" {
			t.Errorf("the notes of a union differ (-want +got):\n%s", diff)
		}

		sql, _, err := notes.ToSQL(ctx)
		if err != nil || !strings.Contains(sql, "deleted_at") {
			t.Errorf("ToSQL returned %q (%v), want the deleted_at condition", sql, err)
		}
	})
}

func TestWithTrashedAndOnlyTrashedChooseTheRowsAQueryReads(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())

		with, err := model.Query[Note]().WithTrashed().Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Beta", "Gamma", "Gone", "Old"}, names(with, noteTitle)); diff != "" {
			t.Errorf("WithTrashed's notes differ (-want +got):\n%s", diff)
		}

		only, err := model.Query[Note]().OnlyTrashed().Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Beta", "Gone"}, names(only, noteTitle)); diff != "" {
			t.Errorf("OnlyTrashed's notes differ (-want +got):\n%s", diff)
		}
		if !model.Trashed(&only[0]) {
			t.Error("Trashed doesn't report a note that OnlyTrashed read")
		}

		beta, err := model.Query[Note]().WithTrashed().Find(ctx, o.beta.ID)
		if err != nil || beta.Title != "Beta" {
			t.Errorf("WithTrashed found %q (%v), want Beta", beta.Title, err)
		}
		if n, err := model.Query[Note]().OnlyTrashed().Where("title", "=", "Alpha").OrWhere("stars", ">", 3).Count(ctx); err != nil || n != 2 {
			t.Errorf("OnlyTrashed with an OrWhere counted %d (%v), want 2", n, err)
		}

		// The builder a clause was called on still leaves them out.
		base := model.Query[Note]()
		_ = base.WithTrashed()
		if n, err := base.Count(ctx); err != nil || n != 3 {
			t.Errorf("the first builder counted %d (%v), want 3", n, err)
		}

		// A scope may choose them.
		scoped, err := model.Query[Note]().Scope(func(q *model.Builder[Note]) *model.Builder[Note] {
			return q.OnlyTrashed().Where("stars", ">", 4)
		}).Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Beta"}, names(scoped, noteTitle)); diff != "" {
			t.Errorf("the scope's notes differ (-want +got):\n%s", diff)
		}
	})
}

func TestRestoreBringsATrashedModelBack(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		var heard []string
		ctx := trashEvents(conn.Context(t.Context()), &heard)

		if err := model.Restore(ctx, &o.beta); err != nil {
			t.Fatal(err)
		}
		if model.Trashed(&o.beta) {
			t.Errorf("Restore left DeletedAt %v", o.beta.DeletedAt)
		}
		if found, err := model.Find[Note](ctx, o.beta.ID); err != nil || found.DeletedAt != nil {
			t.Errorf("Find of a restored note returned %+v (%v)", found, err)
		}

		// A Restoring hook that refuses leaves the row trashed.
		if _, err := db.Table("trashtest_notes").On(conn).Where("id", "=", o.gone.ID).Update(ctx, db.Values{"status": "pinned"}); err != nil {
			t.Fatal(err)
		}
		o.gone.Status = "pinned"
		if err := model.Restore(ctx, &o.gone); !errors.Is(err, errPinned) {
			t.Errorf("restoring a pinned note returned %v", err)
		}
		if n, _ := model.Query[Note]().OnlyTrashed().Count(ctx); n != 1 {
			t.Errorf("%d notes are trashed after a refused restore, want 1", n)
		}

		if diff := cmp.Diff([]string{"restored Beta"}, heard); diff != "" {
			t.Errorf("the events differ (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"restoring Beta", "restoring Gone"}, noteHooks); diff != "" {
			t.Errorf("the hooks differ (-want +got):\n%s", diff)
		}

		// A row that's gone can't be restored.
		if err := model.Restore(ctx, &Note{ID: 9999}); !isNotFound(err) {
			t.Errorf("restoring a missing note returned %v, want not found", err)
		}

		// Restoring touches updated_at.
		later := scopedClock(ctx, o.archive.UpdatedAt.Add(time.Hour))
		if err := model.Restore(later, &o.archive); err != nil {
			t.Fatal(err)
		}
		if !o.archive.UpdatedAt.Equal(o.archive.CreatedAt.Add(time.Hour)) || o.archive.DeletedAt != nil {
			t.Errorf("Restore left updated_at %v and deleted_at %v", o.archive.UpdatedAt, o.archive.DeletedAt)
		}
	})
}

func TestRestoreLeavesAModelThatIsntTrashedAsItIs(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		var heard []string
		ctx := trashEvents(conn.Context(t.Context()), &heard)

		if err := model.Restore(ctx, &o.alpha); !isNotFound(err) {
			t.Errorf("restoring a note that isn't trashed returned %v, want not found", err)
		}
		if len(heard) != 0 {
			t.Errorf("restoring a note that isn't trashed dispatched %q, want no event", heard)
		}

		before := o.inbox.UpdatedAt
		later := scopedClock(ctx, before.Add(time.Hour))
		if err := model.Restore(later, &o.inbox); !isNotFound(err) {
			t.Errorf("restoring a folder that isn't trashed returned %v, want not found", err)
		}
		fresh, err := model.Fresh(ctx, &o.inbox)
		if err != nil || !fresh.UpdatedAt.Equal(before) || !o.inbox.UpdatedAt.Equal(before) {
			t.Errorf("Restore left updated_at %v on the row and %v on the model (%v), want both left at %v", fresh.UpdatedAt, o.inbox.UpdatedAt, err, before)
		}
	})
}

func TestForceDeleteRemovesTheRow(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		var heard []string
		ctx := trashEvents(conn.Context(t.Context()), &heard)
		rows := func() int {
			t.Helper()
			n, err := db.Table("trashtest_notes").On(conn).Count(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}

		// It removes a live row and a trashed one.
		if err := model.ForceDelete(ctx, &o.alpha); err != nil {
			t.Fatal(err)
		}
		if err := model.ForceDelete(ctx, &o.beta); err != nil {
			t.Fatal(err)
		}
		if rows() != 3 {
			t.Errorf("%d rows are left, want 3", rows())
		}
		if err := model.ForceDelete(ctx, &o.beta); !isNotFound(err) {
			t.Errorf("force deleting a missing note returned %v, want not found", err)
		}

		// A ForceDeleting hook that refuses keeps the row.
		o.gamma.Status = "pinned"
		if err := model.ForceDelete(ctx, &o.gamma); !errors.Is(err, errPinned) || rows() != 3 {
			t.Errorf("force deleting a pinned note returned %v with %d rows, want 3", err, rows())
		}

		if diff := cmp.Diff([]string{"deleted Alpha", "force deleted Alpha", "deleted Beta", "force deleted Beta"}, heard); diff != "" {
			t.Errorf("the events differ (-want +got):\n%s", diff)
		}
		want := []string{
			"force deleting Alpha", "deleting Alpha",
			"force deleting Beta", "deleting Beta",
			"force deleting Beta", "deleting Beta",
			"force deleting Gamma",
		}
		if diff := cmp.Diff(want, noteHooks); diff != "" {
			t.Errorf("the hooks differ (-want +got):\n%s", diff)
		}

		// A model without DeletedAt is deleted as Delete does.
		if err := model.ForceDelete(ctx, &o.side); err != nil {
			t.Fatal(err)
		}
		if n, _ := model.Query[Desk]().Count(ctx); n != 1 {
			t.Errorf("%d desks are left, want 1", n)
		}
	})
}

func TestForceDeleteOfAModelWithoutAnIDRunsNoHooks(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, _ = trashable(t, conn)
		ctx := conn.Context(t.Context())

		err := model.ForceDelete(ctx, &Note{Title: "Unsaved"})
		if err == nil || isNotFound(err) || !strings.Contains(err.Error(), "ID is zero") {
			t.Errorf("force deleting a note without an ID returned %v, want an error that says its ID is zero", err)
		}
		if len(noteHooks) != 0 {
			t.Errorf("force deleting a note without an ID ran the hooks %q, want none", noteHooks)
		}
	})
}

func TestQueryWritesOfAModelThatSoftDeletes(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())
		trashed := func() []string {
			t.Helper()
			notes, err := model.Query[Note]().OnlyTrashed().Get(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return names(notes, noteTitle)
		}

		// Update leaves trashed rows as they are.
		if n, err := model.Query[Note]().Where("folder_id", "=", o.inbox.ID).Update(ctx, db.Values{"stars": 9}); err != nil || n != 2 {
			t.Errorf("Update changed %d notes (%v), want 2", n, err)
		}
		if stars, _ := model.Query[Note]().WithTrashed().Where("title", "=", "Beta").Value[int64](ctx, "stars"); stars != 5 {
			t.Errorf("Update set a trashed note's stars to %d", stars)
		}

		// Delete trashes the rows it matches, and touches updated_at.
		if n, err := model.Query[Note]().Where("title", "=", "Alpha").OrWhere("title", "=", "Beta").Delete(ctx); err != nil || n != 1 {
			t.Errorf("Delete trashed %d notes (%v), want 1", n, err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Beta", "Gone"}, trashed()); diff != "" {
			t.Errorf("the trashed notes differ (-want +got):\n%s", diff)
		}
		later := scopedClock(ctx, o.empty.UpdatedAt.Add(time.Hour))
		if _, err := model.Query[Folder]().Where("name", "=", "Empty").Delete(later); err != nil {
			t.Fatal(err)
		}
		empty, err := model.Query[Folder]().OnlyTrashed().Where("name", "=", "Empty").First(ctx)
		if err != nil || !empty.UpdatedAt.Equal(o.empty.UpdatedAt.Add(time.Hour)) || !empty.DeletedAt.Equal(empty.UpdatedAt) {
			t.Errorf("Delete stamped %+v (%v)", empty, err)
		}

		// Restore brings back the trashed rows it matches.
		if n, err := model.Query[Note]().Where("title", "=", "Alpha").Restore(ctx); err != nil || n != 1 {
			t.Errorf("Restore brought back %d notes (%v), want 1", n, err)
		}
		if diff := cmp.Diff([]string{"Beta", "Gone"}, trashed()); diff != "" {
			t.Errorf("the trashed notes differ (-want +got):\n%s", diff)
		}

		// ForceDelete removes the rows the query reads.
		if n, err := model.Query[Note]().OnlyTrashed().Where("title", "=", "Gone").ForceDelete(ctx); err != nil || n != 1 {
			t.Errorf("ForceDelete removed %d notes (%v), want 1", n, err)
		}
		if n, err := model.Query[Note]().Where("title", "=", "Beta").ForceDelete(ctx); err != nil || n != 0 {
			t.Errorf("ForceDelete removed %d trashed notes (%v) from a query that leaves them out", n, err)
		}
		if n, err := model.Query[Note]().WithTrashed().ForceDelete(ctx); err != nil || n != 4 {
			t.Errorf("ForceDelete removed %d notes (%v), want 4", n, err)
		}
		if n, _ := db.Table("trashtest_notes").On(conn).Count(ctx); n != 0 {
			t.Errorf("%d rows are left, want none", n)
		}
	})
}

func TestEachQueryOfAUnionChoosesItsTrashedRows(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, _ = trashable(t, conn)
		ctx := conn.Context(t.Context())
		notes := model.Query[Note]()

		for name, test := range map[string]struct {
			query *model.Builder[Note]
			want  []string
		}{
			"both with trashed": {
				notes.WithTrashed().Where("stars", ">=", 4).Union(notes.WithTrashed().Where("stars", "<=", 2)),
				[]string{"Alpha", "Beta", "Gone", "Old"},
			},
			"both only trashed": {
				notes.OnlyTrashed().Where("stars", ">=", 4).UnionAll(notes.OnlyTrashed().Where("stars", "<=", 2)),
				[]string{"Beta", "Gone"},
			},
			"one with trashed": {
				notes.WithTrashed().Where("stars", ">=", 4).Union(notes.Where("stars", "<=", 2)).OrderBy("title"),
				[]string{"Alpha", "Beta", "Gone", "Old"},
			},
			"one only trashed": {
				notes.Where("stars", "=", 3).UnionAll(notes.OnlyTrashed().Where("stars", "=", 5)),
				[]string{"Beta", "Gamma"},
			},
		} {
			got, err := test.query.Get(ctx)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if diff := cmp.Diff(test.want, names(got, noteTitle)); diff != "" {
				t.Errorf("%s's notes differ (-want +got):\n%s", name, diff)
			}
		}
	})
}

func TestAQuerysDeleteLeavesTrashedRowsAsTheyAre(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())
		at := *o.beta.DeletedAt
		later := scopedClock(ctx, at.Add(48*time.Hour))
		deletedAt := func(n Note) time.Time {
			t.Helper()
			fresh, err := model.Fresh(ctx, &n)
			if err != nil || fresh.DeletedAt == nil {
				t.Fatalf("%s is %+v (%v), want it trashed", n.Title, fresh, err)
			}
			return *fresh.DeletedAt
		}

		// With the trashed rows in the query, Delete trashes only the others.
		if n, err := model.Query[Note]().WithTrashed().Where("folder_id", "=", o.inbox.ID).Delete(later); err != nil || n != 2 {
			t.Errorf("Delete with trashed rows trashed %d notes (%v), want 2", n, err)
		}
		if got := deletedAt(o.beta); !got.Equal(at) {
			t.Errorf("Delete stamped a trashed note again, at %v, want it left at %v", got, at)
		}
		if got := deletedAt(o.alpha); !got.Equal(at.Add(48 * time.Hour)) {
			t.Errorf("Delete trashed a note at %v, want %v", got, at.Add(48*time.Hour))
		}

		// A query of only trashed rows has none left to trash.
		if n, err := model.Query[Note]().OnlyTrashed().Delete(later); err != nil || n != 0 {
			t.Errorf("Delete of only trashed rows trashed %d notes (%v), want none", n, err)
		}
		if got := deletedAt(o.gone); !got.Equal(at) {
			t.Errorf("Delete stamped a trashed note again, at %v, want it left at %v", got, at)
		}
		if _, err := model.Find[Note](ctx, o.old.ID); err != nil {
			t.Errorf("Delete of only trashed rows trashed a live note: %v", err)
		}
	})
}

func TestRelationshipsLeaveOutTrashedModels(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())

		inbox, err := model.Query[Folder]().
			With("notes", "latest_note", "labels", "stickers").
			WithCount("notes").
			WithExists("notes").
			WithSum("notes", "stars").
			WithMax("notes", "stars").
			Find(ctx, o.inbox.ID)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Gamma"}, names(inbox.Notes, noteTitle)); diff != "" {
			t.Errorf("the inbox's notes differ (-want +got):\n%s", diff)
		}
		if inbox.LatestNote == nil || inbox.LatestNote.Title != "Gamma" {
			t.Errorf("the inbox's latest note is %+v, want Gamma", inbox.LatestNote)
		}
		if diff := cmp.Diff([]string{"work"}, names(inbox.Labels, labelName)); diff != "" {
			t.Errorf("the inbox's labels differ (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"Urgent"}, names(inbox.Stickers, stickerText)); diff != "" {
			t.Errorf("the inbox's stickers differ (-want +got):\n%s", diff)
		}
		if inbox.NotesCount != 2 || !inbox.HasNotes || inbox.NotesStars != 4 || inbox.NotesMaxStars == nil || *inbox.NotesMaxStars != 3 {
			t.Errorf("the inbox's aggregates are count %d, exists %v, sum %d, max %v, want 2, true, 4, 3", inbox.NotesCount, inbox.HasNotes, inbox.NotesStars, inbox.NotesMaxStars)
		}

		// Aggregates of several models at once, and of a folder whose only
		// note is trashed.
		folders, err := model.Query[Folder]().
			WithCount("notes").WithExists("notes").WithSum("notes", "stars").WithMax("notes", "stars").
			With("latest_note").
			OrderBy("name").
			Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Empty", "Inbox"}, names(folders, folderName)); diff != "" {
			t.Fatalf("the folders differ (-want +got):\n%s", diff)
		}
		empty := folders[0]
		if empty.NotesCount != 0 || empty.HasNotes || empty.NotesStars != 0 || empty.NotesMaxStars != nil || empty.LatestNote != nil {
			t.Errorf("the empty folder's aggregates are count %d, exists %v, sum %d, max %v, latest %v, want none", empty.NotesCount, empty.HasNotes, empty.NotesStars, empty.NotesMaxStars, empty.LatestNote)
		}
		if folders[1].NotesCount != 2 || folders[1].NotesStars != 4 || *folders[1].NotesMaxStars != 3 {
			t.Errorf("the inbox's aggregates are count %d, sum %d, max %v, want 2, 4, 3", folders[1].NotesCount, folders[1].NotesStars, folders[1].NotesMaxStars)
		}
		if err := model.LoadCount(ctx, &o.empty, "notes"); err != nil || o.empty.NotesCount != 0 {
			t.Errorf("LoadCount counted %d (%v), want 0", o.empty.NotesCount, err)
		}
		if err := model.LoadExists(ctx, &o.empty, "notes"); err != nil || o.empty.HasNotes {
			t.Errorf("LoadExists found a trashed note (%v)", err)
		}
		if err := model.LoadMax(ctx, &o.inbox, "notes", "stars"); err != nil || o.inbox.NotesMaxStars == nil || *o.inbox.NotesMaxStars != 3 {
			t.Errorf("LoadMax read %v (%v), want 3", o.inbox.NotesMaxStars, err)
		}

		// Has, WhereHas, HasCount, and OrderByCount read live rows.
		for name, test := range map[string]struct {
			query *model.Builder[Folder]
			want  []string
		}{
			"Has":        {model.Query[Folder]().Has("notes"), []string{"Inbox"}},
			"DoesntHave": {model.Query[Folder]().DoesntHave("notes"), []string{"Empty"}},
			"WhereHas": {model.Query[Folder]().WhereHas("notes", func(q *model.Builder[Note]) *model.Builder[Note] {
				return q.Where("stars", ">", 3)
			}), nil},
			"WhereRelation": {model.Query[Folder]().WhereRelation("notes", "stars", ">", 3), nil},
			"HasCount":      {model.Query[Folder]().HasCount("notes", "=", 2), []string{"Inbox"}},
			"HasCount 3":    {model.Query[Folder]().HasCount("notes", ">=", 3), nil},
			"HasCount 0":    {model.Query[Folder]().HasCount("notes", "<", 2), []string{"Empty"}},
			"OrderByCount":  {model.Query[Folder]().OrderByCountDesc("notes").Limit(1), []string{"Inbox"}},
		} {
			got, err := test.query.Get(ctx)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if diff := cmp.Diff(test.want, names(got, folderName), cmpEmpty); diff != "" {
				t.Errorf("%s's folders differ (-want +got):\n%s", name, diff)
			}
		}

		// A belongs_to relationship to a trashed model holds nil.
		old, err := model.Query[Note]().With("folder").Find(ctx, o.old.ID)
		if err != nil || old.Folder != nil {
			t.Errorf("a note's trashed folder loaded as %+v (%v), want nil", old.Folder, err)
		}
		inFolder, err := model.Query[Note]().Has("folder").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Gamma"}, names(inFolder, noteTitle)); diff != "" {
			t.Errorf("the notes with a folder differ (-want +got):\n%s", diff)
		}

		// A through relationship skips trashed intermediate and related rows.
		main, err := model.Query[Desk]().With("notes").WithCount("notes").Find(ctx, o.main.ID)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Gamma"}, names(main.Notes, noteTitle)); diff != "" {
			t.Errorf("the desk's notes differ (-want +got):\n%s", diff)
		}
		if main.NotesCount != 2 {
			t.Errorf("the desk counts %d notes, want 2", main.NotesCount)
		}
		desks, err := model.Query[Desk]().Has("folders.notes").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Main"}, names(desks, deskName)); diff != "" {
			t.Errorf("the desks with notes differ (-want +got):\n%s", diff)
		}

		// Related reads live rows, and takes WithTrashed.
		related, err := model.Related[Note](&o.inbox, "notes").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Gamma"}, names(related, noteTitle)); diff != "" {
			t.Errorf("Related's notes differ (-want +got):\n%s", diff)
		}
		if n, err := model.Related[Note](&o.inbox, "notes").WithTrashed().Count(ctx); err != nil || n != 3 {
			t.Errorf("Related with trashed counted %d (%v), want 3", n, err)
		}

		// A morph_to relationship to a trashed model holds nil.
		stickers, err := model.Query[Sticker]().With("stickable").OrderBy("text").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(stickers) != 2 || stickers[0].Text != "Dusty" || stickers[0].Stickable != nil || stickers[1].Stickable == nil {
			t.Errorf("the stickers loaded as %+v, want Dusty without its trashed folder and Urgent with the inbox", stickers)
		}
		onLive, err := model.Query[Sticker]().Has("stickable").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Urgent"}, names(onLive, stickerText)); diff != "" {
			t.Errorf("the stickers on a live folder differ (-want +got):\n%s", diff)
		}
		if _, err := model.FindMorph[Stickable](ctx, "folder", o.archive.ID); !isNotFound(err) {
			t.Errorf("FindMorph of a trashed folder returned %v, want not found", err)
		}
	})
}

var cmpEmpty = cmp.Transformer("empty", func(list []string) []string {
	if len(list) == 0 {
		return nil
	}

	return list
})

func TestRelationshipClausesChooseTrashedModels(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())
		withTrashed := func(q *model.Builder[Note]) *model.Builder[Note] { return q.WithTrashed() }
		onlyTrashed := func(q *model.Builder[Note]) *model.Builder[Note] { return q.OnlyTrashed() }

		inbox, err := model.Query[Folder]().
			WithQuery("notes", withTrashed).
			WithCountQuery("notes", onlyTrashed).
			Find(ctx, o.inbox.ID)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Beta", "Gamma"}, names(inbox.Notes, noteTitle)); diff != "" {
			t.Errorf("the inbox's notes with trashed differ (-want +got):\n%s", diff)
		}
		if inbox.NotesCount != 1 {
			t.Errorf("the inbox counts %d trashed notes, want 1", inbox.NotesCount)
		}

		for name, test := range map[string]struct {
			query *model.Builder[Folder]
			want  []string
		}{
			"WhereHas only trashed":   {model.Query[Folder]().WhereHas("notes", onlyTrashed), []string{"Empty", "Inbox"}},
			"WhereDoesntHave trashed": {model.Query[Folder]().WhereDoesntHave("notes", withTrashed), nil},
			"WhereHasCount":           {model.Query[Folder]().WhereHasCount("notes", "=", 3, withTrashed), []string{"Inbox"}},
			"WhereHas on trashed parents": {
				model.Query[Folder]().OnlyTrashed().WhereHas("notes", func(q *model.Builder[Note]) *model.Builder[Note] {
					return q.Where("title", "=", "Old")
				}),
				[]string{"Archive"},
			},
		} {
			got, err := test.query.Get(ctx)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if diff := cmp.Diff(test.want, names(got, folderName), cmpEmpty); diff != "" {
				t.Errorf("%s's folders differ (-want +got):\n%s", name, diff)
			}
		}

		// A note's trashed folder loads when the clauses ask for it.
		old, err := model.Query[Note]().
			WithQuery("folder", func(q *model.Builder[Folder]) *model.Builder[Folder] { return q.WithTrashed() }).
			Find(ctx, o.old.ID)
		if err != nil || old.Folder == nil || old.Folder.Name != "Archive" {
			t.Errorf("a note's trashed folder loaded as %+v (%v), want Archive", old.Folder, err)
		}

		// And a sticker's, through a morph_to relationship.
		dusty, err := model.Query[Sticker]().
			WithQuery("stickable", func(q *model.Builder[Folder]) *model.Builder[Folder] { return q.WithTrashed() }).
			Where("text", "=", "Dusty").
			First(ctx)
		if err != nil || dusty.Stickable == nil {
			t.Errorf("a sticker's trashed folder loaded as %+v (%v), want Archive", dusty.Stickable, err)
		}
		onTrashed, err := model.Query[Sticker]().
			WhereHas("stickable", func(q *model.Builder[Folder]) *model.Builder[Folder] { return q.OnlyTrashed() }).
			Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Dusty"}, names(onTrashed, stickerText)); diff != "" {
			t.Errorf("the stickers on a trashed folder differ (-want +got):\n%s", diff)
		}
	})
}

func TestARelationshipsScopeChoosesTrashedModels(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())

		inbox, err := model.Query[Folder]().
			With("trashed_notes", "all_notes", "latest_of_all").
			WithCount("all_notes").
			Find(ctx, o.inbox.ID)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Beta"}, names(inbox.TrashedNotes, noteTitle)); diff != "" {
			t.Errorf("the notes of a scope with OnlyTrashed differ (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"Alpha", "Beta", "Gamma"}, names(inbox.AllNotes, noteTitle)); diff != "" {
			t.Errorf("the notes of a scope with WithTrashed differ (-want +got):\n%s", diff)
		}
		if inbox.AllNotesCount != 3 {
			t.Errorf("the scope with WithTrashed counts %d notes, want 3", inbox.AllNotesCount)
		}

		// Gone is the newest note of Empty, and it's trashed.
		empty, err := model.Query[Folder]().With("latest_of_all", "latest_note").Find(ctx, o.empty.ID)
		if err != nil {
			t.Fatal(err)
		}
		if empty.LatestOfAll == nil || empty.LatestOfAll.Title != "Gone" || empty.LatestNote != nil {
			t.Errorf("of_many picked %+v with trashed notes and %+v without, want Gone and none", empty.LatestOfAll, empty.LatestNote)
		}

		for name, test := range map[string]struct {
			query *model.Builder[Folder]
			want  []string
		}{
			"Has":        {model.Query[Folder]().Has("trashed_notes"), []string{"Empty", "Inbox"}},
			"DoesntHave": {model.Query[Folder]().DoesntHave("all_notes"), nil},
			"HasCount":   {model.Query[Folder]().HasCount("all_notes", "=", 3), []string{"Inbox"}},
			"OrderByCountDesc": {
				model.Query[Folder]().OrderByCountDesc("all_notes").Limit(1), []string{"Inbox"},
			},
			"WhereRelation": {model.Query[Folder]().WhereRelation("trashed_notes", "title", "=", "Gone"), []string{"Empty"}},
		} {
			got, err := test.query.Get(ctx)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if diff := cmp.Diff(test.want, names(got, folderName), cmpEmpty); diff != "" {
				t.Errorf("%s's folders differ (-want +got):\n%s", name, diff)
			}
		}

		related, err := model.Related[Note](&o.inbox, "trashed_notes").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Beta"}, names(related, noteTitle)); diff != "" {
			t.Errorf("Related's notes differ (-want +got):\n%s", diff)
		}

		// The clauses of a query choose over the scope.
		inbox, err = model.Query[Folder]().
			WithQuery("trashed_notes", func(q *model.Builder[Note]) *model.Builder[Note] { return q.WithTrashed() }).
			Find(ctx, o.inbox.ID)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Beta", "Gamma"}, names(inbox.TrashedNotes, noteTitle)); diff != "" {
			t.Errorf("the notes that the clauses chose differ (-want +got):\n%s", diff)
		}
	})
}

func TestAJoinToAnotherTableWithDeletedAtReadsTheModelsOwnColumn(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, _ = trashable(t, conn)
		ctx := conn.Context(t.Context())
		joined := model.Query[Note]().Join("trashtest_folders", "trashtest_folders.id", "=", "trashtest_notes.folder_id")

		// Old is live in a trashed folder, and Beta and Gone are trashed in
		// live folders: the condition is on the notes' deleted_at only.
		for name, test := range map[string]struct {
			query *model.Builder[Note]
			want  []string
		}{
			"join":              {joined, []string{"Alpha", "Gamma", "Old"}},
			"join only trashed": {joined.OnlyTrashed(), []string{"Beta", "Gone"}},
			"left join": {
				model.Query[Note]().LeftJoin("trashtest_folders", "trashtest_folders.id", "=", "trashtest_notes.folder_id").
					WhereRaw("trashtest_folders.deleted_at is not null"),
				[]string{"Old"},
			},
		} {
			got, err := test.query.Get(ctx)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if diff := cmp.Diff(test.want, names(got, noteTitle)); diff != "" {
				t.Errorf("%s's notes differ (-want +got):\n%s", name, diff)
			}
		}
		if n, err := joined.Count(ctx); err != nil || n != 3 {
			t.Errorf("the join counts %d notes (%v), want 3", n, err)
		}
	})
}

func TestRouteLookupsLeaveOutTrashedModels(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())
		beta := request{ctx, map[string]string{"note": strconv.FormatInt(o.beta.ID, 10), "title": "Beta"}}

		if _, err := model.FromRoute[Note](beta, "note"); !isNotFound(err) {
			t.Errorf("FromRoute of a trashed note returned %v, want not found", err)
		}
		if _, err := model.FromRouteBy[Note](beta, "title", "title"); !isNotFound(err) {
			t.Errorf("FromRouteBy of a trashed note returned %v, want not found", err)
		}
		if found, err := model.Query[Note]().OnlyTrashed().FromRoute(beta, "note"); err != nil || found.Title != "Beta" {
			t.Errorf("FromRoute of only trashed notes found %+v (%v), want Beta", found, err)
		}
		if found, err := model.Query[Note]().WithTrashed().FromRouteBy(beta, "title", "title"); err != nil || found.ID != o.beta.ID {
			t.Errorf("FromRouteBy with trashed notes found %+v (%v), want Beta", found, err)
		}

		// A nested route finds a trashed note only among its folder's.
		if found, err := model.Related[Note](&o.inbox, "trashed_notes").FromRoute(beta, "note"); err != nil || found.Title != "Beta" {
			t.Errorf("FromRoute through a relationship of trashed notes found %+v (%v), want Beta", found, err)
		}
		if _, err := model.Related[Note](&o.empty, "trashed_notes").FromRoute(beta, "note"); !isNotFound(err) {
			t.Errorf("FromRoute through another folder's trashed notes returned %v, want not found", err)
		}
	})
}

func TestJoinRowWritesReachTheJoinRowsOfTrashedModels(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())
		joined := func() []int64 {
			t.Helper()
			ids, err := db.Table("trashtest_folder_label").On(conn).OrderBy("label_id").Pluck[int64](ctx, "label_id")
			if err != nil {
				t.Fatal(err)
			}
			return ids
		}

		// The relationship reads only the live label, but a write of its join
		// table works on every join row, with or without a scope.
		for _, relation := range []string{"labels", "named_labels"} {
			inbox, err := model.Query[Folder]().With(relation).Find(ctx, o.inbox.ID)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff([]string{"work"}, names(slices.Concat(inbox.Labels, inbox.NamedLabels), labelName)); diff != "" {
				t.Errorf("the folder's %s differ (-want +got):\n%s", relation, diff)
			}
			if _, err := model.Sync(ctx, &o.inbox, relation, []int64{o.work.ID}); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff([]int64{o.work.ID}, joined()); diff != "" {
				t.Errorf("the join rows after Sync on %s differ (-want +got):\n%s", relation, diff)
			}
			if err := model.Attach(ctx, &o.inbox, relation, o.home.ID); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestWritesOfATrashedModel(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())

		// Refresh and Fresh read a trashed model's row.
		if err := model.Delete(ctx, &o.alpha); err != nil {
			t.Fatal(err)
		}
		fresh, err := model.Fresh(ctx, &o.alpha)
		if err != nil || !model.Trashed(&fresh) {
			t.Errorf("Fresh of a trashed note returned %+v (%v)", fresh, err)
		}
		stale := Note{ID: o.alpha.ID}
		if err := model.Refresh(ctx, &stale); err != nil || stale.Title != "Alpha" || !model.Trashed(&stale) {
			t.Errorf("Refresh of a trashed note read %+v (%v)", stale, err)
		}

		// Update and Save write it, with or without an Updated listener.
		if err := model.Update(ctx, &o.alpha, db.Values{"stars": 7}); err != nil {
			t.Errorf("Update of a trashed note returned %v", err)
		}
		listening := withEvents(ctx, []event.Listener{event.Listen(func(context.Context, model.Updated[Note]) error { return nil })})
		o.alpha.Stars = 8
		if err := model.Save(listening, &o.alpha); err != nil || !model.Trashed(&o.alpha) {
			t.Errorf("Save of a trashed note returned %v and left DeletedAt %v", err, o.alpha.DeletedAt)
		}
		if stars, _ := model.Query[Note]().OnlyTrashed().Where("title", "=", "Alpha").Value[int64](ctx, "stars"); stars != 8 {
			t.Errorf("the trashed note has %d stars, want 8", stars)
		}

		// Destroy skips the keys of trashed models.
		deleted, err := model.Destroy[Note](ctx, o.alpha.ID, o.beta.ID, o.gamma.ID)
		if err != nil || deleted != 1 {
			t.Errorf("Destroy deleted %d notes (%v), want 1", deleted, err)
		}

		// A copy to insert isn't trashed.
		if copied := model.Replicate(o.beta); copied.DeletedAt != nil || copied.ID != 0 {
			t.Errorf("Replicate kept %+v", copied)
		}
	})
}

func TestFindAllLeavesOutTrashedModels(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())

		found, err := model.FindAll(ctx, reflect.TypeFor[Note](), []any{o.alpha.ID, o.beta.ID, o.gamma.ID})
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]string{"Alpha", "Gamma"}, names(found.Interface().([]Note), noteTitle)); diff != "" {
			t.Errorf("the notes FindAll read differ (-want +got):\n%s", diff)
		}
	})
}

func TestRulesCountTrashedRowsUnlessToldNotTo(t *testing.T) {
	each(t, func(t *testing.T, conn *db.DB) {
		conn, o := trashable(t, conn)
		ctx := conn.Context(t.Context())
		failed := func(err error) bool {
			t.Helper()
			var failure *validation.Failure
			if err != nil && !errors.As(err, &failure) {
				t.Fatal(err)
			}

			return err != nil
		}
		title := validation.Field{Path: "title", Value: "Beta", Present: true}
		id := validation.Field{Path: "note_id", Value: o.beta.ID, Present: true}

		// The unique index still holds a trashed row's title.
		if !failed(model.Unique[Note]().Validate(ctx, title)) {
			t.Error("Unique passed a title that a trashed note has")
		}
		if failed(model.Unique[Note]().WithoutTrashed().Validate(ctx, title)) {
			t.Error("Unique without trashed failed a title that only a trashed note has")
		}
		if failed(model.Exists[Note]().Validate(ctx, id)) {
			t.Error("Exists failed the ID of a trashed note")
		}
		if !failed(model.Exists[Note]().WithoutTrashed().Validate(ctx, id)) {
			t.Error("Exists without trashed passed the ID of a trashed note")
		}
	})
}

func TestSoftDeleteMistakesPanic(t *testing.T) {
	for name, fn := range map[string]func(){
		"WithTrashed":     func() { model.Query[Desk]().WithTrashed() },
		"OnlyTrashed":     func() { model.Query[Desk]().OnlyTrashed() },
		"Restore":         func() { _ = model.Restore(t.Context(), &Desk{ID: 1}) },
		"Builder.Restore": func() { _, _ = model.Query[Desk]().Restore(t.Context()) },
		"WithoutTrashed":  func() { model.Unique[Desk]("name").WithoutTrashed() },
		"WithTrashed after Union": func() {
			model.Query[Note]().Union(model.Query[Note]()).WithTrashed()
		},
		"OnlyTrashed after UnionAll": func() {
			model.Query[Note]().UnionAll(model.Query[Note]()).OnlyTrashed()
		},
		"a Restoring method that isn't the hook's": func() { model.Query[badRestoring]() },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("it didn't panic")
				}
			}()
			fn()
		})
	}

	if model.Trashed(&Desk{}) {
		t.Error("Trashed reports a model without DeletedAt")
	}
}

// Trashable holds DeletedAt for the models that embed it.
type Trashable struct {
	DeletedAt *time.Time
}

type Leaflet struct {
	ID    int64
	Title string
	*Trashable
}

func TestTrashedReadsAnEmbeddedDeletedAtWithoutChangingTheModel(t *testing.T) {
	blank := Leaflet{ID: 1}
	if model.Trashed(&blank) {
		t.Error("Trashed reports a model whose embedded pointer is nil")
	}
	if blank.Trashable != nil {
		t.Errorf("Trashed set the model's embedded pointer to %+v, want it left nil", blank.Trashable)
	}

	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if trashed := (Leaflet{ID: 2, Trashable: &Trashable{DeletedAt: &at}}); !model.Trashed(&trashed) {
		t.Error("Trashed doesn't report a model whose embedded DeletedAt is set")
	}
	if live := (Leaflet{ID: 3, Trashable: &Trashable{}}); model.Trashed(&live) {
		t.Error("Trashed reports a model whose embedded DeletedAt is nil")
	}
}

type valueDeletedAt struct {
	ID        int64
	DeletedAt time.Time
}

type nullDeletedAt struct {
	ID         int64
	ArchivedAt sql.NullTime `db:"deleted_at"`
}

type renamedDeletedAt struct {
	ID        int64
	DeletedAt *time.Time `db:"removed_at"`
}

// archivedAt soft deletes: its field isn't called DeletedAt, but it has the
// column and the type.
type archivedAt struct {
	ID         int64
	ArchivedAt *time.Time `db:"deleted_at"`
}

func TestAFieldThatLooksLikeDeletedAtButCantSoftDeletePanics(t *testing.T) {
	for want, fn := range map[string]func(){
		"model: valueDeletedAt.DeletedAt is a time.Time, but a model soft deletes with a field `DeletedAt *time.Time`":                                    func() { model.Query[valueDeletedAt]() },
		"model: nullDeletedAt.ArchivedAt has the column `deleted_at` and is a sql.NullTime, but a model soft deletes with a field `DeletedAt *time.Time`": func() { model.Query[nullDeletedAt]() },
		"model: renamedDeletedAt.DeletedAt has the column `removed_at`, but a model soft deletes with the column `deleted_at`":                            func() { model.Query[renamedDeletedAt]() },
	} {
		func() {
			defer func() {
				if got, _ := recover().(string); !strings.Contains(got, want) {
					t.Errorf("the panic is %q, want it to contain %q", got, want)
				}
			}()
			fn()
		}()
	}

	if !model.Trashed(&archivedAt{ID: 1, ArchivedAt: new(time.Now())}) {
		t.Error("a *time.Time field with the column deleted_at doesn't soft delete")
	}
}

type badRestoring struct {
	ID        int64
	DeletedAt *time.Time
}

func (*badRestoring) Restoring() {}
