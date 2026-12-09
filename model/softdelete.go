package model

import (
	"context"
	"fmt"
	"reflect"

	"go.laravel.com/db"
)

// trashedMode is which rows a query of a model that soft deletes reads.
type trashedMode uint8

const (
	// withoutTrashed leaves out the rows whose deleted_at is set.
	withoutTrashed trashedMode = iota
	// withTrashed reads every row.
	withTrashed
	// onlyTrashed reads only the rows whose deleted_at is set.
	onlyTrashed
)

// softDeletes reports whether the model has a DeletedAt *time.Time field,
// so that deleting it sets deleted_at and leaves its row.
func (s *schema) softDeletes() bool {
	return s.deletedAt != nil
}

// requireSoftDeletes panics when the model has no DeletedAt field, naming
// the operation that needs it.
func (s *schema) requireSoftDeletes(operation string) {
	if !s.softDeletes() {
		panic(fmt.Sprintf("model: `%s` reads or writes `deleted_at`, but %s doesn't soft delete: add a field `DeletedAt *time.Time` and the column with `table.SoftDeletes()`", operation, s.name))
	}
}

// notSoftDeleting returns the message for f, a field of the model t that is
// called DeletedAt or has the column deleted_at, but not both the column and
// the type that soft deleting reads. Without it, the model's Delete would
// remove rows that its author meant to keep.
func notSoftDeleting(t reflect.Type, f reflect.StructField, column string) string {
	const fix = "or rename the field and its column if the model shouldn't soft delete"
	switch {
	case column != "deleted_at":
		return fmt.Sprintf("model: %s.%s has the column `%s`, but a model soft deletes with the column `deleted_at`: remove the name from the field's `db` tag, %s", t.Name(), f.Name, column, fix)
	case f.Name != "DeletedAt":
		return fmt.Sprintf("model: %s.%s has the column `deleted_at` and is a %s, but a model soft deletes with a field `DeletedAt *time.Time`: change the field's type to `*time.Time`, %s", t.Name(), f.Name, f.Type, fix)
	}

	return fmt.Sprintf("model: %s.%s is a %s, but a model soft deletes with a field `DeletedAt *time.Time`: change the field's type to `*time.Time`, %s", t.Name(), f.Name, f.Type, fix)
}

// trashed returns q, a query that reads the model's table, with the
// condition on deleted_at that mode asks for. The conditions q already has
// are grouped first, so an OrWhere among them can't let other rows in. A
// model that doesn't soft delete has no condition to add.
func (s *schema) trashed(q *db.Query, mode trashedMode) *db.Query {
	if !s.softDeletes() || mode == withTrashed {
		return q
	}
	column := s.table + "." + s.deletedAt.Column

	return q.Scope(func(q *db.Query) *db.Query {
		if mode == onlyTrashed {
			return q.WhereNotNull(column)
		}

		return q.WhereNull(column)
	})
}

// constrained returns q, a query of the model's rows that a relationship
// reads, with query's clauses, and what they load. The query leaves out
// trashed rows unless the clauses called WithTrashed or OnlyTrashed.
func (s *schema) constrained(q *db.Query, query constraint) (*db.Query, loading) {
	if query == nil {
		return s.trashed(q, withoutTrashed), loading{}
	}
	q, l, mode := query(q)

	return s.trashed(q, mode), l
}

// scoped returns the builder's query with its condition on deleted_at,
// which every read and write of the builder runs.
func (b *Builder[T]) scoped() *db.Query {
	return b.schema.trashed(b.query, b.trashed)
}

// applied returns a builder of q, a query that already has the builder's
// condition on deleted_at.
func (b *Builder[T]) applied(q *db.Query) *Builder[T] {
	c := b.with(q)
	c.trashed = withTrashed

	return c
}

// anyRow starts a query of T's rows, soft deleted or not, for a write of a
// model the program already holds.
func anyRow[T any]() *Builder[T] {
	b := Query[T]()
	b.trashed = withTrashed

	return b
}

// WithTrashed includes soft deleted models in the query's results:
//
//	posts, err := model.Query[Post]().WithTrashed().Get(ctx)
//
// Inside the clauses of [Builder.WithQuery], [Builder.WhereHas], and the
// other relationship methods, it includes the soft deleted related models.
// Each query of a union chooses its own rows, so call WithTrashed on the
// queries before [Builder.Union] combines them. WithTrashed panics if T has
// no DeletedAt field, or if it's called after Union or UnionAll.
func (b *Builder[T]) WithTrashed() *Builder[T] {
	return b.reading(withTrashed, "WithTrashed")
}

// OnlyTrashed limits the query to soft deleted models:
//
//	trashed, err := model.Query[Post]().OnlyTrashed().Latest("deleted_at").Get(ctx)
//
// OnlyTrashed panics if T has no DeletedAt field, or if it's called after
// [Builder.Union] or [Builder.UnionAll], as [Builder.WithTrashed] does.
func (b *Builder[T]) OnlyTrashed() *Builder[T] {
	return b.reading(onlyTrashed, "OnlyTrashed")
}

func (b *Builder[T]) reading(mode trashedMode, operation string) *Builder[T] {
	b.schema.requireSoftDeletes(operation)
	if b.unioned {
		panic(fmt.Sprintf("model: `%s` was called after `Union`, where it can't reach the queries the union combines: call `%[1]s` on each query of %s before combining them", operation, b.schema.name))
	}
	c := *b
	c.trashed = mode

	return &c
}

// Restore clears deleted_at on every soft deleted row the query matches,
// directly in the database without loading models, running hooks, or
// dispatching events, and returns the number of restored rows:
//
//	restored, err := model.Query[Post]().Where("user_id", "=", user.ID).Restore(ctx)
//
// Like [Builder.Update], Restore sets updated_at when T has an UpdatedAt
// field. Restore panics if T has no DeletedAt field.
func (b *Builder[T]) Restore(ctx context.Context) (int64, error) {
	b.schema.requireSoftDeletes("Restore")
	ctx = b.context(ctx)
	values := b.schema.touched(ctx, db.Values{b.schema.deletedAt.Column: nil})

	return b.schema.trashed(b.query, onlyTrashed).Update(ctx, values)
}

// ForceDelete removes every matching row from the database, without loading
// models, running hooks, or dispatching events, and returns the number of
// removed rows. Like any other query of a model that soft deletes, it leaves
// soft deleted rows alone unless the query calls [Builder.WithTrashed] or
// [Builder.OnlyTrashed], so this removes the rows that were soft deleted over
// a month ago:
//
//	removed, err := model.Query[Post]().OnlyTrashed().Where("deleted_at", "<", monthAgo).ForceDelete(ctx)
//
// For a model without a DeletedAt field, ForceDelete is [Builder.Delete].
func (b *Builder[T]) ForceDelete(ctx context.Context) (int64, error) {
	return b.scoped().Delete(b.context(ctx))
}

// Trashed reports whether m is soft deleted: whether its DeletedAt field
// holds a time. It reports false for a model without a DeletedAt field.
// Trashed only reads m.
func Trashed[T any](m *T) bool {
	s := schemaOf[T]()
	if !s.softDeletes() || m == nil {
		return false
	}
	// Field.Value would allocate a nil embedded pointer on the way to the
	// field, which changes the caller's model.
	v := reflect.ValueOf(m).Elem()
	for i, x := range s.deletedAt.Index {
		if i > 0 && v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return false
			}
			v = v.Elem()
		}
		v = v.Field(x)
	}

	return !v.IsNil()
}

// Restore clears DeletedAt on a soft deleted model and its row, so queries
// return it again, and sets UpdatedAt when T has it. If the row no longer
// exists, or isn't soft deleted, Restore returns [*db.NotFoundError] and
// leaves the row and m as they are, as [Delete] does for a model that is
// already soft deleted. If *T implements
// [RestoringHook], Restoring runs inside a transaction with the update.
// Restore then dispatches a [Restored] event:
//
//	post, err := model.Query[Post]().OnlyTrashed().Find(ctx, id)
//	if err != nil {
//		return web.Fail(err)
//	}
//	err = model.Restore(ctx, &post)
//
// Restore returns an error if m has a zero ID, and panics if T has no
// DeletedAt field.
func Restore[T any](ctx context.Context, m *T) error {
	s := writeSchema[T]("Restore")
	s.requireSoftDeletes("Restore")
	v := reflect.ValueOf(m).Elem()
	if err := s.requireID(v, "Restore"); err != nil {
		return err
	}
	restore := func(ctx context.Context) error {
		if err := s.untrash(ctx, v); err != nil {
			return err
		}

		return dispatcher(ctx).Dispatch(ctx, Restored[T]{Model: *m})
	}

	hook, ok := any(m).(RestoringHook)
	if !ok {
		return restore(ctx)
	}

	return db.Transaction(ctx, func(ctx context.Context) error {
		if err := hook.Restoring(ctx); err != nil {
			return err
		}

		return restore(ctx)
	})
}

// ForceDelete removes m's row from the database even when T soft deletes,
// whether or not m is already soft deleted. If the row no longer exists,
// ForceDelete returns [*db.NotFoundError].
//
// If *T implements [ForceDeletingHook], ForceDeleting runs first, then
// Deleting if *T implements [DeletingHook], both inside a transaction with
// the delete. ForceDelete then dispatches a [Deleted] event followed by a
// [ForceDeleted] event, so a listener can tell a removed row from a soft
// deleted one. For a model without a DeletedAt field, ForceDelete does what
// [Delete] does, with the extra hook and event.
//
// ForceDelete returns an error if m has a zero ID, before it runs a hook, so
// a ForceDeleting hook that removes a model's files never runs for a model
// that was never saved.
func ForceDelete[T any](ctx context.Context, m *T) error {
	s := writeSchema[T]("ForceDelete")
	if err := s.requireID(reflect.ValueOf(m).Elem(), "ForceDelete"); err != nil {
		return err
	}
	remove := func(ctx context.Context) error {
		if err := s.remove(ctx, reflect.ValueOf(m).Elem()); err != nil {
			return err
		}
		if err := dispatcher(ctx).Dispatch(ctx, Deleted[T]{Model: *m}); err != nil {
			return err
		}

		return dispatcher(ctx).Dispatch(ctx, ForceDeleted[T]{Model: *m})
	}

	forcing, isForcing := any(m).(ForceDeletingHook)
	deleting, isDeleting := any(m).(DeletingHook)
	if !isForcing && !isDeleting {
		return remove(ctx)
	}

	return db.Transaction(ctx, func(ctx context.Context) error {
		if isForcing {
			if err := forcing.ForceDeleting(ctx); err != nil {
				return err
			}
		}
		if isDeleting {
			if err := deleting.Deleting(ctx); err != nil {
				return err
			}
		}

		return remove(ctx)
	})
}

// remove deletes the row of the model that v holds, and returns a
// [*db.NotFoundError] when it has none.
func (s *schema) remove(ctx context.Context, v reflect.Value) error {
	deleted, err := db.Table(s.table).Where(s.key.Column, "=", s.keyOf(v)).Delete(ctx)
	if err != nil {
		return err
	}
	if deleted == 0 {
		return &db.NotFoundError{Table: s.table}
	}

	return nil
}

// trash sets deleted_at, and updated_at when the model has it, on the row
// of the model that v holds, and on the model. It returns a
// [*db.NotFoundError] when the model has no row, or its row is already
// trashed.
func (s *schema) trash(ctx context.Context, v reflect.Value) error {
	at := stampTime(ctx)
	values := db.Values{s.deletedAt.Column: at}
	if s.updatedAt != nil {
		values[s.updatedAt.Column] = at
	}
	trashed, err := db.Table(s.table).
		Where(s.key.Column, "=", s.keyOf(v)).
		WhereNull(s.deletedAt.Column).
		Update(ctx, values)
	if err != nil {
		return err
	}
	if trashed == 0 {
		return &db.NotFoundError{Table: s.table}
	}
	stamp(v, s.deletedAt, at, false)
	stamp(v, s.updatedAt, at, false)

	return nil
}

// untrash clears deleted_at, and sets updated_at when the model has it, on
// the row of the model that v holds, and on the model. It returns a
// [*db.NotFoundError] when the model has no row, or its row isn't trashed.
func (s *schema) untrash(ctx context.Context, v reflect.Value) error {
	at := stampTime(ctx)
	values := db.Values{s.deletedAt.Column: nil}
	if s.updatedAt != nil {
		values[s.updatedAt.Column] = at
	}
	restored, err := db.Table(s.table).
		Where(s.key.Column, "=", s.keyOf(v)).
		WhereNotNull(s.deletedAt.Column).
		Update(ctx, values)
	if err != nil {
		return err
	}
	if restored == 0 {
		return &db.NotFoundError{Table: s.table}
	}
	s.deletedAt.Value(v).SetZero()
	stamp(v, s.updatedAt, at, false)

	return nil
}
