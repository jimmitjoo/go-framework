// Package hooks lets the framework's packages reach behavior of other
// packages that applications don't call. The package that owns each
// behavior sets its variable in an init function.
package hooks

import (
	"context"
	"reflect"

	"go.laravel.com/db"
)

// OnlyEvents returns a copy of listener, an event.Listener, that receives
// only the events whose type accepts reports true for, among the events its
// type receives, so a listener for any receives the events of types known
// only by reflection. The dispatcher calls accepts once for each event type
// it dispatches, and HasListeners reports false for the types accepts
// rejects. Package event sets it.
var OnlyEvents func(listener any, accepts func(event reflect.Type) bool) any

// ModelScope returns a function that adds to a query of the model type t the
// clauses of t's method called name, which takes and returns a
// *model.Builder of t, such as SearchIndexed. The function wraps the
// method's conditions in parentheses, as model.Builder.Scope does. For a
// model that soft deletes, it also leaves out the soft deleted rows, unless
// the method calls WithTrashed or OnlyTrashed. It returns an error when t has
// no method called name with that signature. Package model sets it.
var ModelScope func(t reflect.Type, name string) (func(q *db.Query) *db.Query, error)

// ModelWithoutTrashed returns q, a query of the table of the model type t,
// without the model's soft deleted rows, or q itself when the model doesn't
// soft delete. Package model sets it.
var ModelWithoutTrashed func(t reflect.Type, q *db.Query) *db.Query

// ModelRows returns the models of type t whose column is one of keys, read
// through t's method called name, which takes and returns a *model.Builder
// of t, such as SearchIndexed, so the method's eager loads apply. It returns
// a []t. Package model sets it.
var ModelRows func(ctx context.Context, t reflect.Type, name, column string, keys []any) (reflect.Value, error)
