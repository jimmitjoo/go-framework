package notification

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"reflect"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/internal/scope"
	"go.laravel.com/model"
	"go.laravel.com/schema"
)

const (
	databaseChannel = "database"
	// tableName is where the database channel keeps notifications.
	tableName = "notifications"
)

// DatabaseMessage is the row that the database channel stores for one
// notifiable, built from [Messages.Database].
type DatabaseMessage struct {
	// ID is the notification's UUID, which is also its ID in a
	// [BroadcastMessage] built for the same notifiable.
	ID string `json:"id"`
	// Type names the notification, such as "InvoicePaid".
	Type string `json:"type"`
	// Data holds the encoded JSON object from [Messages.Database].
	Data jsontext.Value `json:"data"`
}

// JSON decodes the message's data into a value of type T:
//
//	data, err := message.JSON[InvoicePaidData]()
func (m DatabaseMessage) JSON[T any]() (T, error) {
	return decode[T](m.Data)
}

// DatabaseRoute identifies the model that owns a stored notification by its
// morph name and key.
type DatabaseRoute struct {
	// Type is the model's morph name, as model.MorphName returns it.
	Type string `json:"type"`
	// ID is the model's key in text form.
	ID string `json:"id"`
}

// newDatabaseChannel returns the channel that stores notifications in the
// notifications table of the database that ctx carries, so a notification
// sent inside a transaction is stored by that transaction.
func newDatabaseChannel() Channel {
	return NewChannel(databaseChannel, databaseRoute, func(ctx context.Context, route DatabaseRoute, message DatabaseMessage) error {
		now := stampTime(ctx)
		// A queued delivery that runs again has the same ID, so it stores
		// nothing new.
		_, err := db.Table(tableName).InsertOrIgnore(ctx, db.Values{
			"id":              message.ID,
			"type":            message.Type,
			"notifiable_type": route.Type,
			"notifiable_id":   route.ID,
			"data":            string(message.Data),
			"created_at":      now,
			"updated_at":      now,
		})

		return err
	})
}

// databaseRoute returns the morph name and key of notifiable, a model or a
// pointer to one, or the zero route for a model that has no key yet. It
// panics for anything else, since only a model can own stored notifications.
func databaseRoute(notifiable any) DatabaseRoute {
	v := reflect.ValueOf(notifiable)
	for v.IsValid() && v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if !v.IsValid() {
		return DatabaseRoute{}
	}
	key, err := model.KeyField(v.Type())
	if err != nil {
		panic(fmt.Sprintf("notification: %T can't receive the database channel, which stores notifications for a model: %v", notifiable, err))
	}
	id := v.FieldByIndex(key.Index)
	if id.IsZero() {
		return DatabaseRoute{}
	}

	return DatabaseRoute{Type: model.MorphNameOf(v.Type()), ID: fmt.Sprint(id.Interface())}
}

func stampTime(ctx context.Context) time.Time {
	return scope.Now(ctx).UTC().Truncate(db.From(ctx).TimePrecision())
}

// DatabaseNotification is a notification stored by the database channel. It
// is a model, so the model package's functions read, update, and delete it:
//
//	unread, err := notification.For(&user).Scope(notification.Unread).Get(r)
type DatabaseNotification struct {
	// ID is the notification's UUID.
	ID string `json:"id"`
	// Type names the notification, such as "InvoicePaid".
	Type string `json:"type"`
	// NotifiableType is the morph name of the model that owns the
	// notification.
	NotifiableType string `json:"-"`
	// NotifiableID is the key of the model that owns the notification, in
	// text form.
	NotifiableID string `json:"-"`
	// Data holds the JSON object from [Messages.Database]. Decode it with
	// [DatabaseNotification.JSON], or filter on it with the query builder's
	// JSON clauses, such as WhereEq("data->invoice_id", 7).
	Data db.JSON[jsontext.Value] `json:"data"`
	// ReadAt is when the notification was marked as read, or nil while it's
	// unread.
	ReadAt    *time.Time `json:"read_at"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// TableName returns "notifications".
func (DatabaseNotification) TableName() string {
	return tableName
}

// Read reports whether the notification was marked as read.
func (n DatabaseNotification) Read() bool {
	return n.ReadAt != nil
}

// JSON decodes the notification's data into a value of type T:
//
//	data, err := stored.JSON[InvoicePaidData]()
func (n DatabaseNotification) JSON[T any]() (T, error) {
	return decode[T](n.Data.V)
}

func decode[T any](data jsontext.Value) (T, error) {
	var value T
	err := json.Unmarshal(data, &value)

	return value, err
}

// For returns a query for the stored notifications of notifiable, a model or
// a pointer to one. Like any model query, it has no order until you give it
// one:
//
//	stored, err := notification.For(&user).Latest("created_at").Limit(20).Get(r)
//	count, err := notification.For(&user).Scope(notification.Unread).Count(r)
//	deleted, err := notification.For(&user).Scope(notification.Read).Delete(r)
//
// For panics if notifiable isn't a model.
func For(notifiable any) *model.Builder[DatabaseNotification] {
	route := databaseRoute(notifiable)

	return model.Query[DatabaseNotification]().
		WhereEq("notifiable_type", route.Type).
		WhereEq("notifiable_id", route.ID)
}

// Unread is a scope that keeps the notifications not yet marked as read. Pass
// it to [model.Builder.Scope].
func Unread(q *model.Builder[DatabaseNotification]) *model.Builder[DatabaseNotification] {
	return q.WhereNull("read_at")
}

// Read is a scope that keeps the notifications marked as read. Pass it to
// [model.Builder.Scope].
func Read(q *model.Builder[DatabaseNotification]) *model.Builder[DatabaseNotification] {
	return q.WhereNotNull("read_at")
}

// MarkAsRead sets n's ReadAt to now and saves it. It does nothing for a
// notification that's already read, which keeps the time it was first read.
func MarkAsRead(ctx context.Context, n *DatabaseNotification) error {
	if n.Read() {
		return nil
	}
	now := stampTime(ctx)

	return model.Update(ctx, n, db.Values{"read_at": &now})
}

// MarkAsUnread clears n's ReadAt and saves it.
func MarkAsUnread(ctx context.Context, n *DatabaseNotification) error {
	if !n.Read() {
		return nil
	}

	return model.Update(ctx, n, db.Values{"read_at": (*time.Time)(nil)})
}

// MarkAllAsRead marks every unread notification of notifiable as read with
// one query and returns how many it marked. It panics if notifiable isn't a
// model.
func MarkAllAsRead(ctx context.Context, notifiable any) (int64, error) {
	return For(notifiable).Scope(Unread).Update(ctx, db.Values{"read_at": stampTime(ctx)})
}

// CreateTable creates the notifications table that the database channel
// stores notifications in. Register it directly in
// database/migrations/migrations.go:
//
//	{Name: "2026_01_01_000000_create_notifications_table", Run: notification.CreateTable}
//
// The table's notifiable_id column holds integer keys. For models with UUID
// or ULID keys, write the migration yourself with UUIDMorphs or ULIDMorphs.
func CreateTable(ctx context.Context) error {
	return schema.Create(ctx, tableName, func(table *schema.Blueprint) {
		table.UUID("id").Primary()
		table.String("type")
		table.Morphs("notifiable")
		table.JSON("data")
		table.Timestamp("read_at").Nullable()
		table.Timestamps()
	})
}
