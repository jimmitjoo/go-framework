package notification

import (
	"context"

	"go.laravel.com/schema"
)

// CreateTable creates the notifications table that the database channel
// stores notifications in. Register it directly in
// database/migrations/migrations.go:
//
//	{Name: "2026_01_01_000000_create_notifications_table", Run: notification.CreateTable}
//
// The table's notifiable_id column holds integer keys. For models with UUID
// or ULID keys, write the migration yourself with
// [schema.Blueprint.UUIDMorphs] or [schema.Blueprint.ULIDMorphs].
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
