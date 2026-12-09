package passkey

import (
	"context"

	"go.laravel.com/schema"
)

// CreateTable creates the passkeys table that stores each user's passkeys.
// Register it directly in database/migrations/migrations.go:
//
//	{Name: "2026_01_01_000000_create_passkeys_table", Run: passkey.CreateTable}
func CreateTable(ctx context.Context) error {
	return schema.Create(ctx, "passkeys", func(table *schema.Blueprint) {
		table.ID()
		table.String("user_type")
		table.String("user_id")
		table.String("name")
		table.String("credential_hash").Length(64).Unique()
		table.String("user_handle").Length(100)
		table.Text("credential")
		table.Timestamp("last_used_at").Nullable()
		table.Timestamps()
		table.Index("user_type", "user_id")
	})
}
