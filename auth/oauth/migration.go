package oauth

import (
	"context"

	"go.laravel.com/schema"
)

// CreateTables creates the oauth_clients, oauth_auth_codes, and oauth_tokens
// tables. Register it directly in database/migrations/migrations.go:
//
//	{Name: "2026_01_01_000000_create_oauth_tables", Run: oauth.CreateTables}
func CreateTables(ctx context.Context) error {
	err := schema.Create(ctx, "oauth_clients", func(table *schema.Blueprint) {
		table.String("id").Length(36).Primary()
		table.String("name")
		table.String("secret").Length(64).Nullable()
		table.Text("redirects")
		table.String("grants")
		table.Text("scopes")
		table.Timestamp("revoked_at").Nullable()
		table.Timestamps()
	})
	if err != nil {
		return err
	}

	err = schema.Create(ctx, "oauth_auth_codes", func(table *schema.Blueprint) {
		table.ID()
		table.String("code_hash").Length(64).Unique()
		table.String("family").Length(32)
		table.String("client_id").Length(36)
		table.String("user_type")
		table.String("user_id")
		table.Text("scopes")
		table.Text("redirect")
		table.String("challenge").Length(64)
		table.Timestamp("expires_at")
		table.Timestamp("used_at").Nullable()
		table.Timestamps()
	})
	if err != nil {
		return err
	}

	return schema.Create(ctx, "oauth_tokens", func(table *schema.Blueprint) {
		table.ID()
		table.String("type").Length(16)
		table.String("token_hash").Length(64).Unique()
		table.String("family").Length(32).Index()
		table.String("client_id").Length(36)
		table.String("user_type").Nullable()
		table.String("user_id").Nullable()
		table.Text("scopes")
		table.Timestamp("expires_at").Index()
		table.Timestamp("revoked_at").Nullable()
		table.Timestamps()
		table.Index("client_id", "user_type", "user_id")
	})
}
