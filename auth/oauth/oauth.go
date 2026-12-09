// Package oauth makes an application an OAuth 2 authorization server, so
// other applications can act for its users, or for themselves, with access
// tokens instead of passwords.
//
// A [Server] holds the scopes that tokens can carry and how long tokens
// last. Declare one next to your routes, parameterized by your user type:
//
//	var Server = oauth.Server[models.User]{
//		Scopes: map[string]string{
//			"orders:read": "Read your orders",
//		},
//	}
//
// Its methods are the endpoints of the protocol. [Server.Authorize],
// [Server.Approve], and [Server.Deny] ask a logged-in user whether a client
// may act for them, [Server.Token] issues tokens, and [Server.Revoke] ends
// them:
//
//	route.Post("/oauth/token", Server.Token)
//	route.Post("/oauth/revoke", Server.Revoke)
//
// [Server.Bearer] and [Server.Client] are the middleware that protect API
// routes with the tokens:
//
//	route.Middleware(Server.Bearer("orders:read")).Get("/orders", orders.Index)
//
// The server issues authorization codes with PKCE (RFC 7636), client
// credentials, and refresh tokens that are replaced on every use. It has no
// implicit and no password grant. Clients are registered with
// [CreateClient], and everything is stored in the tables that [CreateTables]
// creates. Codes, tokens, and client secrets are random, and the database
// holds only their SHA-256 hashes.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/internal/scope"
	"go.laravel.com/model"
	"go.laravel.com/schema"
)

// The grants that a [Client] can be registered with.
const (
	// GrantAuthorizationCode lets a client ask a user for access, and trade
	// the authorization code it gets back for tokens.
	GrantAuthorizationCode = "authorization_code"
	// GrantRefreshToken lets a client trade a refresh token for new tokens.
	GrantRefreshToken = "refresh_token"
	// GrantClientCredentials lets a confidential client get a token for
	// itself, without a user.
	GrantClientCredentials = "client_credentials"
)

const (
	// codeLifetime is how long an authorization code, and the question that
	// leads to it, last.
	codeLifetime           = 10 * time.Minute
	defaultAccessLifetime  = time.Hour
	defaultRefreshLifetime = 30 * 24 * time.Hour

	accessToken  = "access"
	refreshToken = "refresh"
)

// Server is an OAuth 2 authorization server for users of type U. The zero
// value works, and issues tokens without scopes.
//
// A Server holds no state of its own, so declare it once as a package
// variable and use its methods as handlers and middleware.
type Server[U auth.Authenticatable] struct {
	// Scopes are the scopes that clients can ask for, each with the
	// description that your consent page shows the user, such as
	// "orders:read": "Read your orders". A request for a scope that isn't
	// listed is refused.
	Scopes map[string]string
	// AccessTokenLifetime is how long an access token works. Zero means one
	// hour.
	AccessTokenLifetime time.Duration
	// RefreshTokenLifetime is how long a refresh token can be traded for
	// new tokens. Each trade issues a refresh token that lasts this long
	// again. Zero means 30 days.
	RefreshTokenLifetime time.Duration
}

// Client is an application that is registered to ask for tokens, stored in
// the oauth_clients table. Its JSON form holds the ID and the name.
type Client struct {
	// ID is the client_id that the client sends, a UUID.
	ID string `json:"id" db:",uuid"`
	// Name is what your consent page calls the client.
	Name string `json:"name"`
	// Secret is the SHA-256 hash, in hex, of the client's secret, or nil for
	// a public client, such as a mobile or single-page app, which can't keep
	// one.
	Secret *string `json:"-"`
	// Redirects are the callback URLs that the client may send users back
	// to, separated by spaces. [Client.RedirectURIs] returns them as a list.
	Redirects string `json:"-"`
	// Grants are the grants that the client may use, separated by spaces.
	Grants string `json:"-"`
	// Scopes are the scopes that the client may ask for, separated by
	// spaces. Empty means every scope of the [Server].
	Scopes string `json:"-"`
	// RevokedAt is when [RevokeClient] ended the client, or nil.
	RevokedAt *time.Time `json:"-"`
	CreatedAt time.Time  `json:"-"`
	UpdatedAt time.Time  `json:"-"`
}

// TableName returns "oauth_clients".
func (Client) TableName() string { return "oauth_clients" }

// Confidential reports whether the client has a secret, which it must send
// to get tokens.
func (c Client) Confidential() bool { return c.Secret != nil }

// RedirectURIs returns the callback URLs that the client may send users back
// to.
func (c Client) RedirectURIs() []string { return strings.Fields(c.Redirects) }

// Allows reports whether the client may use grant, such as
// [GrantAuthorizationCode].
func (c Client) Allows(grant string) bool {
	return slices.Contains(strings.Fields(c.Grants), grant)
}

// allowsScope reports whether the client may ask for the scope.
func (c Client) allowsScope(name string) bool {
	return c.Scopes == "" || slices.Contains(strings.Fields(c.Scopes), name)
}

// Token is an access token or a refresh token, stored in the oauth_tokens
// table. [CurrentToken] returns the access token of a request.
type Token struct {
	ID int64 `json:"id"`
	// Type is "access" or "refresh".
	Type string `json:"type"`
	// TokenHash is the SHA-256 hash, in hex, of the token.
	TokenHash string `json:"-"`
	// Family names the grant that the token came from. A refresh token and
	// the tokens it is traded for share it, so they can be revoked
	// together.
	Family string `json:"-"`
	// ClientID is the ID of the [Client] that the token was issued to.
	ClientID string `json:"client_id"`
	// UserType and UserID name the user that the client acts for: the morph
	// name of the user type, as [model.MorphName] returns it, and the
	// user's [auth.Authenticatable] identifier. Both are nil for a token of
	// the client credentials grant, which stands for the client itself.
	UserType *string `json:"-"`
	UserID   *string `json:"user_id"`
	// Scopes are the token's scopes, separated by spaces.
	Scopes string `json:"scopes"`
	// ExpiresAt is when the token stops working.
	ExpiresAt time.Time `json:"expires_at"`
	// RevokedAt is when the token was revoked or, for a refresh token,
	// traded for a new one. Nil means neither.
	RevokedAt *time.Time `json:"revoked_at"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// TableName returns "oauth_tokens".
func (Token) TableName() string { return "oauth_tokens" }

// Can reports whether the token has the scope.
func (t Token) Can(scope string) bool {
	return slices.Contains(strings.Fields(t.Scopes), scope)
}

// authCode is an authorization code that waits to be traded for tokens.
type authCode struct {
	ID       int64
	CodeHash string
	// Family is the family of the tokens that the code is traded for.
	Family    string
	ClientID  string
	UserType  string
	UserID    string
	Scopes    string
	Redirect  string
	Challenge string
	ExpiresAt time.Time
	// UsedAt is when the code was traded, which it can be once.
	UsedAt    *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (authCode) TableName() string { return "oauth_auth_codes" }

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

// NewClient describes a client for [CreateClient] to register.
type NewClient struct {
	// Name is what your consent page calls the client.
	Name string
	// Redirects are the callback URLs that the client may send users back
	// to with an authorization code. A request must name one of them
	// exactly.
	Redirects []string
	// Public registers a client without a secret, such as a mobile or
	// single-page app, which can't keep one.
	Public bool
	// Grants are the grants that the client may use. Empty means
	// [GrantAuthorizationCode] and [GrantRefreshToken] for a client with
	// Redirects, and [GrantClientCredentials] for one without.
	Grants []string
	// Scopes are the scopes that the client may ask for. Empty means every
	// scope of the [Server].
	Scopes []string
}

// CreateClient registers a client, and returns it with its secret, which is
// empty for a public client:
//
//	client, secret, err := oauth.CreateClient(ctx, oauth.NewClient{
//		Name:      "Partner site",
//		Redirects: []string{"https://partner.example/oauth/callback"},
//	})
//
// The secret is random, and only its hash is stored, so this is the one time
// it can be shown. The client's ID is its client_id.
//
// CreateClient returns an error for a client that couldn't work or wouldn't
// be safe: one without a name, with a callback that isn't an absolute URL or
// that has a fragment, with [GrantAuthorizationCode] and no callback, or
// with [GrantClientCredentials] and no secret.
func CreateClient(ctx context.Context, registration NewClient) (*Client, string, error) {
	grants := registration.Grants
	switch {
	case len(grants) > 0:
	case len(registration.Redirects) > 0:
		grants = []string{GrantAuthorizationCode, GrantRefreshToken}
	default:
		grants = []string{GrantClientCredentials}
	}

	name := strings.TrimSpace(registration.Name)
	if name == "" {
		return nil, "", errors.New("oauth: a client needs a name, which the consent page shows")
	}
	for _, grant := range grants {
		switch {
		case !slices.Contains([]string{GrantAuthorizationCode, GrantRefreshToken, GrantClientCredentials}, grant):
			return nil, "", fmt.Errorf("oauth: %q isn't a grant that a client can have: use oauth.GrantAuthorizationCode, oauth.GrantRefreshToken, or oauth.GrantClientCredentials", grant)
		case grant == GrantClientCredentials && registration.Public:
			return nil, "", errors.New("oauth: a public client has no secret, so it can't use the client credentials grant, which is its secret alone")
		case grant == GrantAuthorizationCode && len(registration.Redirects) == 0:
			return nil, "", errors.New("oauth: a client with the authorization code grant needs a callback URL in Redirects to receive the code")
		}
	}
	for _, redirect := range registration.Redirects {
		parsed, err := url.Parse(redirect)
		if err != nil || !parsed.IsAbs() || parsed.Fragment != "" || strings.Contains(redirect, "#") || strings.ContainsAny(redirect, " \t\r\n") {
			return nil, "", fmt.Errorf("oauth: the callback %q isn't an absolute URL without a fragment and without spaces", redirect)
		}
	}
	for _, name := range registration.Scopes {
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			return nil, "", fmt.Errorf("oauth: the scope %q is empty or has a space, which separates scopes", name)
		}
	}

	client := Client{
		Name:      name,
		Redirects: strings.Join(registration.Redirects, " "),
		Grants:    strings.Join(grants, " "),
		Scopes:    strings.Join(registration.Scopes, " "),
	}
	secret := ""
	if !registration.Public {
		secret = newSecret()
		hashed := hashOf(secret)
		client.Secret = &hashed
	}
	if err := model.Create(ctx, &client); err != nil {
		return nil, "", err
	}

	return &client, secret, nil
}

// RevokeClient ends the client with the given ID: it can't ask for access
// or get tokens anymore, and the tokens it has stop working. The row stays
// in the oauth_clients table, with RevokedAt set.
func RevokeClient(ctx context.Context, id string) error {
	return db.Transaction(ctx, func(ctx context.Context) error {
		now := scope.Now(ctx)
		if _, err := model.Query[Client]().Where("id", "=", id).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": now}); err != nil {
			return err
		}
		_, err := model.Query[Token]().Where("client_id", "=", id).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": now})

		return err
	})
}

// RevokeAccess ends the access that user gave the client with the given ID,
// such as from a settings page that lists the applications a user approved.
// The client's tokens for the user stop working, and its unused
// authorization codes for them are removed. Tokens of other users and other
// clients are not affected.
func (s Server[U]) RevokeAccess(ctx context.Context, user *U, clientID string) error {
	userType, userID := model.MorphName[U](), (*user).AuthIdentifier()

	return db.Transaction(ctx, func(ctx context.Context) error {
		_, err := model.Query[Token]().
			Where("client_id", "=", clientID).Where("user_type", "=", userType).Where("user_id", "=", userID).
			WhereNull("revoked_at").
			Update(ctx, db.Values{"revoked_at": scope.Now(ctx)})
		if err != nil {
			return err
		}
		_, err = model.Query[authCode]().
			Where("client_id", "=", clientID).Where("user_type", "=", userType).Where("user_id", "=", userID).
			Delete(ctx)

		return err
	})
}

// Prune deletes the authorization codes and tokens that have expired. Run it
// on a schedule, such as daily, to keep the tables small:
//
//	s.Call("oauth:prune", oauth.Prune).Daily()
//
// Revoked tokens stay until they expire, since a revoked refresh token that
// shows up again reveals a stolen one.
func Prune(ctx context.Context) error {
	now := scope.Now(ctx)
	if _, err := model.Query[authCode]().Where("expires_at", "<=", now).Delete(ctx); err != nil {
		return err
	}
	_, err := model.Query[Token]().Where("expires_at", "<=", now).Delete(ctx)

	return err
}

// scopes returns the scopes that requested names, separated by spaces and
// without repeats, and whether the server has them all and the client may
// ask for them.
func (s Server[U]) scopes(requested string, client *Client) (string, bool) {
	var names []string
	for _, name := range strings.Fields(requested) {
		if _, ok := s.Scopes[name]; !ok || !client.allowsScope(name) {
			return "", false
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}

	return strings.Join(names, " "), true
}

// findClient returns the client with the ID, or nil when there is none or it
// was revoked.
func findClient(ctx context.Context, id string) (*Client, error) {
	if id == "" {
		return nil, nil
	}

	return first(ctx, model.Query[Client]().Where("id", "=", id).WhereNull("revoked_at"))
}

// first returns the first row of the query, or nil when it has none.
func first[T any](ctx context.Context, query *model.Builder[T]) (*T, error) {
	row, err := query.First(ctx)

	return auth.Found(&row, err)
}

// revokeFamily ends every token of one grant.
func revokeFamily(ctx context.Context, family string) error {
	_, err := model.Query[Token]().Where("family", "=", family).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": scope.Now(ctx)})

	return err
}

// expired reports whether a code or token that expires at the time has.
func expired(ctx context.Context, at time.Time) bool {
	return !scope.Now(ctx).Before(at)
}

// expiry returns the time that is lifetime from now, in whole seconds, as
// every database stores it.
func expiry(ctx context.Context, lifetime time.Duration) time.Time {
	return scope.Now(ctx).Truncate(time.Second).Add(lifetime)
}

// newSecret returns a random code, token, or client secret, of 260 bits.
func newSecret() string {
	return rand.Text() + rand.Text()
}

// hashOf returns the SHA-256 hash of a secret, in hex, which is how the
// database holds it. The secrets are long and random, so a fast hash is
// enough, and a row can be found by it.
func hashOf(secret string) string {
	hashed := sha256.Sum256([]byte(secret))

	return hex.EncodeToString(hashed[:])
}

// same reports whether two hashes are equal, in constant time.
func same(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// challengeOf returns the S256 code challenge of a PKCE code verifier.
func challengeOf(verifier string) string {
	hashed := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(hashed[:])
}

// usersOf returns the application's Users for U, or else ModelUsers, like
// auth.Session does.
func usersOf[U auth.Authenticatable](ctx context.Context) auth.Users[U] {
	if app, ok := scope.Find[interface {
		Users(user reflect.Type) (any, bool)
	}](ctx); ok {
		if users, ok := app.Users(reflect.TypeFor[U]()); ok {
			return users.(auth.Users[U])
		}
	}

	return auth.ModelUsers[U]{}
}
