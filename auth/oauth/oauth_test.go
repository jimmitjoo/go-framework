package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/auth/oauth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/mysql"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"
)

// Member is a user who lets other applications act for them.
type Member struct {
	ID            int64     `json:"id"`
	Email         string    `json:"email"`
	Password      string    `json:"-"`
	RememberToken *string   `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (Member) TableName() string { return "oauthtest_members" }

func (m Member) AuthIdentifier() string { return fmt.Sprint(m.ID) }

func (m Member) AuthPassword() string { return m.Password }

func (m Member) AuthRememberToken() string {
	if m.RememberToken == nil {
		return ""
	}

	return *m.RememberToken
}

func createMembers(ctx context.Context) error {
	return db.From(ctx).Schema().Create(ctx, "oauthtest_members", func(table *db.Blueprint) {
		table.ID()
		table.String("email").Unique()
		table.String("password")
		table.RememberToken()
		table.Timestamps()
	})
}

var server = oauth.Server[Member]{
	Scopes: map[string]string{
		"orders:read":  "Read your orders",
		"orders:write": "Place orders for you",
		"stats:read":   "Read the shop's statistics",
	},
}

func webRoutes(route *routing.Router, cfg *config.Config) {
	route.Get("/login", func(*web.Request) *web.Response { return web.Text("Log in") }).Name("login")
	route.Post("/login", func(r *web.Request) *web.Response {
		if err := auth.Attempt(r, r.FormValue("email"), r.FormValue("password"), false); err != nil {
			return web.Fail(err)
		}

		return auth.RedirectIntended("/dashboard")
	})
	route.Get("/dashboard", func(*web.Request) *web.Response { return web.Text("Dashboard") })

	route.Get("/oauth/authorize", func(r *web.Request) *web.Response {
		authorization, err := server.Authorize(r)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(authorization)
	})
	route.Post("/oauth/authorize", server.Approve)
	route.Delete("/oauth/authorize", server.Deny)
}

func apiRoutes(route *routing.Router, cfg *config.Config) {
	route.Middleware(server.Bearer()).Get("/me", func(r *web.Request) *web.Response {
		return web.Text(r.User[Member]().Email + " via " + oauth.CurrentToken(r).ClientID)
	})
	route.Middleware(server.Bearer("orders:read", "orders:write")).Get("/orders", func(r *web.Request) *web.Response {
		return web.Text("orders of " + auth.User[Member](r).Email)
	})
	route.Middleware(server.Client("stats:read")).Get("/stats", func(r *web.Request) *web.Response {
		return web.Text(fmt.Sprintf("stats for %s, can write orders: %t", oauth.CurrentToken(r).ClientID, oauth.CurrentToken(r).Can("orders:write")))
	})
}

func options(databaseURL string) laravel.Options {
	cfg := laraveltest.Config()
	cfg.Database.URL = databaseURL
	cfg.Hashing.Rounds = hash.MinRounds

	return laravel.Options{
		Config:  cfg,
		Drivers: []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Migrations: []db.Migration{
			{Name: "oauthtest_0001_create_members_table", Run: createMembers},
			{Name: "oauthtest_0002_create_oauth_tables", Run: oauth.CreateTables},
		},
		Routes: laravel.Routes{
			Web: webRoutes,
			API: apiRoutes,
			Bare: func(route *routing.Router, cfg *config.Config) {
				route.Post("/oauth/token", server.Token)
				route.Post("/oauth/revoke", server.Revoke)
			},
		},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			m.Web.Append(auth.Session[Member]{})
		},
	}
}

const (
	email    = "taylor@laravel.com"
	callback = "https://client.example/callback"
)

func eachDatabase(t *testing.T, test func(t *testing.T, databaseURL string)) {
	for _, u := range []struct{ name, url string }{
		{"sqlite", "sqlite::memory:"},
		{"postgres", os.Getenv("LARAVEL_TEST_POSTGRES_URL")},
		{"mysql", os.Getenv("LARAVEL_TEST_MYSQL_URL")},
	} {
		t.Run(u.name, func(t *testing.T) {
			if u.url == "" {
				t.Skip("no database URL is set")
			}

			test(t, u.url)
		})
	}
}

// newClient returns a test client at a frozen time, and a member whose
// password is "secret".
func newClient(t *testing.T, databaseURL string) (*laraveltest.Client, Member) {
	t.Helper()

	client := laraveltest.New(t, options(databaseURL), laraveltest.RefreshDatabase).Freeze()

	return client, createMember(t, client, email)
}

func createMember(t *testing.T, client *laraveltest.Client, email string) Member {
	t.Helper()

	hashed, err := hash.Hasher{Rounds: hash.MinRounds}.Make("secret")
	if err != nil {
		t.Fatal(err)
	}
	member := Member{Email: email, Password: hashed}
	if err := model.Create(client.Context(), &member); err != nil {
		t.Fatal(err)
	}

	return member
}

func logIn(client *laraveltest.Client) {
	client.Post("/login", url.Values{"email": {email}, "password": {"secret"}}).AssertRedirect("/dashboard")
}

// register creates an OAuth client and returns it with its secret.
func register(t *testing.T, client *laraveltest.Client, registration oauth.NewClient) (*oauth.Client, string) {
	t.Helper()

	created, secret, err := oauth.CreateClient(client.Context(), registration)
	if err != nil {
		t.Fatal(err)
	}

	return created, secret
}

// app is an application that asks members for access: a public client with
// one callback.
func app(t *testing.T, client *laraveltest.Client) *oauth.Client {
	t.Helper()

	created, secret := register(t, client, oauth.NewClient{Name: "Mobile app", Redirects: []string{callback}, Public: true})
	if secret != "" {
		t.Fatalf("a public client got the secret %q", secret)
	}

	return created
}

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

// challenge is the S256 challenge of verifier, from RFC 7636's appendix B.
const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

func authorizeURL(clientID, redirect, scope string) string {
	return "/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"scope":                 {scope},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()
}

// redirected returns the query of the callback that res redirects to.
func redirected(t *testing.T, res *webtest.Response) url.Values {
	t.Helper()

	res.AssertStatus(http.StatusFound)
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := location.Scheme + "://" + location.Host + location.Path; got != callback {
		t.Fatalf("the response redirects to %s, not to the callback %s", res.Header.Get("Location"), callback)
	}

	return location.Query()
}

// code has the logged-in member approve the client, and returns the
// authorization code.
func code(t *testing.T, client *laraveltest.Client, clientID, scope string) string {
	t.Helper()

	client.Get(authorizeURL(clientID, callback, scope)).AssertOK()
	query := redirected(t, client.Post("/oauth/authorize", nil))
	if query.Get("code") == "" || query.Get("state") != "xyz" {
		t.Fatalf("the callback got %v, without a code or the state", query)
	}

	return query.Get("code")
}

type tokens struct {
	TokenType    string `json:"token_type"`
	AccessToken  string `json:"access_token"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func exchange(client *laraveltest.Client, clientID, code string) *webtest.Response {
	return client.Post("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {callback},
		"code_verifier": {verifier},
	})
}

// grant runs the whole authorization code flow for the logged-in member.
func grant(t *testing.T, client *laraveltest.Client, clientID, scope string) tokens {
	t.Helper()

	return exchange(client, clientID, code(t, client, clientID, scope)).AssertOK().JSON[tokens]()
}

func refresh(client *laraveltest.Client, clientID, token string) *webtest.Response {
	return client.Post("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {token}})
}

func hashOf(token string) string {
	hashed := sha256.Sum256([]byte(token))

	return hex.EncodeToString(hashed[:])
}

func assertError(t *testing.T, res *webtest.Response, status int, code string) {
	t.Helper()

	res.AssertStatus(status).AssertJSONPath("error", code).AssertHeader("Cache-Control", "no-store")
}

func TestAMemberGrantsAnApplicationAccessWithAnAuthorizationCode(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, member := newClient(t, databaseURL)
		mobile := app(t, client)

		// A guest logs in first, and comes back to the question.
		client.Get(authorizeURL(mobile.ID, callback, "orders:read")).AssertSee("Log in")
		client.Post("/login", url.Values{"email": {email}, "password": {"secret"}}).
			AssertOK().
			AssertJSONPath("client.name", "Mobile app").
			AssertJSONPath("scopes.0.name", "orders:read").
			AssertJSONPath("scopes.0.description", "Read your orders")

		query := redirected(t, client.Post("/oauth/authorize", nil))
		if query.Get("state") != "xyz" {
			t.Fatalf("the callback got the state %q, not the one the client sent", query.Get("state"))
		}
		// The question is answered once.
		client.Post("/oauth/authorize", nil).AssertBadRequest()

		res := exchange(client, mobile.ID, query.Get("code")).AssertOK().
			AssertHeader("Cache-Control", "no-store").
			AssertJSONPath("token_type", "Bearer").
			AssertJSONPath("expires_in", 3600).
			AssertJSONPath("scope", "orders:read")
		issued := res.JSON[tokens]()
		if issued.AccessToken == "" || issued.RefreshToken == "" || issued.AccessToken == issued.RefreshToken {
			t.Fatalf("the token endpoint answered %s, without two tokens", res.Body)
		}

		// The database holds hashes, not the code or the tokens.
		userType, userID := "member", member.AuthIdentifier()
		client.AssertDatabaseHas("oauth_tokens", db.Values{"type": "access", "token_hash": hashOf(issued.AccessToken), "client_id": mobile.ID, "user_type": userType, "user_id": userID, "scopes": "orders:read"}).
			AssertDatabaseHas("oauth_tokens", db.Values{"type": "refresh", "token_hash": hashOf(issued.RefreshToken)}).
			AssertDatabaseHas("oauth_auth_codes", db.Values{"code_hash": hashOf(query.Get("code"))}).
			AssertDatabaseCount("oauth_tokens", 2)

		api := client.NewBrowser()
		api.WithToken(issued.AccessToken).Get("/api/me").AssertOK().AssertSee(email + " via " + mobile.ID)
		// The token has one of the two scopes that orders need.
		api.WithToken(issued.AccessToken).Get("/api/orders").AssertForbidden().
			AssertHeaderContains("WWW-Authenticate", `error="insufficient_scope"`)
		// A refresh token is not an access token.
		api.WithToken(issued.RefreshToken).Get("/api/me").AssertUnauthorized()
	})
}

func TestARefreshTokenIsReplacedWhenItIsUsed(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, _ := newClient(t, databaseURL)
		mobile := app(t, client)
		logIn(client)
		first := grant(t, client, mobile.ID, "orders:read orders:write")
		api := client.NewBrowser()

		res := refresh(client, mobile.ID, first.RefreshToken).AssertOK().AssertJSONPath("scope", "orders:read orders:write")
		second := res.JSON[tokens]()
		if second.AccessToken == first.AccessToken || second.RefreshToken == first.RefreshToken || second.RefreshToken == "" {
			t.Fatalf("refreshing answered %s, without new tokens", res.Body)
		}
		api.WithToken(first.AccessToken).Get("/api/orders").AssertUnauthorized()
		api.WithToken(second.AccessToken).Get("/api/orders").AssertOK().AssertSee("orders of " + email)

		// A refresh can narrow the scopes, but not widen them.
		assertError(t, client.Post("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {mobile.ID}, "refresh_token": {second.RefreshToken}, "scope": {"stats:read"}}), http.StatusBadRequest, "invalid_scope")
		third := client.Post("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {mobile.ID}, "refresh_token": {second.RefreshToken}, "scope": {"orders:read"}}).
			AssertOK().AssertJSONPath("scope", "orders:read").JSON[tokens]()
		api.WithToken(third.AccessToken).Get("/api/me").AssertOK()

		// A refresh token that was already used may be stolen, so using it
		// again ends everything the grant issued.
		assertError(t, refresh(client, mobile.ID, first.RefreshToken), http.StatusBadRequest, "invalid_grant")
		api.WithToken(third.AccessToken).Get("/api/me").AssertUnauthorized()
		assertError(t, refresh(client, mobile.ID, third.RefreshToken), http.StatusBadRequest, "invalid_grant")
	})
}

func TestAnAuthorizationCodeWorksOnceForItsClientCallbackAndVerifier(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, _ := newClient(t, databaseURL)
		mobile, other := app(t, client), app(t, client)
		logIn(client)
		form := func(code string, change func(form url.Values)) url.Values {
			form := url.Values{"grant_type": {"authorization_code"}, "client_id": {mobile.ID}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}}
			change(form)

			return form
		}

		// Another client can't use the code, and doesn't spoil it.
		issued := code(t, client, mobile.ID, "")
		assertError(t, exchange(client, other.ID, issued), http.StatusBadRequest, "invalid_grant")
		// Nor can a client that doesn't know the verifier.
		assertError(t, client.Post("/oauth/token", form(issued, func(form url.Values) { form.Set("code_verifier", strings.Repeat("a", 43)) })), http.StatusBadRequest, "invalid_grant")
		// That attempt used the code up.
		assertError(t, exchange(client, mobile.ID, issued), http.StatusBadRequest, "invalid_grant")

		assertError(t, client.Post("/oauth/token", form(code(t, client, mobile.ID, ""), func(form url.Values) { form.Del("code_verifier") })), http.StatusBadRequest, "invalid_grant")
		assertError(t, client.Post("/oauth/token", form(code(t, client, mobile.ID, ""), func(form url.Values) { form.Set("redirect_uri", callback+"/other") })), http.StatusBadRequest, "invalid_grant")
		assertError(t, client.Post("/oauth/token", form("unknown", func(url.Values) {})), http.StatusBadRequest, "invalid_grant")

		// A code lasts ten minutes.
		late := code(t, client, mobile.ID, "")
		client.Travel(10 * time.Minute)
		assertError(t, exchange(client, mobile.ID, late), http.StatusBadRequest, "invalid_grant")
		client.AssertDatabaseCount("oauth_tokens", 0)

		// A code that is used twice may be stolen, so the second use ends
		// the tokens of the first.
		replayed := code(t, client, mobile.ID, "")
		first := exchange(client, mobile.ID, replayed).AssertOK().JSON[tokens]()
		api := client.NewBrowser()
		api.WithToken(first.AccessToken).Get("/api/me").AssertOK()
		assertError(t, exchange(client, mobile.ID, replayed), http.StatusBadRequest, "invalid_grant")
		api.WithToken(first.AccessToken).Get("/api/me").AssertUnauthorized()
		assertError(t, refresh(client, mobile.ID, first.RefreshToken), http.StatusBadRequest, "invalid_grant")
	})
}

func TestAuthorizeTurnsAwayRequestsItCanNotTrust(t *testing.T) {
	client, _ := newClient(t, "sqlite::memory:")
	mobile := app(t, client)
	machine, _ := register(t, client, oauth.NewClient{Name: "Reports"})
	logIn(client)
	with := func(change func(query url.Values)) string {
		query := url.Values{"response_type": {"code"}, "client_id": {mobile.ID}, "redirect_uri": {callback}, "state": {"xyz"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
		change(query)

		return "/oauth/authorize?" + query.Encode()
	}

	// Without a client and a callback it knows, the visitor stays here.
	client.Get(with(func(query url.Values) { query.Set("client_id", "unknown") })).AssertBadRequest()
	client.Get(with(func(query url.Values) { query.Del("client_id") })).AssertBadRequest()
	client.Get(with(func(query url.Values) { query.Set("redirect_uri", "https://attacker.example/callback") })).AssertBadRequest()
	client.Get(with(func(query url.Values) { query.Set("redirect_uri", callback+"/deeper") })).AssertBadRequest()
	client.Get(with(func(query url.Values) { query.Del("redirect_uri") })).AssertBadRequest()
	client.Get(with(func(query url.Values) { query.Set("client_id", machine.ID) })).AssertBadRequest()

	// Everything else is the client's mistake, and goes back to it.
	for name, test := range map[string]struct {
		change func(query url.Values)
		code   string
	}{
		"implicit flow":       {func(query url.Values) { query.Set("response_type", "token") }, "unsupported_response_type"},
		"no response type":    {func(query url.Values) { query.Del("response_type") }, "unsupported_response_type"},
		"no challenge":        {func(query url.Values) { query.Del("code_challenge") }, "invalid_request"},
		"plain challenge":     {func(query url.Values) { query.Set("code_challenge_method", "plain") }, "invalid_request"},
		"no challenge method": {func(query url.Values) { query.Del("code_challenge_method") }, "invalid_request"},
		"short challenge":     {func(query url.Values) { query.Set("code_challenge", "abc") }, "invalid_request"},
		"unknown scope":       {func(query url.Values) { query.Set("scope", "orders:read admin") }, "invalid_scope"},
	} {
		t.Run(name, func(t *testing.T) {
			query := redirected(t, client.Get(with(test.change)))
			if query.Get("error") != test.code || query.Get("state") != "xyz" || query.Get("code") != "" {
				t.Errorf("the callback got %v, not the error %s with the state", query, test.code)
			}
		})
	}
	// None of them left a question to approve.
	client.Post("/oauth/authorize", nil).AssertBadRequest()

	// The member says no.
	client.Get(with(func(url.Values) {})).AssertOK()
	query := redirected(t, client.Delete("/oauth/authorize"))
	if query.Get("error") != "access_denied" || query.Get("state") != "xyz" {
		t.Errorf("the callback got %v, not access_denied with the state", query)
	}
	client.Post("/oauth/authorize", nil).AssertBadRequest()

	// A question waits ten minutes for its answer.
	client.Get(with(func(url.Values) {})).AssertOK()
	client.Travel(10 * time.Minute)
	client.Post("/oauth/authorize", nil).AssertBadRequest()
	client.AssertDatabaseCount("oauth_auth_codes", 0)
}

func TestAnApprovalBelongsToTheMemberWhoWasAsked(t *testing.T) {
	client, _ := newClient(t, "sqlite::memory:")
	createMember(t, client, "abigail@laravel.com")
	mobile := app(t, client)
	logIn(client)

	client.Get(authorizeURL(mobile.ID, callback, "")).AssertOK()
	client.Post("/login", url.Values{"email": {"abigail@laravel.com"}, "password": {"secret"}}).AssertRedirect("/dashboard")
	client.Post("/oauth/authorize", nil).AssertBadRequest()
	client.AssertDatabaseCount("oauth_auth_codes", 0)

	// A guest is sent to log in, and can't approve or deny.
	guest := client.NewBrowser()
	guest.Post("/oauth/authorize", nil).AssertSee("Log in")
	guest.PostJSON("/oauth/authorize", nil).AssertUnauthorized()
	guest.DeleteJSON("/oauth/authorize").AssertUnauthorized()
}

func TestAMachineGetsATokenWithItsOwnCredentials(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, _ := newClient(t, databaseURL)
		reports, secret := register(t, client, oauth.NewClient{Name: "Reports", Scopes: []string{"stats:read"}})
		mobile := app(t, client)
		if len(secret) < 40 {
			t.Fatalf("the client's secret is %q, which is short", secret)
		}
		client.AssertDatabaseMissing("oauth_clients", db.Values{"secret": secret}).
			AssertDatabaseHas("oauth_clients", db.Values{"id": reports.ID, "secret": hashOf(secret), "grants": "client_credentials"})
		basic := func(id, secret string) *laraveltest.Client {
			return client.WithHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(id+":"+secret)))
		}
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {"stats:read"}}

		res := basic(reports.ID, secret).Post("/oauth/token", form).AssertOK().
			AssertHeader("Cache-Control", "no-store").
			AssertJSONPath("token_type", "Bearer").
			AssertJSONPath("scope", "stats:read").
			AssertJSONMissingPath("refresh_token")
		issued := res.JSON[tokens]()
		client.AssertDatabaseHas("oauth_tokens", db.Values{"token_hash": hashOf(issued.AccessToken), "client_id": reports.ID, "user_id": nil}).
			AssertDatabaseCount("oauth_tokens", 1)

		api := client.NewBrowser()
		api.WithToken(issued.AccessToken).Get("/api/stats").AssertOK().AssertSee("stats for " + reports.ID + ", can write orders: false")
		// The token stands for no member.
		api.WithToken(issued.AccessToken).Get("/api/me").AssertUnauthorized()

		// The secret can also be a form field.
		client.Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {reports.ID}, "client_secret": {secret}}).
			AssertOK().AssertJSONPath("scope", "")

		wrong := basic(reports.ID, "wrong").Post("/oauth/token", form)
		assertError(t, wrong, http.StatusUnauthorized, "invalid_client")
		wrong.AssertHeaderContains("WWW-Authenticate", "Basic")
		assertError(t, basic("unknown", secret).Post("/oauth/token", form), http.StatusUnauthorized, "invalid_client")
		assertError(t, client.Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {reports.ID}}), http.StatusUnauthorized, "invalid_client")
		assertError(t, client.Post("/oauth/token", form), http.StatusUnauthorized, "invalid_client")
		// Only the scopes the client was registered with.
		assertError(t, basic(reports.ID, secret).Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:read"}}), http.StatusBadRequest, "invalid_scope")
		// Only the grants the client was registered with.
		assertError(t, client.Post("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {mobile.ID}}), http.StatusBadRequest, "unauthorized_client")
		assertError(t, basic(reports.ID, secret).Post("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}}), http.StatusBadRequest, "unauthorized_client")
		// No password or implicit grants.
		assertError(t, basic(reports.ID, secret).Post("/oauth/token", url.Values{"grant_type": {"password"}, "username": {email}, "password": {"secret"}}), http.StatusBadRequest, "unsupported_grant_type")
		assertError(t, basic(reports.ID, secret).Post("/oauth/token", nil), http.StatusBadRequest, "unsupported_grant_type")
	})
}

func TestAConfidentialClientMustSendItsSecretForACode(t *testing.T) {
	client, _ := newClient(t, "sqlite::memory:")
	site, secret := register(t, client, oauth.NewClient{Name: "Partner site", Redirects: []string{callback}})
	logIn(client)
	client.AssertDatabaseHas("oauth_clients", db.Values{"id": site.ID, "grants": "authorization_code refresh_token"})

	assertError(t, exchange(client, site.ID, code(t, client, site.ID, "")), http.StatusUnauthorized, "invalid_client")

	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {site.ID}, "client_secret": {secret}, "code": {code(t, client, site.ID, "")}, "redirect_uri": {callback}, "code_verifier": {verifier}}
	issued := client.Post("/oauth/token", form).AssertOK().JSON[tokens]()

	assertError(t, refresh(client, site.ID, issued.RefreshToken), http.StatusUnauthorized, "invalid_client")
	client.Post("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {site.ID}, "client_secret": {secret}, "refresh_token": {issued.RefreshToken}}).AssertOK()
}

func TestAClientRevokesItsTokens(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, _ := newClient(t, databaseURL)
		mobile, other := app(t, client), app(t, client)
		logIn(client)
		api := client.NewBrowser()
		revoke := func(clientID, token string) *webtest.Response {
			return client.Post("/oauth/revoke", url.Values{"client_id": {clientID}, "token": {token}, "token_type_hint": {"refresh_token"}})
		}

		// Another client's request, or an unknown token, changes nothing
		// and says nothing.
		issued := grant(t, client, mobile.ID, "")
		revoke(other.ID, issued.AccessToken).AssertOK()
		revoke(other.ID, issued.RefreshToken).AssertOK()
		revoke(mobile.ID, "unknown").AssertOK()
		api.WithToken(issued.AccessToken).Get("/api/me").AssertOK()

		// An access token is revoked alone.
		revoke(mobile.ID, issued.AccessToken).AssertOK()
		api.WithToken(issued.AccessToken).Get("/api/me").AssertUnauthorized()
		renewed := refresh(client, mobile.ID, issued.RefreshToken).AssertOK().JSON[tokens]()

		// A refresh token takes its access tokens with it.
		revoke(mobile.ID, renewed.RefreshToken).AssertOK()
		api.WithToken(renewed.AccessToken).Get("/api/me").AssertUnauthorized()
		assertError(t, refresh(client, mobile.ID, renewed.RefreshToken), http.StatusBadRequest, "invalid_grant")

		assertError(t, client.Post("/oauth/revoke", url.Values{"client_id": {mobile.ID}}), http.StatusBadRequest, "invalid_request")
		assertError(t, client.Post("/oauth/revoke", url.Values{"token": {issued.AccessToken}}), http.StatusUnauthorized, "invalid_client")
	})
}

func TestTokensExpireAndArePruned(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, _ := newClient(t, databaseURL)
		mobile := app(t, client)
		logIn(client)
		issued := grant(t, client, mobile.ID, "")
		api := client.NewBrowser()

		client.Travel(time.Hour - time.Second)
		api.WithToken(issued.AccessToken).Get("/api/me").AssertOK()
		client.Travel(time.Second)
		api.WithToken(issued.AccessToken).Get("/api/me").AssertUnauthorized().
			AssertHeaderContains("WWW-Authenticate", `error="invalid_token"`)

		// Pruning removes what has expired: the code and the access token,
		// but not yet the refresh token.
		if err := oauth.Prune(client.Context()); err != nil {
			t.Fatal(err)
		}
		client.AssertDatabaseCount("oauth_tokens", 1).AssertDatabaseCount("oauth_auth_codes", 0)

		client.Travel(30*24*time.Hour - time.Hour)
		assertError(t, refresh(client, mobile.ID, issued.RefreshToken), http.StatusBadRequest, "invalid_grant")
		if err := oauth.Prune(client.Context()); err != nil {
			t.Fatal(err)
		}
		client.AssertDatabaseCount("oauth_tokens", 0)
	})
}

func TestTheLifetimesOfTokensCanBeSet(t *testing.T) {
	client, member := newClient(t, "sqlite::memory:")
	mobile := app(t, client)
	short := oauth.Server[Member]{AccessTokenLifetime: time.Minute, RefreshTokenLifetime: time.Hour}

	issued, err := short.Issue(client.Context(), mobile, &member)
	if err != nil {
		t.Fatal(err)
	}
	if issued.ExpiresIn != 60 || issued.RefreshToken == "" {
		t.Fatalf("issued %+v, not a token that lasts a minute with a refresh token", issued)
	}
	api := client.NewBrowser()
	api.WithToken(issued.AccessToken).Get("/api/me").AssertOK()
	client.Travel(time.Minute)
	api.WithToken(issued.AccessToken).Get("/api/me").AssertUnauthorized()
	client.Travel(time.Hour - time.Minute)
	assertError(t, refresh(client, mobile.ID, issued.RefreshToken), http.StatusBadRequest, "invalid_grant")
}

func TestBearerRoutesTurnAwayRequestsWithoutAWorkingToken(t *testing.T) {
	client, member := newClient(t, "sqlite::memory:")
	mobile := app(t, client)
	logIn(client)
	issued := grant(t, client, mobile.ID, "")
	api := client.NewBrowser()

	api.Get("/api/me").AssertUnauthorized().AssertHeader("WWW-Authenticate", "Bearer")
	api.Get("/api/stats").AssertUnauthorized().AssertHeader("WWW-Authenticate", "Bearer")
	api.WithToken("unknown").Get("/api/me").AssertUnauthorized().AssertHeaderContains("WWW-Authenticate", `error="invalid_token"`)
	// The session of the browser that approved is not a token.
	client.Get("/api/me").AssertUnauthorized()

	// A token with a member also passes as a client's.
	api.WithToken(issued.AccessToken).Get("/api/stats").AssertForbidden().AssertHeaderContains("WWW-Authenticate", `scope="stats:read"`)

	// A member who is gone has no working tokens.
	if err := model.Delete(client.Context(), &member); err != nil {
		t.Fatal(err)
	}
	api.WithToken(issued.AccessToken).Get("/api/me").AssertUnauthorized()
}

func TestATestActsWithATokenOfItsOwn(t *testing.T) {
	client, member := newClient(t, "sqlite::memory:")
	acting := func(scopes ...string) *laraveltest.Client {
		return client.WithContext(func(ctx context.Context) context.Context {
			return oauth.WithToken(auth.WithUser(ctx, &member), &oauth.Token{ClientID: "test", Scopes: strings.Join(scopes, " ")})
		})
	}

	acting().Get("/api/me").AssertOK().AssertSee(email + " via test")
	acting("orders:read").Get("/api/orders").AssertForbidden()
	acting("orders:read", "orders:write").Get("/api/orders").AssertOK()
	acting("stats:read", "orders:write").Get("/api/stats").AssertOK().AssertSee("can write orders: true")
}

func TestARevokedClientStopsWorking(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, _ := newClient(t, databaseURL)
		mobile, other := app(t, client), app(t, client)
		logIn(client)
		issued, kept := grant(t, client, mobile.ID, ""), grant(t, client, other.ID, "")
		pending := code(t, client, mobile.ID, "")
		api := client.NewBrowser()

		if err := oauth.RevokeClient(client.Context(), mobile.ID); err != nil {
			t.Fatal(err)
		}

		api.WithToken(issued.AccessToken).Get("/api/me").AssertUnauthorized()
		api.WithToken(kept.AccessToken).Get("/api/me").AssertOK()
		assertError(t, refresh(client, mobile.ID, issued.RefreshToken), http.StatusUnauthorized, "invalid_client")
		assertError(t, exchange(client, mobile.ID, pending), http.StatusUnauthorized, "invalid_client")
		client.Get(authorizeURL(mobile.ID, callback, "")).AssertBadRequest()
	})
}

func TestAMemberRevokesAnApplicationsAccess(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, member := newClient(t, databaseURL)
		abigail := createMember(t, client, "abigail@laravel.com")
		mobile, other := app(t, client), app(t, client)
		logIn(client)
		issued, kept := grant(t, client, mobile.ID, ""), grant(t, client, other.ID, "")
		hers, err := server.Issue(client.Context(), mobile, &abigail)
		if err != nil {
			t.Fatal(err)
		}
		api := client.NewBrowser()

		if err := server.RevokeAccess(client.Context(), &member, mobile.ID); err != nil {
			t.Fatal(err)
		}

		api.WithToken(issued.AccessToken).Get("/api/me").AssertUnauthorized()
		assertError(t, refresh(client, mobile.ID, issued.RefreshToken), http.StatusBadRequest, "invalid_grant")
		api.WithToken(kept.AccessToken).Get("/api/me").AssertOK()
		api.WithToken(hers.AccessToken).Get("/api/me").AssertOK().AssertSee("abigail@laravel.com")
	})
}

func TestCreateClientChecksWhatItRegisters(t *testing.T) {
	client, _ := newClient(t, "sqlite::memory:")

	for name, registration := range map[string]oauth.NewClient{
		"no name":                           {Redirects: []string{callback}},
		"a relative callback":               {Name: "App", Redirects: []string{"/callback"}},
		"a callback with a fragment":        {Name: "App", Redirects: []string{callback + "#token"}},
		"a callback with a space":           {Name: "App", Redirects: []string{"https://client.example/call back"}},
		"a public machine":                  {Name: "App", Public: true},
		"public client credentials":         {Name: "App", Public: true, Redirects: []string{callback}, Grants: []string{oauth.GrantAuthorizationCode, oauth.GrantClientCredentials}},
		"an authorization code, nowhere to": {Name: "App", Grants: []string{oauth.GrantAuthorizationCode}},
		"an unknown grant":                  {Name: "App", Redirects: []string{callback}, Grants: []string{"password"}},
		"a scope with a space":              {Name: "App", Redirects: []string{callback}, Scopes: []string{"orders read"}},
	} {
		if created, _, err := oauth.CreateClient(client.Context(), registration); err == nil {
			t.Errorf("CreateClient registered %s: %+v", name, created)
		}
	}
	client.AssertDatabaseCount("oauth_clients", 0)

	native, _ := register(t, client, oauth.NewClient{Name: "Desktop", Public: true, Redirects: []string{"com.example.app:/callback", "http://127.0.0.1:8123/callback"}})
	if !native.Allows(oauth.GrantAuthorizationCode) || !native.Allows(oauth.GrantRefreshToken) || native.Allows(oauth.GrantClientCredentials) || native.Confidential() {
		t.Errorf("the native client is %+v, not a public client for authorization codes", native)
	}
}
