package passkey_test

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/auth/passkey"
	"go.laravel.com/auth/passkey/passkeytest"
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

const origin = "http://localhost"

// Member is a user who logs in with passkeys.
type Member struct {
	ID            int64     `json:"id"`
	Email         string    `json:"email"`
	Password      string    `json:"-"`
	RememberToken *string   `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (Member) TableName() string { return "passkeytest_members" }

func (m Member) AuthIdentifier() string { return fmt.Sprint(m.ID) }

func (m Member) AuthPassword() string { return m.Password }

func (m Member) AuthRememberToken() string {
	if m.RememberToken == nil {
		return ""
	}

	return *m.RememberToken
}

func createMembers(ctx context.Context) error {
	return db.From(ctx).Schema().Create(ctx, "passkeytest_members", func(table *db.Blueprint) {
		table.ID()
		table.String("email").Unique()
		table.String("password")
		table.RememberToken()
		table.Timestamps()
	})
}

type listed struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

type submitted struct {
	Name       string         `json:"name"`
	Credential jsontext.Value `json:"credential"`
	Remember   bool           `json:"remember"`
}

func routes(route *routing.Router, cfg *config.Config) {
	page := func(text string) web.Handler {
		return func(*web.Request) *web.Response { return web.Text(text) }
	}

	route.Get("/login", page("Log in")).Name("login")
	route.Post("/login", func(r *web.Request) *web.Response {
		if err := auth.Attempt(r, r.FormValue("email"), r.FormValue("password"), false); err != nil {
			return web.Fail(err)
		}

		return web.Redirect("/dashboard")
	})
	route.Get("/confirm-password", page("confirm your password")).Name("password.confirm")
	route.Post("/confirm-password", func(r *web.Request) *web.Response {
		if err := auth.ConfirmPassword(r, r.FormValue("password")); err != nil {
			return web.Fail(err)
		}

		return web.Text("confirmed")
	})
	route.Middleware(auth.Authenticate{}).Get("/dashboard", func(r *web.Request) *web.Response {
		return web.Text("Hello, " + r.User[Member]().Email)
	})

	route.Post("/login/passkey/options", func(r *web.Request) *web.Response {
		options, err := passkey.LoginOptions(r)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(options)
	})
	route.Post("/login/passkey", func(r *web.Request) *web.Response {
		form, err := r.JSON[submitted]()
		if err != nil {
			return web.Fail(err)
		}
		if err := passkey.Login[Member](r, form.Credential, form.Remember); err != nil {
			return web.Fail(err)
		}

		return web.Text("Hello, " + r.User[Member]().Email)
	})

	// These routes have no middleware: the functions themselves turn away
	// guests and ask for the password.
	route.Post("/passkeys/options", func(r *web.Request) *web.Response {
		email := ""
		if member := r.User[Member](); member != nil {
			email = member.Email
		}
		options, err := passkey.RegistrationOptions(r, passkey.Account{Name: email, DisplayName: "Taylor"})
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(options)
	})
	route.Post("/passkeys", func(r *web.Request) *web.Response {
		form, err := r.JSON[submitted]()
		if err != nil {
			return web.Fail(err)
		}
		created, err := passkey.Register(r, form.Name, form.Credential)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(created)
	})
	route.Get("/passkeys", func(r *web.Request) *web.Response {
		passkeys, err := passkey.All(r)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(passkeys)
	})
	route.Patch("/passkeys/{passkey}", func(r *web.Request) *web.Response {
		if err := passkey.Rename(r, r.PathValue("passkey"), r.FormValue("name")); err != nil {
			return web.Fail(err)
		}

		return web.Text("renamed")
	})
	route.Delete("/passkeys/{passkey}", func(r *web.Request) *web.Response {
		if err := passkey.Delete(r, r.PathValue("passkey")); err != nil {
			return web.Fail(err)
		}

		return web.Text("deleted")
	})
}

func options(databaseURL string) laravel.Options {
	cfg := laraveltest.Config()
	cfg.App.Name = "Acme"
	cfg.Database.URL = databaseURL
	cfg.Hashing.Rounds = hash.MinRounds

	return laravel.Options{
		Config:  cfg,
		Drivers: []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Migrations: []db.Migration{
			{Name: "passkeytest_0001_create_members_table", Run: createMembers},
			{Name: "passkeytest_0002_create_passkeys_table", Run: passkey.CreateTable},
		},
		Routes: laravel.Routes{
			Web: routes,
			API: func(route *routing.Router, cfg *config.Config) {
				tokens := auth.Via(func(r *web.Request) (*Member, error) { return &Member{ID: 1}, nil })
				route.Middleware(tokens).Post("/passkeys/options", func(r *web.Request) *web.Response {
					if _, err := passkey.RegistrationOptions(r, passkey.Account{Name: "token"}); err != nil {
						return web.Fail(err)
					}

					return web.Text("options")
				})
			},
		},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			m.Web.Append(auth.Session[Member]{})
		},
	}
}

const email = "taylor@laravel.com"

// newClient returns a client at a frozen time, and a member whose password
// is "secret".
func newClient(t *testing.T, opts laravel.Options) (*laraveltest.Client, Member) {
	t.Helper()

	client := laraveltest.New(t, opts, laraveltest.RefreshDatabase).Freeze()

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

// logIn logs the browser in with the member's password and confirms it.
func logIn(client *laraveltest.Client, email string) {
	client.Post("/login", url.Values{"email": {email}, "password": {"secret"}}).AssertRedirect("/dashboard")
	client.Post("/confirm-password", url.Values{"password": {"secret"}}).AssertOK()
}

// create answers the browser's registration options with a new passkey.
func create(t *testing.T, client *laraveltest.Client, authenticator *passkeytest.Authenticator) jsontext.Value {
	t.Helper()

	options := client.PostJSON("/passkeys/options", nil).AssertOK().Body
	credential, err := authenticator.Create([]byte(options))
	if err != nil {
		t.Fatal(err)
	}

	return credential
}

// register adds a passkey of the authenticator to the logged-in member.
func register(t *testing.T, client *laraveltest.Client, authenticator *passkeytest.Authenticator, name string) listed {
	t.Helper()

	return client.PostJSON("/passkeys", submitted{Name: name, Credential: create(t, client, authenticator)}).AssertOK().JSON[listed]()
}

// assertion answers the browser's login options with the authenticator's
// passkey.
func assertion(t *testing.T, client *laraveltest.Client, authenticator *passkeytest.Authenticator) jsontext.Value {
	t.Helper()

	options := client.PostJSON("/login/passkey/options", nil).AssertOK().Body
	credential, err := authenticator.Get([]byte(options))
	if err != nil {
		t.Fatal(err)
	}

	return credential
}

func logInWith(client *laraveltest.Client, credential jsontext.Value) *webtest.Response {
	return client.PostJSON("/login/passkey", submitted{Credential: credential})
}

const (
	unverified = "The passkey could not be verified."
	expired    = "The passkey request has expired. Please try again."
)

func stored(t *testing.T, client *laraveltest.Client) []passkey.Passkey {
	t.Helper()

	passkeys, err := model.Query[passkey.Passkey]().OrderBy("id").Get(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return passkeys
}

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

func TestMembersRegisterAPasskeyAndLogInWithIt(t *testing.T) {
	eachDatabase(t, func(t *testing.T, databaseURL string) {
		client, member := newClient(t, options(databaseURL))
		other := createMember(t, client, "abigail@laravel.com")
		laptop := passkeytest.New(origin)

		// Adding a passkey asks for the password first.
		client.Post("/login", url.Values{"email": {email}, "password": {"secret"}}).AssertRedirect("/dashboard")
		client.Post("/passkeys/options", nil).AssertRedirect("/confirm-password")
		client.PostJSON("/passkeys/options", nil).AssertStatus(http.StatusLocked)
		client.Post("/confirm-password", url.Values{"password": {"secret"}}).AssertOK()

		body := client.PostJSON("/passkeys/options", nil).AssertOK().
			AssertJSONPath("rp.id", "localhost").
			AssertJSONPath("rp.name", "Acme").
			AssertJSONPath("user.name", email).
			AssertJSONPath("user.displayName", "Taylor").
			AssertJSONPath("attestation", "none").
			AssertJSONPath("authenticatorSelection.residentKey", "required").
			AssertJSONPath("authenticatorSelection.userVerification", "required").
			AssertJSONMissingPath("publicKey").
			Body
		// The authenticator learns an opaque handle, not the member's ID.
		var sent struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		}
		if err := json.Unmarshal([]byte(body), &sent); err != nil {
			t.Fatal(err)
		}
		if handle, err := base64.RawURLEncoding.DecodeString(sent.User.ID); err != nil || len(handle) != 32 {
			t.Fatalf("the user handle is %q, want 32 random bytes in base64url", sent.User.ID)
		}
		if challenge, err := base64.RawURLEncoding.DecodeString(sent.Challenge); err != nil || len(challenge) < 32 {
			t.Fatalf("the challenge is %q, want at least 32 random bytes in base64url", sent.Challenge)
		}

		credential, err := laptop.Create([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		created := client.PostJSON("/passkeys", submitted{Name: " MacBook ", Credential: credential}).AssertOK().JSON[listed]()
		if created.ID == 0 || created.Name != "MacBook" || created.LastUsedAt != nil {
			t.Fatalf("registered %+v, want an unused passkey named MacBook", created)
		}
		rows := stored(t, client)
		if len(rows) != 1 || rows[0].UserID != member.AuthIdentifier() || rows[0].UserType != "member" || len(rows[0].CredentialHash) != 64 {
			t.Fatalf("stored %+v, want one passkey of member %d", rows, member.ID)
		}
		// The response holds nothing of the key itself.
		for _, private := range []string{rows[0].CredentialHash, "publicKey", "credential", "user_handle", "user_id"} {
			if strings.Contains(client.GetJSON("/passkeys").AssertOK().AssertJSONCount("", 1).Body, private) {
				t.Errorf("the listed passkeys show %q", private)
			}
		}

		// The passkey logs in from a new browser, without email or password.
		browser := client.NewBrowser()
		browser.Get("/dashboard").AssertRedirect("/login")
		client.Travel(time.Minute)
		request := browser.PostJSON("/login/passkey/options", nil).AssertOK().
			AssertJSONPath("rpId", "localhost").
			AssertJSONPath("userVerification", "required").
			AssertJSONMissingPath("allowCredentials").
			Body
		signed, err := laptop.Get([]byte(request))
		if err != nil {
			t.Fatal(err)
		}
		logInWith(browser, signed).AssertOK().AssertSee("Hello, " + email).AssertAuthenticatedAs(&member)
		browser.Get("/dashboard").AssertOK()

		used := client.GetJSON("/passkeys").AssertOK().JSON[[]listed]()
		if len(used) != 1 || used[0].LastUsedAt == nil || used[0].LastUsedAt.Sub(client.Now()).Abs() > time.Second {
			t.Fatalf("after a login the passkeys are %+v, want one last used at %v", used, client.Now())
		}

		// It keeps working, and each login counts.
		for range 2 {
			again := client.NewBrowser()
			logInWith(again, assertion(t, again, laptop)).AssertOK().AssertAuthenticatedAs(&member)
		}

		// A login doesn't count as a confirmed password.
		browser.Post("/passkeys/options", nil).AssertRedirect("/confirm-password")

		// A member has several passkeys, each with a name.
		phone := passkeytest.New(origin)
		phone.Synced = true
		second := register(t, client, phone, "")
		if second.Name != "Passkey" {
			t.Errorf("a passkey without a name is called %q, want Passkey", second.Name)
		}
		for range 2 {
			mobile := client.NewBrowser()
			logInWith(mobile, assertion(t, mobile, phone)).AssertOK().AssertAuthenticatedAs(&member)
		}

		// Another member's passkey logs them in, not Taylor.
		theirs := passkeytest.New(origin)
		visitor := client.NewBrowser()
		logIn(visitor, other.Email)
		register(t, visitor, theirs, "Abigail's phone")
		visitor.GetJSON("/passkeys").AssertOK().AssertJSONCount("", 1).AssertJSONPath("0.name", "Abigail's phone")
		fresh := client.NewBrowser()
		logInWith(fresh, assertion(t, fresh, theirs)).AssertOK().AssertAuthenticatedAs(&other)

		// Members rename and remove their own passkeys only.
		client.Patch(fmt.Sprintf("/passkeys/%d", second.ID), url.Values{"name": {"Pixel"}}).AssertOK()
		visitor.Patch(fmt.Sprintf("/passkeys/%d", second.ID), url.Values{"name": {"Mine now"}}).AssertNotFound()
		visitor.Delete(fmt.Sprintf("/passkeys/%d", second.ID)).AssertNotFound()
		client.GetJSON("/passkeys").AssertOK().AssertJSONCount("", 2).AssertJSONPath("0.name", "MacBook").AssertJSONPath("1.name", "Pixel")

		// Removing one asks for the password, and then it no longer logs in.
		browser.Delete(fmt.Sprintf("/passkeys/%d", created.ID)).AssertRedirect("/confirm-password")
		client.Delete(fmt.Sprintf("/passkeys/%d", created.ID)).AssertOK()
		client.Delete(fmt.Sprintf("/passkeys/%d", created.ID)).AssertNotFound()
		client.Delete("/passkeys/none").AssertNotFound()
		removed := client.NewBrowser()
		logInWith(removed, assertion(t, removed, laptop)).AssertInvalidMessage("credential", unverified).AssertGuest()
		kept := client.NewBrowser()
		logInWith(kept, assertion(t, kept, phone)).AssertOK().AssertAuthenticatedAs(&member)
	})
}

func TestAnAnswerWorksOnceAndOnlyForItsOwnRequest(t *testing.T) {
	client, member := newClient(t, options("sqlite::memory:"))
	laptop := passkeytest.New(origin)
	logIn(client, email)
	register(t, client, laptop, "MacBook")

	// Nothing was asked: there is no request to answer.
	stale := assertion(t, client.NewBrowser(), laptop)
	guest := client.NewBrowser()
	logInWith(guest, stale).AssertInvalidMessage("credential", expired).AssertGuest()

	// An answer to another browser's request doesn't fit this one.
	browser := client.NewBrowser()
	browser.PostJSON("/login/passkey/options", nil).AssertOK()
	logInWith(browser, stale).AssertInvalidMessage("credential", unverified).AssertGuest()
	// And the failed attempt used the request up.
	logInWith(browser, assertion(t, client.NewBrowser(), laptop)).AssertInvalidMessage("credential", expired)

	// The answer logs in once.
	signed := assertion(t, browser, laptop)
	logInWith(browser, signed).AssertOK().AssertAuthenticatedAs(&member)
	logInWith(browser, signed).AssertInvalidMessage("credential", expired)
	replay := client.NewBrowser()
	replay.PostJSON("/login/passkey/options", nil).AssertOK()
	logInWith(replay, signed).AssertInvalidMessage("credential", unverified).AssertGuest()

	// A request waits five minutes for its answer.
	slow := client.NewBrowser()
	late := assertion(t, slow, laptop)
	client.Travel(5 * time.Minute)
	logInWith(slow, late).AssertInvalidMessage("credential", expired).AssertGuest()
	punctual := assertion(t, slow, laptop)
	client.Travel(5*time.Minute - time.Second)
	logInWith(slow, punctual).AssertOK()

	// So does a registration, and it also works once.
	phone := passkeytest.New(origin)
	credential := create(t, client, phone)
	client.Travel(5 * time.Minute)
	client.PostJSON("/passkeys", submitted{Name: "Phone", Credential: credential}).AssertInvalidMessage("credential", expired)
	credential = create(t, client, phone)
	client.PostJSON("/passkeys", submitted{Name: "Phone", Credential: credential}).AssertOK()
	client.PostJSON("/passkeys", submitted{Name: "Phone", Credential: credential}).AssertInvalidMessage("credential", expired)
	if rows := stored(t, client); len(rows) != 2 {
		t.Fatalf("stored %d passkeys, want 2", len(rows))
	}

	// Malformed answers fail like wrong ones.
	for _, junk := range []string{`{}`, `"passkey"`, `{"id":"AAAA","rawId":"AAAA","type":"public-key","response":{}}`} {
		broken := client.NewBrowser()
		broken.PostJSON("/login/passkey/options", nil).AssertOK()
		logInWith(broken, jsontext.Value(junk)).AssertInvalidMessage("credential", unverified).AssertGuest()
		create(t, client, passkeytest.New(origin))
		client.PostJSON("/passkeys", submitted{Name: "Junk", Credential: jsontext.Value(junk)}).AssertInvalidMessage("credential", unverified)
	}
}

func TestPasskeysAreRefusedFromAnotherSiteOrWithoutVerifyingTheUser(t *testing.T) {
	client, member := newClient(t, options("sqlite::memory:"))
	laptop := passkeytest.New(origin)
	logIn(client, email)
	register(t, client, laptop, "MacBook")

	// A page on another origin relays the request to the member's
	// authenticator, which signs that page's origin.
	phishing := laptop.Clone()
	phishing.Origin = "http://localhost.evil.example"
	browser := client.NewBrowser()
	request := browser.PostJSON("/login/passkey/options", nil).AssertOK().Body
	if _, err := phishing.Get([]byte(request)); err == nil {
		t.Fatal("a browser on another site used the passkey")
	}
	// Even a browser that would is turned away by the server.
	phishing.Origin = "http://evil.localhost"
	signed, err := phishing.Get([]byte(request))
	if err != nil {
		t.Fatal(err)
	}
	logInWith(browser, signed).AssertInvalidMessage("credential", unverified).AssertGuest()

	// A key that doesn't check a fingerprint or PIN is not enough to log in
	// without a password, or to be registered.
	bare := laptop.Clone()
	bare.SkipUserVerification = true
	logInWith(browser, assertion(t, browser, bare)).AssertInvalidMessage("credential", unverified).AssertGuest()
	key := passkeytest.New(origin)
	key.SkipUserVerification = true
	client.PostJSON("/passkeys", submitted{Name: "Key", Credential: create(t, client, key)}).AssertInvalidMessage("credential", unverified)
	evil := passkeytest.New("http://evil.localhost")
	client.PostJSON("/passkeys", submitted{Name: "Evil", Credential: create(t, client, evil)}).AssertInvalidMessage("credential", unverified)
	if rows := stored(t, client); len(rows) != 1 {
		t.Fatalf("stored %d passkeys, want 1", len(rows))
	}

	// A tampered signature fails.
	var tampered map[string]any
	if err := json.Unmarshal(assertion(t, browser, laptop), &tampered); err != nil {
		t.Fatal(err)
	}
	response := tampered["response"].(map[string]any)
	signature, _ := base64.RawURLEncoding.DecodeString(response["signature"].(string))
	signature[len(signature)-1] ^= 1
	response["signature"] = base64.RawURLEncoding.EncodeToString(signature)
	forged, _ := json.Marshal(tampered)
	logInWith(browser, forged).AssertInvalidMessage("credential", unverified).AssertGuest()

	// A passkey that this site never registered fails.
	stranger := passkeytest.New(origin)
	strangerOptions := `{"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","rp":{"id":"localhost"},"user":{"id":"AAAA"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}`
	if _, err := stranger.Create([]byte(strangerOptions)); err != nil {
		t.Fatal(err)
	}
	logInWith(browser, assertion(t, browser, stranger)).AssertInvalidMessage("credential", unverified).AssertGuest()

	// The real one still works.
	logInWith(browser, assertion(t, browser, laptop)).AssertOK().AssertAuthenticatedAs(&member)
}

func TestACopiedPasskeyIsRefusedOnceItsCountFallsBehind(t *testing.T) {
	client, member := newClient(t, options("sqlite::memory:"))
	key := passkeytest.New(origin)
	logIn(client, email)
	register(t, client, key, "Security key")

	for range 2 {
		browser := client.NewBrowser()
		logInWith(browser, assertion(t, browser, key)).AssertOK()
	}
	// Someone copied the key before those logins.
	thief := client.NewBrowser()
	clone := key.Clone()
	for range 3 {
		browser := client.NewBrowser()
		logInWith(browser, assertion(t, browser, key)).AssertOK()
	}
	// The copy has counted fewer uses than the server has seen.
	logInWith(thief, assertion(t, thief, clone)).AssertInvalidMessage("credential", unverified).AssertGuest()

	// The genuine key goes on working.
	browser := client.NewBrowser()
	logInWith(browser, assertion(t, browser, key)).AssertOK().AssertAuthenticatedAs(&member)
}

func TestADeviceRegistersOnce(t *testing.T) {
	client, _ := newClient(t, options("sqlite::memory:"))
	laptop := passkeytest.New(origin)
	logIn(client, email)
	register(t, client, laptop, "MacBook")

	// The options list the member's passkeys, so the device itself refuses.
	body := client.PostJSON("/passkeys/options", nil).AssertOK().AssertJSONCount("excludeCredentials", 1).Body
	if _, err := laptop.Create([]byte(body)); err == nil {
		t.Fatal("the authenticator registered a second passkey for one member")
	}

	// Another member doesn't learn which passkeys exist.
	other := createMember(t, client, "abigail@laravel.com")
	visitor := client.NewBrowser()
	logIn(visitor, other.Email)
	visitor.PostJSON("/passkeys/options", nil).AssertOK().AssertJSONMissingPath("excludeCredentials")
}

func TestARegistrationBelongsToTheMemberWhoStartedIt(t *testing.T) {
	opts := options("sqlite::memory:")
	opts.Config.Auth.PasswordTimeout = 2 * time.Minute
	client, _ := newClient(t, opts)
	other := createMember(t, client, "abigail@laravel.com")
	laptop := passkeytest.New(origin)

	// Guests log in first.
	guest := client.NewBrowser()
	guest.Post("/passkeys/options", nil).AssertRedirect("/login")
	guest.PostJSON("/passkeys", submitted{Name: "MacBook", Credential: jsontext.Value(`{}`)}).AssertUnauthorized()
	guest.GetJSON("/passkeys").AssertUnauthorized()
	guest.Patch("/passkeys/1", url.Values{"name": {"Mine"}}).AssertRedirect("/login")
	guest.Delete("/passkeys/1").AssertRedirect("/login")

	// Taylor starts, and then Abigail logs in on the same browser.
	logIn(client, email)
	credential := create(t, client, laptop)
	logIn(client, other.Email)
	client.PostJSON("/passkeys", submitted{Name: "MacBook", Credential: credential}).AssertInvalidMessage("credential", expired)
	if rows := stored(t, client); len(rows) != 0 {
		t.Fatalf("stored %+v, want no passkey", rows)
	}

	// Finishing asks for the password too, once its confirmation has lapsed.
	credential = create(t, client, laptop)
	client.Travel(2 * time.Minute)
	client.PostJSON("/passkeys", submitted{Name: "MacBook", Credential: credential}).AssertStatus(http.StatusLocked)
}

func TestAPasskeyOnlyLogsInAMemberWhoMayLogIn(t *testing.T) {
	client, member := newClient(t, options("sqlite::memory:"))
	laptop := passkeytest.New(origin)
	logIn(client, email)
	register(t, client, laptop, "MacBook")

	if err := model.Delete(client.Context(), &member); err != nil {
		t.Fatal(err)
	}
	browser := client.NewBrowser()
	logInWith(browser, assertion(t, browser, laptop)).AssertInvalidMessage("credential", unverified).AssertGuest()
}

func TestThePasskeySiteFollowsTheConfiguration(t *testing.T) {
	opts := options("sqlite::memory:")
	opts.Config.App.URL = "https://app.example.com:8443"
	client, _ := newClient(t, opts)
	logIn(client, email)
	client.PostJSON("/passkeys/options", nil).AssertOK().AssertJSONPath("rp.id", "app.example.com")
	register(t, client, passkeytest.New("https://app.example.com:8443"), "MacBook")
	client.PostJSON("/passkeys", submitted{Credential: create(t, client, passkeytest.New("https://app.example.com"))}).
		AssertInvalidMessage("credential", unverified)

	// PASSKEY_RELYING_PARTY and PASSKEY_ORIGINS share passkeys between
	// subdomains.
	shared := options("sqlite::memory:")
	shared.Config.App.URL = "https://app.example.com"
	shared.Config.Auth.Passkeys = config.Passkeys{RelyingParty: "example.com", Origins: []string{"https://app.example.com", "https://admin.example.com"}}
	client, member := newClient(t, shared)
	logIn(client, email)
	laptop := passkeytest.New("https://app.example.com")
	client.PostJSON("/passkeys/options", nil).AssertOK().AssertJSONPath("rp.id", "example.com")
	register(t, client, laptop, "MacBook")
	admin := laptop.Clone()
	admin.Origin = "https://admin.example.com"
	browser := client.NewBrowser()
	logInWith(browser, assertion(t, browser, admin)).AssertOK().AssertAuthenticatedAs(&member)
	elsewhere := laptop.Clone()
	elsewhere.Origin = "https://blog.example.com"
	logInWith(browser, assertion(t, browser, elsewhere)).AssertInvalidMessage("credential", unverified)
}

func TestPasskeysNeedASession(t *testing.T) {
	client := laraveltest.New(t, options("sqlite::memory:"), laraveltest.RefreshDatabase)

	client.PostJSON("/api/passkeys/options", nil).AssertStatus(http.StatusInternalServerError)
}
