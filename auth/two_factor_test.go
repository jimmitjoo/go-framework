package auth_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/auth/totp"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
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

// Account is a user who can turn on two-factor authentication.
type Account struct {
	ID                     int64      `json:"id"`
	Email                  string     `json:"email"`
	Password               string     `json:"-"`
	RememberToken          *string    `json:"-"`
	TwoFactorSecret        *string    `json:"-"`
	TwoFactorRecoveryCodes *string    `json:"-"`
	TwoFactorConfirmedAt   *time.Time `json:"-"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

func (Account) TableName() string { return "authtest_accounts" }

func (a Account) AuthIdentifier() string { return fmt.Sprint(a.ID) }

func (a Account) AuthPassword() string { return a.Password }

func (a Account) AuthRememberToken() string {
	if a.RememberToken == nil {
		return ""
	}

	return *a.RememberToken
}

func (a Account) AuthTwoFactor() auth.TwoFactor {
	return auth.TwoFactor{Secret: a.TwoFactorSecret, RecoveryCodes: a.TwoFactorRecoveryCodes, ConfirmedAt: a.TwoFactorConfirmedAt}
}

func createAccounts(ctx context.Context) error {
	return db.From(ctx).Schema().Create(ctx, "authtest_accounts", func(table *db.Blueprint) {
		table.ID()
		table.String("email").Unique()
		table.String("password")
		table.RememberToken()
		table.Text("two_factor_secret").Nullable()
		table.Text("two_factor_recovery_codes").Nullable()
		table.Timestamp("two_factor_confirmed_at").Nullable()
		table.Timestamps()
	})
}

type twoFactorSetup struct {
	Secret string `json:"secret"`
	URL    string `json:"url"`
}

type recoveryCodes struct {
	RecoveryCodes []string `json:"recovery_codes"`
}

func twoFactorRoutes(challengePage bool) func(route *routing.Router, cfg *config.Config) {
	page := func(text string) web.Handler {
		return func(*web.Request) *web.Response { return web.Text(text) }
	}

	return func(route *routing.Router, cfg *config.Config) {
		route.Get("/login", page("Log in")).Name("login")
		route.Post("/login", func(r *web.Request) *web.Response {
			var body struct {
				Email    string `json:"email"`
				Password string `json:"password"`
				Remember bool   `json:"remember"`
			}
			if err := r.BindInto(&body); err != nil {
				return web.Fail(err)
			}
			if err := auth.Attempt(r, body.Email, body.Password, body.Remember); err != nil {
				return web.Fail(err)
			}

			return auth.RedirectIntended("/dashboard")
		})
		route.Post("/login-without-password", func(r *web.Request) *web.Response {
			account, err := model.Query[Account]().Where("email", "=", r.FormValue("email")).First(r)
			if err != nil {
				return web.Fail(err)
			}
			login := auth.LoginWithTwoFactor[Account]
			if r.FormValue("trusted") != "" {
				login = auth.Login[Account]
			}
			if err := login(r, &account, false); err != nil {
				return web.Fail(err)
			}

			return web.Redirect("/dashboard")
		})
		route.Post("/logout", func(r *web.Request) *web.Response {
			if err := auth.Logout(r); err != nil {
				return web.Fail(err)
			}

			return web.Redirect("/")
		})

		challenge := route.Get("/two-factor-challenge", func(r *web.Request) *web.Response {
			if !auth.TwoFactorPending(r) {
				return web.Redirect("/login")
			}

			return web.Text("enter your code")
		})
		if challengePage {
			challenge.Name("two-factor.login")
		}
		route.Post("/two-factor-challenge", func(r *web.Request) *web.Response {
			var body struct {
				Code         string `json:"code"`
				RecoveryCode string `json:"recovery_code"`
			}
			if err := r.BindInto(&body); err != nil {
				return web.Fail(err)
			}
			verify, code := auth.VerifyTwoFactor, body.Code
			if body.RecoveryCode != "" {
				verify, code = auth.VerifyRecoveryCode, body.RecoveryCode
			}
			if err := verify(r, code); err != nil {
				return web.Fail(err)
			}

			return auth.RedirectIntended("/dashboard")
		})

		route.Get("/confirm-password", page("confirm your password")).Name("password.confirm")
		route.Post("/confirm-password", func(r *web.Request) *web.Response {
			if err := auth.ConfirmPassword(r, r.FormValue("password")); err != nil {
				return web.Fail(err)
			}

			return web.Text("confirmed")
		})

		route.Middleware(auth.Authenticate{}).Group(func(route *routing.Router) {
			route.Get("/dashboard", func(r *web.Request) *web.Response {
				return web.Text("Hello, " + r.User[Account]().Email)
			})
			route.Get("/reports", page("reports"))
		})

		// These routes have no middleware: the functions themselves turn
		// away guests and ask for the password.
		route.Post("/two-factor", func(r *web.Request) *web.Response {
			email := ""
			if account := r.User[Account](); account != nil {
				email = account.Email
			}
			setup, err := auth.EnableTwoFactor(r, email)
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(twoFactorSetup{Secret: setup.Secret, URL: setup.URL})
		})
		route.Post("/two-factor/confirm", func(r *web.Request) *web.Response {
			codes, err := auth.ConfirmTwoFactor(r, r.FormValue("code"))
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(recoveryCodes{RecoveryCodes: codes})
		})
		route.Post("/two-factor/recovery-codes", func(r *web.Request) *web.Response {
			codes, err := auth.RegenerateRecoveryCodes(r)
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(recoveryCodes{RecoveryCodes: codes})
		})
		route.Delete("/two-factor", func(r *web.Request) *web.Response {
			if err := auth.DisableTwoFactor(r); err != nil {
				return web.Fail(err)
			}

			return web.Text("disabled")
		})
	}
}

func twoFactorOptions(databaseURL string, challengePage bool) laravel.Options {
	cfg := laraveltest.Config()
	cfg.App.Name = "Acme"
	cfg.Database.URL = databaseURL
	cfg.Hashing.Rounds = hash.MinRounds

	return laravel.Options{
		Config:     cfg,
		Drivers:    []db.Driver{sqlite.Driver, postgres.Driver, mysql.Driver},
		Migrations: []db.Migration{{Name: "authtest_0001_create_accounts_table", Run: createAccounts}},
		Routes: laravel.Routes{
			Web: twoFactorRoutes(challengePage),
			API: func(route *routing.Router, cfg *config.Config) {
				tokens := auth.Via(func(r *web.Request) (*Account, error) { return &Account{ID: 1}, nil })
				route.Middleware(tokens).Post("/two-factor", func(r *web.Request) *web.Response {
					if _, err := auth.EnableTwoFactor(r, "token"); err != nil {
						return web.Fail(err)
					}

					return web.Text("enabled")
				})
			},
		},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			m.Web.Append(auth.Session[Account]{})
		},
	}
}

const twoFactorEmail = "taylor@laravel.com"

// newTwoFactorClient returns a client at a frozen time, and an account whose
// password is "secret".
func newTwoFactorClient(t *testing.T, opts laravel.Options) (*laraveltest.Client, Account) {
	t.Helper()

	client := laraveltest.New(t, opts, laraveltest.RefreshDatabase).Freeze()

	return client, createAccount(t, client, twoFactorEmail)
}

func createAccount(t *testing.T, client *laraveltest.Client, email string) Account {
	t.Helper()

	hashed, err := hash.Hasher{Rounds: hash.MinRounds}.Make("secret")
	if err != nil {
		t.Fatal(err)
	}
	account := Account{Email: email, Password: hashed}
	if err := model.Create(client.Context(), &account); err != nil {
		t.Fatal(err)
	}

	return account
}

func logIn(client *laraveltest.Client) *webtest.Response {
	return client.Post("/login", url.Values{"email": {twoFactorEmail}, "password": {"secret"}})
}

func confirmPassword(client *laraveltest.Client) {
	client.Post("/confirm-password", url.Values{"password": {"secret"}}).AssertOK()
}

func codeAt(t *testing.T, client *laraveltest.Client, secret string) string {
	t.Helper()

	code, err := totp.Code(secret, client.Now())
	if err != nil {
		t.Fatal(err)
	}

	return code
}

// wrongCode returns a code that no accepted time step has.
func wrongCode(t *testing.T, client *laraveltest.Client, secret string) string {
	t.Helper()

	accepted := map[string]bool{}
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		code, err := totp.Code(secret, client.Now().Add(offset))
		if err != nil {
			t.Fatal(err)
		}
		accepted[code] = true
	}
	for _, code := range []string{"000000", "111111", "222222", "333333"} {
		if !accepted[code] {
			return code
		}
	}
	t.Fatal("every candidate is an accepted code")

	return ""
}

func challenge(client *laraveltest.Client, code string) *webtest.Response {
	return client.Post("/two-factor-challenge", url.Values{"code": {code}})
}

func recoverWith(client *laraveltest.Client, code string) *webtest.Response {
	return client.Post("/two-factor-challenge", url.Values{"recovery_code": {code}})
}

// enableTwoFactor logs the client's browser in and turns two-factor
// authentication on, and then moves the clock to the next time step, where the
// code that confirmed it is no longer the current one.
func enableTwoFactor(t *testing.T, client *laraveltest.Client) (secret string, codes []string) {
	t.Helper()

	logIn(client).AssertRedirect("/dashboard")
	confirmPassword(client)
	secret = client.Post("/two-factor", nil).AssertOK().JSON[twoFactorSetup]().Secret
	codes = client.Post("/two-factor/confirm", url.Values{"code": {codeAt(t, client, secret)}}).AssertOK().JSON[recoveryCodes]().RecoveryCodes
	client.Travel(30 * time.Second)

	return secret, codes
}

func storedAccount(t *testing.T, client *laraveltest.Client, account Account) Account {
	t.Helper()

	stored, err := model.Find[Account](client.Context(), account.ID)
	if err != nil {
		t.Fatal(err)
	}

	return stored
}

func eachAuthDatabase(t *testing.T, test func(t *testing.T, databaseURL string)) {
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

func TestUsersTurnOnTwoFactorAndLogInWithACode(t *testing.T) {
	eachAuthDatabase(t, func(t *testing.T, databaseURL string) {
		client, account := newTwoFactorClient(t, twoFactorOptions(databaseURL, true))

		// Turning it on asks for the password first.
		logIn(client).AssertRedirect("/dashboard")
		client.Post("/two-factor", nil).AssertRedirect("/confirm-password")
		client.PostJSON("/two-factor", nil).AssertStatus(http.StatusLocked).AssertJSONPath("message", "Password confirmation required.")
		confirmPassword(client)

		setup := client.Post("/two-factor", nil).AssertOK().JSON[twoFactorSetup]()
		if len(setup.Secret) != 32 {
			t.Fatalf("the secret is %q, want 32 base32 characters", setup.Secret)
		}
		if want := totp.URL("Acme", twoFactorEmail, setup.Secret); setup.URL != want {
			t.Errorf("the URL is %s, want %s", setup.URL, want)
		}
		stored := storedAccount(t, client, account)
		if stored.TwoFactorSecret == nil || strings.Contains(*stored.TwoFactorSecret, setup.Secret) || len(*stored.TwoFactorSecret) < 64 {
			t.Fatalf("the stored secret is %v, want it encrypted", stored.TwoFactorSecret)
		}
		if stored.TwoFactorConfirmedAt != nil || stored.TwoFactorRecoveryCodes != nil {
			t.Fatal("two-factor authentication counts as on before a code confirmed it")
		}

		// Until a code confirms the secret, the password alone logs in.
		logIn(client.NewBrowser()).AssertRedirect("/dashboard")

		client.Post("/two-factor/confirm", url.Values{"code": {wrongCode(t, client, setup.Secret)}}).
			AssertInvalidMessage("code", "The provided two-factor authentication code is invalid.")
		codes := client.Post("/two-factor/confirm", url.Values{"code": {codeAt(t, client, setup.Secret)}}).AssertOK().JSON[recoveryCodes]().RecoveryCodes
		if len(codes) != 8 || len(codes[0]) != 21 || codes[0] == codes[1] {
			t.Fatalf("got the recovery codes %v, want eight different codes of 21 characters", codes)
		}
		stored = storedAccount(t, client, account)
		if stored.TwoFactorConfirmedAt == nil || stored.TwoFactorConfirmedAt.Sub(client.Now()).Abs() > time.Second {
			t.Errorf("confirmed at %v, want %v", stored.TwoFactorConfirmedAt, client.Now())
		}
		for _, code := range codes {
			if strings.Contains(*stored.TwoFactorRecoveryCodes, code) || strings.Contains(strings.ToUpper(*stored.TwoFactorRecoveryCodes), strings.ReplaceAll(code, "-", "")) {
				t.Fatalf("the stored recovery codes %s hold the code %s itself", *stored.TwoFactorRecoveryCodes, code)
			}
		}
		// The session that turned it on stays logged in.
		client.Get("/dashboard").AssertOK()

		// From now on the password only starts a login.
		browser := client.NewBrowser()
		browser.Get("/reports").AssertRedirect("/login")
		logIn(browser).AssertRedirect("/two-factor-challenge").AssertGuest()
		browser.Get("/reports").AssertRedirect("/login")
		browser.Get("/two-factor-challenge").AssertOK().AssertSee("enter your code")

		// The code that confirmed the secret doesn't log in as well.
		challenge(browser, codeAt(t, client, setup.Secret)).AssertInvalid("code").AssertGuest()
		client.Travel(30 * time.Second)
		challenge(browser, wrongCode(t, client, setup.Secret)).
			AssertInvalidMessage("code", "The provided two-factor authentication code is invalid.").
			AssertGuest()
		code := codeAt(t, client, setup.Secret)
		challenge(browser, code[:3]+" "+code[3:]).AssertRedirect("/reports").AssertAuthenticatedAs(&account)
		browser.Get("/dashboard").AssertOK().AssertSee("Hello, " + twoFactorEmail)
		browser.Get("/two-factor-challenge").AssertRedirect("/login")

		// A code logs in once, even while its time step lasts.
		replay := client.NewBrowser()
		logIn(replay).AssertRedirect("/two-factor-challenge")
		challenge(replay, code).AssertInvalid("code").AssertGuest()
		// The clock of the user's phone may be a step ahead, and its code
		// is spent when the server's clock gets there.
		ahead, err := totp.Code(setup.Secret, client.Now().Add(30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		challenge(replay, ahead).AssertRedirect("/dashboard")
		client.Travel(30 * time.Second)
		late := client.NewBrowser()
		logIn(late).AssertRedirect("/two-factor-challenge")
		challenge(late, ahead).AssertInvalid("code")
		// Or a step behind.
		client.Travel(60 * time.Second)
		behind, err := totp.Code(setup.Secret, client.Now().Add(-30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		challenge(late, behind).AssertRedirect("/dashboard")

		// A recovery code logs in once.
		lost := client.NewBrowser()
		logIn(lost).AssertRedirect("/two-factor-challenge")
		recoverWith(lost, "AAAAAAAAAA-AAAAAAAAAA").
			AssertInvalidMessage("recovery_code", "The provided recovery code is invalid.").
			AssertGuest()
		recoverWith(lost, " "+strings.ToLower(codes[3])+" ").AssertRedirect("/dashboard").AssertAuthenticatedAs(&account)
		again := client.NewBrowser()
		logIn(again).AssertRedirect("/two-factor-challenge")
		recoverWith(again, codes[3]).AssertInvalid("recovery_code").AssertGuest()
		recoverWith(again, codes[0]).AssertRedirect("/dashboard")

		// Turning it off asks for the password, and then the password logs in
		// alone again.
		lost.Delete("/two-factor").AssertRedirect("/confirm-password")
		client.Delete("/two-factor").AssertOK()
		stored = storedAccount(t, client, account)
		if stored.TwoFactorSecret != nil || stored.TwoFactorRecoveryCodes != nil || stored.TwoFactorConfirmedAt != nil {
			t.Errorf("after turning it off the account still stores %+v", stored.AuthTwoFactor())
		}
		logIn(client.NewBrowser()).AssertRedirect("/dashboard")
	})
}

func TestTwoFactorCodesAreThrottledForEachUser(t *testing.T) {
	client, _ := newTwoFactorClient(t, twoFactorOptions("sqlite::memory:", true))
	secret, codes := enableTwoFactor(t, client)
	other := createAccount(t, client, "abigail@laravel.com")

	browser := client.NewBrowser()
	logIn(browser).AssertRedirect("/two-factor-challenge")
	for range 3 {
		challenge(browser, wrongCode(t, client, secret)).AssertInvalidMessage("code", "The provided two-factor authentication code is invalid.")
	}
	// Codes and recovery codes share the count, in every browser.
	for range 2 {
		recoverWith(browser, "AAAAAAAAAA-AAAAAAAAAA").AssertInvalidMessage("recovery_code", "The provided recovery code is invalid.")
	}
	second := client.NewBrowser()
	logIn(second).AssertRedirect("/two-factor-challenge")
	challenge(second, codeAt(t, client, secret)).AssertInvalidMessage("code", "Too many attempts. Please try again in 12 seconds.").AssertGuest()
	recoverWith(second, codes[0]).AssertInvalidMessage("recovery_code", "Too many attempts. Please try again in 12 seconds.")

	// Confirming a new secret counts for its own user.
	acting := client.NewBrowser().ActingAs(&other).WithSession(map[string]any{auth.PasswordConfirmedKey: client.Now().Unix()})
	otherSecret := acting.Post("/two-factor", nil).AssertOK().JSON[twoFactorSetup]().Secret
	for range 5 {
		acting.Post("/two-factor/confirm", url.Values{"code": {wrongCode(t, client, otherSecret)}}).AssertInvalid("code")
	}
	acting.Post("/two-factor/confirm", url.Values{"code": {codeAt(t, client, otherSecret)}}).
		AssertInvalidMessage("code", "Too many attempts. Please try again in 12 seconds.")

	// A code that passes clears the count.
	client.Travel(12 * time.Second)
	challenge(second, codeAt(t, client, secret)).AssertRedirect("/dashboard")
	third := client.NewBrowser()
	logIn(third).AssertRedirect("/two-factor-challenge")
	for range 5 {
		challenge(third, wrongCode(t, client, secret)).AssertInvalidMessage("code", "The provided two-factor authentication code is invalid.")
	}
}

func TestAStartedLoginWaitsTenMinutesForItsCode(t *testing.T) {
	client, account := newTwoFactorClient(t, twoFactorOptions("sqlite::memory:", true))
	secret, _ := enableTwoFactor(t, client)

	// Nothing to finish: the user logs in first.
	guest := client.NewBrowser()
	challenge(guest, codeAt(t, client, secret)).AssertRedirect("/login").AssertGuest()
	guest.PostJSON("/two-factor-challenge", map[string]string{"code": codeAt(t, client, secret)}).AssertUnauthorized()
	guest.Get("/two-factor-challenge").AssertRedirect("/login")

	browser := client.NewBrowser()
	logIn(browser).AssertRedirect("/two-factor-challenge")
	client.Travel(10*time.Minute - time.Second)
	browser.Get("/two-factor-challenge").AssertOK()
	client.Travel(time.Second)
	browser.Get("/two-factor-challenge").AssertRedirect("/login")
	challenge(browser, codeAt(t, client, secret)).AssertRedirect("/login").AssertGuest()

	// The login starts over, and its code works once it does.
	logIn(browser).AssertRedirect("/two-factor-challenge")
	challenge(browser, codeAt(t, client, secret)).AssertRedirect("/dashboard").AssertAuthenticatedAs(&account)

	// A wrong password starts nothing.
	wrong := client.NewBrowser()
	wrong.Post("/login", url.Values{"email": {twoFactorEmail}, "password": {"wrong"}}).AssertInvalid("email")
	wrong.Get("/two-factor-challenge").AssertRedirect("/login")
}

func TestTheChallengeRemembersTheUserWhenTheLoginAskedTo(t *testing.T) {
	client, account := newTwoFactorClient(t, twoFactorOptions("sqlite::memory:", true))
	secret, _ := enableTwoFactor(t, client)

	browser := client.NewBrowser()
	browser.Post("/login", url.Values{"email": {twoFactorEmail}, "password": {"secret"}, "remember": {"1"}}).
		AssertRedirect("/two-factor-challenge").
		AssertCookieMissing("remember_web")
	challenge(browser, codeAt(t, client, secret)).AssertRedirect("/dashboard").AssertCookiePresent("remember_web").AssertAuthenticatedAs(&account)

	client.Travel(30 * time.Second)
	plain := client.NewBrowser()
	logIn(plain).AssertRedirect("/two-factor-challenge")
	challenge(plain, codeAt(t, client, secret)).AssertRedirect("/dashboard").AssertCookieMissing("remember_web")
}

func TestClientsWithoutAChallengePageLearnThatACodeIsNeeded(t *testing.T) {
	client, _ := newTwoFactorClient(t, twoFactorOptions("sqlite::memory:", true))
	secret, _ := enableTwoFactor(t, client)

	spa := client.NewBrowser()
	spa.PostJSON("/login", map[string]string{"email": twoFactorEmail, "password": "secret"}).
		AssertStatus(http.StatusConflict).
		AssertJSONPath("message", "Two-factor authentication required.").
		AssertJSONPath("two_factor", true).
		AssertGuest()
	spa.PostJSON("/two-factor-challenge", map[string]string{"code": wrongCode(t, client, secret)}).AssertUnprocessable().AssertInvalid("code")
	spa.PostJSON("/two-factor-challenge", map[string]string{"code": codeAt(t, client, secret)}).AssertRedirect("/dashboard")

	// An application that names no challenge page answers browsers the
	// same way.
	bare, _ := newTwoFactorClient(t, twoFactorOptions("sqlite::memory:", false))
	enableTwoFactor(t, bare)
	logIn(bare.NewBrowser()).AssertStatus(http.StatusConflict)
}

func TestLoginWithTwoFactorChallengesAUserWhoDidNotTypeAPassword(t *testing.T) {
	client, account := newTwoFactorClient(t, twoFactorOptions("sqlite::memory:", true))
	other := createAccount(t, client, "abigail@laravel.com")

	// Without two-factor authentication it logs in like Login.
	client.NewBrowser().Post("/login-without-password", url.Values{"email": {other.Email}}).AssertRedirect("/dashboard").AssertAuthenticatedAs(&other)

	secret, _ := enableTwoFactor(t, client)
	browser := client.NewBrowser()
	browser.Post("/login-without-password", url.Values{"email": {twoFactorEmail}}).AssertRedirect("/two-factor-challenge").AssertGuest()
	challenge(browser, codeAt(t, client, secret)).AssertRedirect("/dashboard").AssertAuthenticatedAs(&account)

	// Login logs in whoever the application vouches for.
	client.NewBrowser().Post("/login-without-password", url.Values{"email": {twoFactorEmail}, "trusted": {"1"}}).
		AssertRedirect("/dashboard").
		AssertAuthenticatedAs(&account)

	// Logging in as someone else abandons a started login.
	mixed := client.NewBrowser()
	logIn(mixed).AssertRedirect("/two-factor-challenge")
	mixed.Post("/login-without-password", url.Values{"email": {other.Email}}).AssertRedirect("/dashboard")
	client.Travel(30 * time.Second)
	challenge(mixed, codeAt(t, client, secret)).AssertRedirect("/login").AssertAuthenticatedAs(&other)
}

func TestTwoFactorChangesNeedTheRightState(t *testing.T) {
	client, account := newTwoFactorClient(t, twoFactorOptions("sqlite::memory:", true))

	// Guests log in first.
	guest := client.NewBrowser()
	guest.Post("/two-factor", nil).AssertRedirect("/login")
	guest.Post("/two-factor/confirm", url.Values{"code": {"123456"}}).AssertRedirect("/login")
	guest.Post("/two-factor/recovery-codes", nil).AssertRedirect("/login")
	guest.Delete("/two-factor").AssertRedirect("/login")

	// Nothing to confirm or regenerate before it's turned on.
	logIn(client).AssertRedirect("/dashboard")
	confirmPassword(client)
	client.Post("/two-factor/confirm", url.Values{"code": {"123456"}}).AssertStatus(http.StatusConflict)
	client.Post("/two-factor/recovery-codes", nil).AssertStatus(http.StatusConflict)

	// Asking again before confirming replaces the secret.
	first := client.Post("/two-factor", nil).AssertOK().JSON[twoFactorSetup]().Secret
	second := client.Post("/two-factor", nil).AssertOK().JSON[twoFactorSetup]().Secret
	client.Post("/two-factor/recovery-codes", nil).AssertStatus(http.StatusConflict)
	client.Post("/two-factor/confirm", url.Values{"code": {codeAt(t, client, first)}}).AssertInvalid("code")
	codes := client.Post("/two-factor/confirm", url.Values{"code": {codeAt(t, client, second)}}).AssertOK().JSON[recoveryCodes]().RecoveryCodes

	// Once it's on, a second secret can't replace the first.
	client.Post("/two-factor", nil).AssertStatus(http.StatusConflict)
	client.Travel(30 * time.Second)
	client.Post("/two-factor/confirm", url.Values{"code": {codeAt(t, client, second)}}).AssertStatus(http.StatusConflict)
	if stored := storedAccount(t, client, account); stored.TwoFactorConfirmedAt == nil {
		t.Fatal("two-factor authentication went off")
	}

	// New recovery codes replace the old ones, and ask for the password.
	other := client.NewBrowser()
	logIn(other).AssertRedirect("/two-factor-challenge")
	challenge(other, codeAt(t, client, second)).AssertRedirect("/dashboard")
	other.Post("/two-factor/recovery-codes", nil).AssertRedirect("/confirm-password")
	fresh := client.Post("/two-factor/recovery-codes", nil).AssertOK().JSON[recoveryCodes]().RecoveryCodes
	if len(fresh) != 8 || fresh[0] == codes[0] {
		t.Fatalf("got the recovery codes %v after %v", fresh, codes)
	}
	lost := client.NewBrowser()
	logIn(lost).AssertRedirect("/two-factor-challenge")
	recoverWith(lost, codes[0]).AssertInvalid("recovery_code")
	recoverWith(lost, fresh[0]).AssertRedirect("/dashboard")
}

func TestConcurrentLoginsWithOneRecoveryCodeLetOneWin(t *testing.T) {
	client, account := newTwoFactorClient(t, twoFactorOptions("sqlite::memory:", true))
	_, codes := enableTwoFactor(t, client)

	// Two browsers spend the same code, and a third spends another one.
	spent := []string{codes[0], codes[0], codes[1]}
	browsers := make([]*laraveltest.Client, len(spent))
	for i := range browsers {
		browsers[i] = client.NewBrowser()
		logIn(browsers[i]).AssertRedirect("/two-factor-challenge")
	}
	pages := make([]string, len(spent))
	start := make(chan struct{})
	var done sync.WaitGroup
	for i, code := range spent {
		done.Go(func() {
			<-start
			// The client follows the redirect to the dashboard, or back
			// to the challenge.
			pages[i] = recoverWith(browsers[i], code).Body
		})
	}
	close(start)
	done.Wait()

	winners := 0
	for _, page := range pages[:2] {
		if strings.HasPrefix(page, "Hello, ") {
			winners++
		}
	}
	if winners != 1 || !strings.HasPrefix(pages[2], "Hello, ") {
		t.Fatalf("the browsers reached %q, want one of the first two and the third on the dashboard", pages)
	}

	// Neither spent code came back when the other was removed.
	for _, code := range codes[:2] {
		browser := client.NewBrowser()
		logIn(browser).AssertRedirect("/two-factor-challenge")
		recoverWith(browser, code).AssertInvalid("recovery_code")
	}
	browser := client.NewBrowser()
	logIn(browser).AssertRedirect("/two-factor-challenge")
	recoverWith(browser, codes[2]).AssertRedirect("/dashboard").AssertAuthenticatedAs(&account)
}

func TestSecretsEncryptedWithAPreviousKeyKeepWorking(t *testing.T) {
	opts := twoFactorOptions("sqlite::memory:", true)
	old := opts.Config.App.Key
	client, account := newTwoFactorClient(t, opts)
	secret, codes := enableTwoFactor(t, client)
	stored := storedAccount(t, client, account)

	rotated := twoFactorOptions("sqlite::memory:", true)
	rotated.Config.App.Key = "base64:" + strings.Repeat("QUJD", 10) + "QUI="
	rotated.Config.App.PreviousKeys = []string{old}
	next, moved := newTwoFactorClient(t, rotated)
	err := model.Update(next.Context(), &moved, db.Values{
		"two_factor_secret":         stored.TwoFactorSecret,
		"two_factor_recovery_codes": stored.TwoFactorRecoveryCodes,
		"two_factor_confirmed_at":   stored.TwoFactorConfirmedAt,
	})
	if err != nil {
		t.Fatal(err)
	}

	browser := next.NewBrowser()
	logIn(browser).AssertRedirect("/two-factor-challenge")
	challenge(browser, codeAt(t, next, secret)).AssertRedirect("/dashboard")
	lost := next.NewBrowser()
	logIn(lost).AssertRedirect("/two-factor-challenge")
	recoverWith(lost, codes[0]).AssertRedirect("/dashboard")
}

func TestTestsCreateAUserWhoHasTwoFactorOn(t *testing.T) {
	client := laraveltest.New(t, twoFactorOptions("sqlite::memory:", true), laraveltest.RefreshDatabase)
	secret := totp.NewSecret()
	encrypted, err := crypt.EncryptString(client.Context(), secret)
	if err != nil {
		t.Fatal(err)
	}
	account, now := createAccount(t, client, twoFactorEmail), client.Now()
	if err := model.Update(client.Context(), &account, db.Values{"two_factor_secret": encrypted, "two_factor_confirmed_at": now}); err != nil {
		t.Fatal(err)
	}

	logIn(client).AssertRedirect("/two-factor-challenge")
	challenge(client, codeAt(t, client, secret)).AssertRedirect("/dashboard").AssertAuthenticatedAs(&account)
}

func TestTwoFactorNeedsASession(t *testing.T) {
	client := laraveltest.New(t, twoFactorOptions("sqlite::memory:", true), laraveltest.RefreshDatabase)

	client.PostJSON("/api/two-factor", nil).AssertStatus(http.StatusInternalServerError)
}
