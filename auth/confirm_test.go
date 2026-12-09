package auth_test

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"
)

// confirmOptions adds pages that need a confirmed password to the
// application, and the page that confirms it when confirmPage is true.
func confirmOptions(confirmPage bool) laravel.Options {
	opts := options()
	base := opts.Routes.Web
	opts.Routes.Web = func(route *routing.Router, cfg *config.Config) {
		base(route, cfg)

		page := func(text string) web.Handler {
			return func(*web.Request) *web.Response { return web.Text(text) }
		}
		if confirmPage {
			route.Get("/confirm-password", page("confirm your password")).Name("password.confirm")
		}
		route.Get("/sudo", page("sudo")).Name("sudo")
		route.Post("/confirm-password", func(r *web.Request) *web.Response {
			var body struct {
				Password string `json:"password"`
			}
			if err := r.BindInto(&body); err != nil {
				return web.Fail(err)
			}
			if err := auth.ConfirmPassword(r, body.Password); err != nil {
				return web.Fail(err)
			}

			return auth.RedirectIntended("/dashboard")
		})
		route.Get("/confirmed", func(r *web.Request) *web.Response {
			return web.Text(strconv.FormatBool(auth.PasswordConfirmed(r)))
		})

		route.Middleware(auth.RequirePassword{}).Group(func(route *routing.Router) {
			route.Get("/settings", page("settings"))
			route.Delete("/settings", page("deleted"))
		})
		route.Middleware(auth.RequirePassword{Timeout: time.Minute}).Get("/danger", page("danger"))
		route.Middleware(auth.RequirePassword{Route: "sudo"}).Get("/vault", page("vault"))
	}
	api := opts.Routes.API
	opts.Routes.API = func(route *routing.Router, cfg *config.Config) {
		api(route, cfg)

		tokens := auth.Via(func(r *web.Request) (*User, error) { return &User{ID: 1, Name: "Token"}, nil })
		route.Middleware(tokens, auth.RequirePassword{}).Get("/settings", func(*web.Request) *web.Response { return web.Text("settings") })
		route.Middleware(tokens).Post("/confirm-password", func(r *web.Request) *web.Response {
			if err := auth.ConfirmPassword(r, "secret"); err != nil {
				return web.Fail(err)
			}

			return web.Text("confirmed")
		})
	}

	return opts
}

func newConfirmClient(t *testing.T, opts laravel.Options) *laraveltest.Client {
	t.Helper()

	client := laraveltest.New(t, opts, laraveltest.RefreshDatabase)
	createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	client.Post("/login", url.Values{"email": {"taylor@laravel.com"}, "password": {"secret"}}).AssertRedirect("/dashboard")

	return client
}

func confirm(client *laraveltest.Client, password string) *webtest.Response {
	return client.Post("/confirm-password", url.Values{"password": {password}})
}

func TestPagesThatRequireThePasswordAskForItAndReturnToThePage(t *testing.T) {
	client := newConfirmClient(t, confirmOptions(true))

	client.Get("/confirmed").AssertSee("false")
	client.GetJSON("/settings").AssertStatus(http.StatusLocked).AssertJSONPath("message", "Password confirmation required.")
	client.Delete("/settings").AssertRedirect("/confirm-password")
	client.Get("/settings?tab=security").AssertRedirect("/confirm-password")

	confirm(client.From("/confirm-password"), "wrong").
		AssertRedirect("/confirm-password").
		AssertInvalidMessage("password", "The provided password is incorrect.")
	client.Get("/settings").AssertRedirect("/confirm-password")

	confirm(client, "secret").AssertRedirect("/settings")
	client.Get("/settings").AssertOK().AssertSee("settings")
	client.Delete("/settings").AssertOK()
	client.Get("/confirmed").AssertSee("true")

	// A guest logs in first.
	client.NewBrowser().Get("/settings").AssertRedirect("/login")
	client.NewBrowser().GetJSON("/settings").AssertUnauthorized()
	confirm(client.NewBrowser(), "secret").AssertRedirect("/login")
}

func TestAConfirmedPasswordLastsForTheTimeout(t *testing.T) {
	opts := confirmOptions(true)
	opts.Config.Auth.PasswordTimeout = 10 * time.Minute
	client := newConfirmClient(t, opts).Freeze()
	confirm(client, "secret").AssertRedirect("/dashboard")

	client.Travel(59 * time.Second)
	client.Get("/danger").AssertOK()
	client.Travel(time.Second)
	client.Get("/danger").AssertRedirect("/confirm-password")
	client.Get("/settings").AssertOK()

	client.Travel(9 * time.Minute)
	client.Get("/settings").AssertRedirect("/confirm-password")
	client.Get("/confirmed").AssertSee("false")

	confirm(client, "secret").AssertRedirect("/settings")
	client.Get("/danger").AssertOK()
}

func TestConfirmingThePasswordIsThrottledForEachUser(t *testing.T) {
	client := newConfirmClient(t, confirmOptions(true)).Freeze()
	other := createUser(t, client, "Abigail", "abigail@laravel.com", "secret")

	// A correct password clears the count.
	for range 4 {
		confirm(client, "wrong").AssertInvalidMessage("password", "The provided password is incorrect.")
	}
	confirm(client, "secret").AssertRedirect("/dashboard")

	for range 5 {
		confirm(client, "wrong").AssertInvalidMessage("password", "The provided password is incorrect.")
	}
	confirm(client, "secret").AssertInvalidMessage("password", "Too many attempts. Please try again in 12 seconds.")
	client.PostJSON("/confirm-password", map[string]string{"password": "secret"}).AssertInvalid("password")

	confirm(client.NewBrowser().ActingAs(&other), "secret").AssertRedirect("/dashboard")

	client.Travel(12 * time.Second)
	confirm(client, "secret").AssertRedirect("/dashboard")
}

func TestLoggingInForgetsAnEarlierConfirmation(t *testing.T) {
	client := newConfirmClient(t, confirmOptions(true))
	confirm(client, "secret").AssertRedirect("/dashboard")
	client.Get("/settings").AssertOK()

	client.Post("/login", url.Values{"email": {"taylor@laravel.com"}, "password": {"secret"}}).AssertRedirect("/dashboard")
	client.Get("/settings").AssertRedirect("/confirm-password")

	confirm(client, "secret").AssertRedirect("/settings")
	client.Post("/logout", nil).AssertRedirect("/")
	client.Post("/login", url.Values{"email": {"taylor@laravel.com"}, "password": {"secret"}}).AssertRedirect("/dashboard")
	client.Get("/settings").AssertRedirect("/confirm-password")
}

func TestChangingThePasswordKeepsTheConfirmation(t *testing.T) {
	client := newConfirmClient(t, confirmOptions(true))
	confirm(client, "secret").AssertRedirect("/dashboard")

	client.Post("/password", url.Values{"current_password": {"secret"}, "password": {"new-secret"}}).AssertOK()

	client.Get("/settings").AssertOK()
}

func TestRequirePasswordRedirectsToTheRouteItNames(t *testing.T) {
	client := newConfirmClient(t, confirmOptions(true))

	client.Get("/vault").AssertRedirect("/sudo")
	confirm(client, "secret").AssertRedirect("/vault")
	client.Get("/vault").AssertOK()
}

func TestWithoutAConfirmPageBrowsersGetTheLockedResponse(t *testing.T) {
	client := newConfirmClient(t, confirmOptions(false))

	client.Get("/settings").AssertStatus(http.StatusLocked)
	confirm(client, "secret").AssertRedirect("/dashboard")
	client.Get("/settings").AssertOK()
}

func TestTestsConfirmThePasswordThroughTheSession(t *testing.T) {
	client := laraveltest.New(t, confirmOptions(true), laraveltest.RefreshDatabase)
	user := createUser(t, client, "Taylor", "taylor@laravel.com", "secret")
	acting := client.ActingAs(&user)

	acting.Get("/settings").AssertRedirect("/confirm-password")
	acting.WithSession(map[string]any{auth.PasswordConfirmedKey: client.Now().Unix()}).Get("/settings").AssertOK()
}

func TestPasswordConfirmationNeedsASession(t *testing.T) {
	client := laraveltest.New(t, confirmOptions(true), laraveltest.RefreshDatabase)

	client.GetJSON("/api/settings").AssertStatus(http.StatusInternalServerError)
	client.PostJSON("/api/confirm-password", nil).AssertStatus(http.StatusInternalServerError)
}
