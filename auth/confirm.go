package auth

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/internal/scope"
	"go.laravel.com/rate"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// PasswordConfirmedKey is the session key holding when the user last
// confirmed their password, in Unix seconds. [ConfirmPassword] writes it and
// [RequirePassword] reads it. Tests seed it to skip the confirmation page:
//
//	client.ActingAs(&user).
//		WithSession(map[string]any{auth.PasswordConfirmedKey: client.Now().Unix()}).
//		Get("/settings/security").
//		AssertOK()
const PasswordConfirmedKey = "auth.password_confirmed_at"

const (
	// defaultPasswordTimeout is how long a confirmation lasts when ctx carries
	// no application to read AUTH_PASSWORD_TIMEOUT from.
	defaultPasswordTimeout = 3 * time.Hour
	incorrectPassword      = "The provided password is incorrect."
	confirmThrottled       = "Too many attempts. Please try again in :seconds seconds."
)

// confirmLimit is how often one user may try to confirm their password.
var confirmLimit = rate.PerMinute(5)

// RequirePassword is a middleware that asks users to confirm their password
// before they reach sensitive pages, such as billing settings or account
// deletion, unless they confirmed it recently:
//
//	route.Middleware(auth.Authenticate{}, auth.RequirePassword{}).Group(func(route *routing.Router) {
//		route.Get("/settings/security", security.Edit)
//		route.Delete("/account", account.Destroy)
//	})
//
// Guests fail with [ErrUnauthenticated]. A user who has not confirmed their
// password within the timeout is redirected to the route named
// "password.confirm" (saving the target GET URL in the session for
// [RedirectIntended]), while JSON requests or applications without that route
// receive HTTP 423 Locked. The handler for that page confirms the password
// with [ConfirmPassword].
//
// RequirePassword needs a session, so it fails the request on stateless
// routes that [Via] authenticates. The session holds only the time of the
// confirmation, not who confirmed, so on a route with a session it counts
// for the user that [Via] authenticates too.
type RequirePassword struct {
	// Route names the page that asks for the password. An empty string
	// defaults to "password.confirm".
	Route string
	// Timeout is how long a confirmation lasts on these routes. Zero or a
	// negative duration defaults to AUTH_PASSWORD_TIMEOUT, which is three
	// hours unless set.
	Timeout time.Duration
}

// Handle forwards users who confirmed their password within the timeout to
// next and sends everyone else to confirm it.
func (m RequirePassword) Handle(r *web.Request, next web.Next) *web.Response {
	confirmed, err := currentOf(r.Context()).passwordConfirmed(r.Context(), m.Timeout)
	switch {
	case err != nil:
		return web.Fail(err)
	case confirmed:
		return next(r)
	}

	return web.Fail(passwordRequired{route: m.Route})
}

// ErrPasswordConfirmationRequired is returned when the user has to confirm
// their password before going on, by [RequirePassword] and by functions that
// ask for it themselves, such as [EnableTwoFactor]. Browser requests redirect
// to the route named "password.confirm" when one is registered, and GET
// requests save the target URL in the session so [RedirectIntended] can
// return the user there. Requests expecting JSON, and applications without
// that route, receive HTTP 423 Locked.
var ErrPasswordConfirmationRequired error = passwordRequired{}

// passwordRequired sends the user to the page that asks for their password.
type passwordRequired struct {
	// route names that page, and "" means "password.confirm".
	route string
}

func (passwordRequired) Error() string   { return "Password confirmation required." }
func (passwordRequired) StatusCode() int { return http.StatusLocked }

// Is matches [ErrPasswordConfirmationRequired] whichever page the error
// names.
func (passwordRequired) Is(target error) bool {
	_, ok := target.(passwordRequired)

	return ok
}

func (e passwordRequired) Respond(r *web.Request) *web.Response {
	route := cmp.Or(e.route, "password.confirm")
	if r.ExpectsJSON() || !urls.Has(r, route) {
		return nil
	}
	rememberIntended(r)

	return web.RedirectRoute(route)
}

// ConfirmPassword checks password against the authenticated user's password
// and, when it matches, records the confirmation in the session so
// [RequirePassword] lets the user through until the timeout passes. Call it in
// the handler that the "password.confirm" page submits to:
//
//	if err := auth.ConfirmPassword(r, form.Password); err != nil {
//		return web.Fail(err)
//	}
//
//	return auth.RedirectIntendedRoute("dashboard")
//
// A wrong password returns a [*web.InputError] with "The provided password is
// incorrect." on the password field, so browsers redirect back to the form.
//
// Each user gets five attempts per minute, counted across all of their
// sessions with the [rate] package. Further attempts return a
// [*web.InputError] on the password field that says how long to wait, without
// checking the password. A correct password clears the count.
//
// ConfirmPassword returns [ErrUnauthenticated] for a guest, an error on routes
// without [Session], and panics if r has no authentication guard.
func ConfirmPassword(r *web.Request, password string) error {
	return currentOf(r.Context()).confirmPassword(r.Context(), password)
}

// PasswordConfirmed reports whether the authenticated user confirmed their
// password within AUTH_PASSWORD_TIMEOUT, such as to decide whether a page
// shows a sensitive form or a prompt for the password. It returns false for a
// guest and on routes without [Session], and panics if r has no authentication
// guard.
func PasswordConfirmed(r *web.Request) bool {
	confirmed, err := currentOf(r.Context()).passwordConfirmed(r.Context(), 0)

	return err == nil && confirmed
}

// passwordConfirmed reports whether the user confirmed their password
// within timeout, or within the application's setting when timeout is zero
// or negative.
func (g *guard[U]) passwordConfirmed(ctx context.Context, timeout time.Duration) (bool, error) {
	if g.userID() == "" {
		return false, ErrUnauthenticated
	}
	if err := g.requireSession("RequirePassword"); err != nil {
		return false, err
	}
	if timeout <= 0 {
		timeout = passwordTimeout(ctx)
	}

	confirmedAt, ok := g.session.Value[int64](PasswordConfirmedKey)

	return ok && scope.Now(ctx).Sub(time.Unix(confirmedAt, 0)) < timeout, nil
}

func (g *guard[U]) confirmPassword(ctx context.Context, password string) error {
	if err := g.requireSession("ConfirmPassword"); err != nil {
		return err
	}
	id := g.userID()
	if id == "" {
		return ErrUnauthenticated
	}

	// Every attempt counts before the password is checked, so attempts sent
	// at the same moment can't all slip under the limit.
	key := "auth.confirm-password:" + g.userType() + ":" + id
	if _, err := rate.Attempt(ctx, key, confirmLimit); err != nil {
		if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			return tooMany.On("password", confirmThrottled)
		}

		return err
	}
	if !g.checkPassword(password) {
		return &web.InputError{Fields: validation.Errors{{Field: "password", Messages: []string{incorrectPassword}}}}
	}
	if err := rate.Clear(ctx, key); err != nil {
		return err
	}

	g.session.Put(PasswordConfirmedKey, scope.Now(ctx).Unix())

	return nil
}

// passwordTimeout returns the application's AUTH_PASSWORD_TIMEOUT.
func passwordTimeout(ctx context.Context) time.Duration {
	if app, ok := scope.Find[interface{ Config() *config.Config }](ctx); ok {
		if timeout := app.Config().Auth.PasswordTimeout; timeout > 0 {
			return timeout
		}
	}

	return defaultPasswordTimeout
}
