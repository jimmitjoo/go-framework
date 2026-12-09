package auth

import (
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.laravel.com/auth/totp"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/internal/scope"
	"go.laravel.com/rate"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

const (
	// twoFactorLoginKey is the session key of a login that passed the
	// password and waits for its two-factor code.
	twoFactorLoginKey = "auth.two_factor_login"
	// twoFactorLoginLifetime is how long such a login waits.
	twoFactorLoginLifetime = 10 * time.Minute
	// usedCodeLifetime is how long a code's time step is remembered as
	// used, which is longer than the step is accepted for.
	usedCodeLifetime = 2 * time.Minute
	// codeSkew is how many time steps before and after the current one a
	// code may belong to.
	codeSkew          = 1
	recoveryCodeCount = 8

	invalidTwoFactorCode = "The provided two-factor authentication code is invalid."
	invalidRecoveryCode  = "The provided recovery code is invalid."
)

// twoFactorLimit is how often one user's codes and recovery codes may be
// tried.
var twoFactorLimit = rate.PerMinute(5)

// TwoFactor is a user's stored two-factor authentication state, as
// [TwoFactorAuthenticatable] returns it and [TwoFactorStore] persists it. Each
// field maps to a nullable column, and all three are nil for a user who has
// not turned two-factor authentication on. Authentication writes the values,
// so your application only stores them.
type TwoFactor struct {
	// Secret is the secret that the user's authenticator app shares,
	// encrypted with the application's key.
	Secret *string
	// RecoveryCodes holds a hash of each unused recovery code, as a JSON
	// array.
	RecoveryCodes *string
	// ConfirmedAt is when the user proved their authenticator app works by
	// entering a code. Until then the secret is not in use.
	ConfirmedAt *time.Time
}

// Enabled reports whether two-factor authentication is on: the user has a
// secret and confirmed it with a code.
func (t TwoFactor) Enabled() bool {
	return t.hasSecret() && t.ConfirmedAt != nil
}

func (t TwoFactor) hasSecret() bool {
	return t.Secret != nil && *t.Secret != ""
}

// TwoFactorAuthenticatable is an [Authenticatable] user type that can turn on
// two-factor authentication. Add three nullable fields to your user model and
// return them from AuthTwoFactor, with a value receiver:
//
//	type User struct {
//		// ...
//		TwoFactorSecret        *string    `json:"-"`
//		TwoFactorRecoveryCodes *string    `json:"-"`
//		TwoFactorConfirmedAt   *time.Time `json:"-"`
//	}
//
//	func (u User) AuthTwoFactor() auth.TwoFactor {
//		return auth.TwoFactor{
//			Secret:        u.TwoFactorSecret,
//			RecoveryCodes: u.TwoFactorRecoveryCodes,
//			ConfirmedAt:   u.TwoFactorConfirmedAt,
//		}
//	}
//
// [Attempt] and [LoginWithTwoFactor] ask users of such a type for a code once
// their state is [TwoFactor.Enabled].
type TwoFactorAuthenticatable interface {
	Authenticatable
	// AuthTwoFactor returns the user's stored two-factor authentication
	// state.
	AuthTwoFactor() TwoFactor
}

// TwoFactorSetup is what a user needs to add their account to an
// authenticator app, as [EnableTwoFactor] returns it. Show it to the user
// only, and keep it out of logs: it holds the secret, and formatting or
// logging the value prints it.
type TwoFactorSetup struct {
	// Secret is the base32 secret, for users who type it into their app.
	Secret string
	// URL is the otpauth:// URL to show as a QR code for the app to scan, as
	// [totp.URL] builds it.
	URL string
}

// ErrTwoFactorRequired is returned by [Attempt] and [LoginWithTwoFactor] when
// the user's credentials are right but their account has two-factor
// authentication on. The user is not logged in yet: the session remembers the
// login for ten minutes, until [VerifyTwoFactor] or [VerifyRecoveryCode]
// finishes it.
//
// Browser requests redirect to the route named "two-factor.login" when one is
// registered, and receive an HTTP 409 Conflict error page otherwise. Requests
// expecting JSON receive HTTP 409 Conflict with two_factor set to true in the
// body.
var ErrTwoFactorRequired error = twoFactorRequired{}

type twoFactorRequired struct{}

func (twoFactorRequired) Error() string   { return "Two-factor authentication required." }
func (twoFactorRequired) StatusCode() int { return http.StatusConflict }

func (e twoFactorRequired) Respond(r *web.Request) *web.Response {
	switch {
	case r.ExpectsJSON():
		return web.JSON(map[string]any{"message": e.Error(), "two_factor": true}).WithStatus(e.StatusCode())
	case urls.Has(r, "two-factor.login"):
		return web.RedirectRoute("two-factor.login")
	}

	return nil
}

var (
	// ErrTwoFactorAlreadyEnabled is the HTTP 409 error returned by
	// [EnableTwoFactor] and [ConfirmTwoFactor] for a user whose two-factor
	// authentication is already on. Turn it off with [DisableTwoFactor]
	// before setting up a new authenticator app.
	ErrTwoFactorAlreadyEnabled error = &web.Error{Status: http.StatusConflict, Message: "Two-factor authentication is already enabled."}
	// ErrTwoFactorNotEnabled is the HTTP 409 error returned by
	// [ConfirmTwoFactor] for a user without a secret to confirm, and by
	// [RegenerateRecoveryCodes] for a user whose two-factor authentication
	// is not on.
	ErrTwoFactorNotEnabled error = &web.Error{Status: http.StatusConflict, Message: "Two-factor authentication is not enabled."}
)

// EnableTwoFactor starts turning on two-factor authentication for the
// authenticated user. It stores a new secret, encrypted with the
// application's key, and returns it with the URL to show as a QR code:
//
//	setup, err := auth.EnableTwoFactor(r, user.Email)
//	if err != nil {
//		return web.Fail(err)
//	}
//
// The authenticator app lists the account under the application's name
// (APP_NAME) and account, which is usually the user's email address.
//
// Two-factor authentication is not on yet: the password alone still logs the
// user in until [ConfirmTwoFactor] receives a code from the app. Calling
// EnableTwoFactor again before that replaces the secret.
//
// The user must have confirmed their password recently, as with
// [RequirePassword] and within AUTH_PASSWORD_TIMEOUT. Otherwise
// EnableTwoFactor returns [ErrPasswordConfirmationRequired], which sends
// browsers to the "password.confirm" page. It returns
// [ErrTwoFactorAlreadyEnabled] when two-factor authentication is on,
// [ErrUnauthenticated] for a guest, and an error on routes without [Session].
//
// The user type must implement [TwoFactorAuthenticatable], and the
// application's [Users] must implement [TwoFactorStore], as [ModelUsers]
// does. EnableTwoFactor panics if r has no authentication guard.
func EnableTwoFactor(r *web.Request, account string) (TwoFactorSetup, error) {
	return currentOf(r.Context()).enableTwoFactor(r.Context(), account)
}

// ConfirmTwoFactor turns two-factor authentication on for the authenticated
// user once code, from their authenticator app, matches the secret that
// [EnableTwoFactor] stored. It returns the user's recovery codes:
//
//	codes, err := auth.ConfirmTwoFactor(r, form.Code)
//	if err != nil {
//		return web.Fail(err)
//	}
//
// Each of the eight recovery codes logs the user in once with
// [VerifyRecoveryCode] when they have lost their device. Only hashes of the
// codes are stored, so show them to the user now. They can't be read back
// later, only replaced with [RegenerateRecoveryCodes].
//
// A wrong code returns a [*web.InputError] with "The provided two-factor
// authentication code is invalid." on the code field. Attempts are throttled
// like [VerifyTwoFactor]. ConfirmTwoFactor returns [ErrTwoFactorNotEnabled]
// when the user has no secret to confirm, [ErrTwoFactorAlreadyEnabled] when
// two-factor authentication is on already, [ErrUnauthenticated] for a guest,
// and an error on routes without [Session]. It doesn't ask for a confirmed
// password. ConfirmTwoFactor panics if r has no authentication guard.
func ConfirmTwoFactor(r *web.Request, code string) ([]string, error) {
	return currentOf(r.Context()).confirmTwoFactor(r.Context(), code)
}

// RegenerateRecoveryCodes replaces the authenticated user's recovery codes
// with eight new ones and returns them, so the old codes stop working. Like
// [EnableTwoFactor], it needs a recently confirmed password, and returns
// [ErrPasswordConfirmationRequired] without one. It returns
// [ErrTwoFactorNotEnabled] when two-factor authentication is not on,
// [ErrUnauthenticated] for a guest, and an error on routes without [Session].
// RegenerateRecoveryCodes panics if r has no authentication guard.
func RegenerateRecoveryCodes(r *web.Request) ([]string, error) {
	return currentOf(r.Context()).regenerateRecoveryCodes(r.Context())
}

// DisableTwoFactor turns two-factor authentication off for the authenticated
// user and removes their secret and recovery codes, so the password alone
// logs them in again. Like [EnableTwoFactor], it needs a recently confirmed
// password, and returns [ErrPasswordConfirmationRequired] without one. It does
// nothing for a user whose two-factor authentication is off. It returns
// [ErrUnauthenticated] for a guest and an error on routes without [Session],
// and panics if r has no authentication guard.
func DisableTwoFactor(r *web.Request) error {
	return currentOf(r.Context()).disableTwoFactor(r.Context())
}

// LoginWithTwoFactor logs user in like [Login], unless their account has
// two-factor authentication on. Then it starts the challenge like [Attempt]
// and returns [ErrTwoFactorRequired]. Use it where your application checks
// who the user is itself, such as after [Validate] or a social login:
//
//	if err := auth.LoginWithTwoFactor(r, user, form.Remember); err != nil {
//		return web.Fail(err)
//	}
//
// [Login] never asks for a code.
func LoginWithTwoFactor[U Authenticatable](r *web.Request, user *U, remember bool) error {
	return guardOf[U](r.Context()).loginOrChallenge(r.Context(), user, remember)
}

// TwoFactorPending reports whether the session holds a login that waits for
// its two-factor code, so the challenge page can send everyone else to the
// login page. It returns false on routes without [Session], and panics if r
// has no authentication guard.
func TwoFactorPending(r *web.Request) bool {
	return currentOf(r.Context()).twoFactorPending(r.Context())
}

// VerifyTwoFactor finishes the login that [Attempt] or [LoginWithTwoFactor]
// started when it returned [ErrTwoFactorRequired]: it checks code, from the user's authenticator app,
// and logs the user in, remembering them if the login asked to. Call it in
// the handler that the "two-factor.login" page submits to:
//
//	if err := auth.VerifyTwoFactor(r, form.Code); err != nil {
//		return web.Fail(err)
//	}
//
//	return auth.RedirectIntendedRoute("dashboard")
//
// A code is accepted for its thirty seconds and the thirty before and after,
// and only once, so a code that someone watched the user type is useless. A
// wrong or used code returns a [*web.InputError] with "The provided
// two-factor authentication code is invalid." on the code field.
//
// Each user gets five attempts per minute, shared with [VerifyRecoveryCode]
// and [ConfirmTwoFactor] and counted across all sessions with the [rate]
// package. Further attempts return a [*web.InputError] that says how long to
// wait, without checking the code. A correct code clears the count.
//
// VerifyTwoFactor returns [ErrUnauthenticated] when the session has no
// started login, or when it started more than ten minutes ago, which sends
// browsers back to the login page. It returns an error on routes without
// [Session], and panics if r has no authentication guard.
func VerifyTwoFactor(r *web.Request, code string) error {
	return currentOf(r.Context()).completeTwoFactor(r.Context(), code, false)
}

// VerifyRecoveryCode finishes a started login like [VerifyTwoFactor], with
// one of the user's recovery codes instead of a code from their authenticator
// app. The recovery code is removed, so it works once. An unknown or used
// code returns a [*web.InputError] with "The provided recovery code is
// invalid." on the recovery_code field. Attempts share the throttle of
// [VerifyTwoFactor].
func VerifyRecoveryCode(r *web.Request, code string) error {
	return currentOf(r.Context()).completeTwoFactor(r.Context(), code, true)
}

// twoFactorLogin is what the session keeps of a login that waits for its
// code.
type twoFactorLogin struct {
	ID        string `json:"id"`
	Remember  bool   `json:"remember"`
	StartedAt int64  `json:"started_at"`
}

// twoFactorOf returns the user's two-factor state, and false when their type
// has none.
func twoFactorOf[U Authenticatable](user *U) (TwoFactor, bool) {
	authenticatable, ok := any(*user).(TwoFactorAuthenticatable)
	if !ok {
		return TwoFactor{}, false
	}

	return authenticatable.AuthTwoFactor(), true
}

// loginOrChallenge logs the user in, or starts the two-factor challenge when
// their account has it on.
func (g *guard[U]) loginOrChallenge(ctx context.Context, user *U, remember bool) error {
	// Attempt has checked for a session by now, so only LoginWithTwoFactor
	// can fail here.
	if err := g.requireSession("LoginWithTwoFactor"); err != nil {
		return err
	}
	if state, ok := twoFactorOf(user); !ok || !state.Enabled() {
		return g.login(ctx, user, remember)
	}

	g.session.Put(twoFactorLoginKey, twoFactorLogin{ID: (*user).AuthIdentifier(), Remember: remember, StartedAt: scope.Now(ctx).Unix()})

	return ErrTwoFactorRequired
}

// startedLogin returns the session's login that waits for its code, and
// forgets one that waited too long.
func (g *guard[U]) startedLogin(ctx context.Context) (twoFactorLogin, bool) {
	if g.session == nil {
		return twoFactorLogin{}, false
	}
	started, ok := g.session.Value[twoFactorLogin](twoFactorLoginKey)
	if !ok || started.ID == "" {
		return twoFactorLogin{}, false
	}
	if scope.Now(ctx).Sub(time.Unix(started.StartedAt, 0)) >= twoFactorLoginLifetime {
		g.session.Forget(twoFactorLoginKey)

		return twoFactorLogin{}, false
	}

	return started, true
}

func (g *guard[U]) twoFactorPending(ctx context.Context) bool {
	_, ok := g.startedLogin(ctx)

	return ok
}

func (g *guard[U]) completeTwoFactor(ctx context.Context, code string, recovery bool) error {
	operation, field, message := "VerifyTwoFactor", "code", invalidTwoFactorCode
	if recovery {
		operation, field, message = "VerifyRecoveryCode", "recovery_code", invalidRecoveryCode
	}
	if err := g.requireSession(operation); err != nil {
		return err
	}
	started, ok := g.startedLogin(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	store, err := g.twoFactorStore(operation)
	if err != nil {
		return err
	}
	if err := g.throttleTwoFactor(ctx, started.ID, field); err != nil {
		return err
	}

	return g.lockTwoFactor(ctx, started.ID, func(ctx context.Context) error {
		user, err := g.users.Find(ctx, started.ID)
		if err != nil {
			return err
		}
		state, enabled := TwoFactor{}, false
		if user != nil {
			state, _ = twoFactorOf(user)
			enabled = state.Enabled()
		}
		if !enabled {
			// The account is gone, or turned two-factor authentication
			// off since the login started.
			g.session.Forget(twoFactorLoginKey)

			return ErrUnauthenticated
		}

		passed := false
		if recovery {
			passed, err = g.spendRecoveryCode(ctx, store, user, state, code)
		} else {
			passed, err = g.checkCode(ctx, user, state, code)
		}
		switch {
		case err != nil:
			return err
		case !passed:
			return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{message}}}}
		}
		if err := rate.Clear(ctx, g.twoFactorKey(started.ID)); err != nil {
			return err
		}

		return g.login(ctx, user, started.Remember)
	})
}

func (g *guard[U]) enableTwoFactor(ctx context.Context, account string) (TwoFactorSetup, error) {
	var setup TwoFactorSetup
	err := g.changeTwoFactor(ctx, "EnableTwoFactor", true, func(ctx context.Context, store TwoFactorStore[U], user *U, state TwoFactor) error {
		if state.Enabled() {
			return ErrTwoFactorAlreadyEnabled
		}
		encrypter, err := crypt.From(ctx)
		if err != nil {
			return err
		}
		secret := totp.NewSecret()
		encrypted := encrypter.EncryptString(secret)
		if err := store.UpdateTwoFactor(ctx, user, TwoFactor{Secret: &encrypted}); err != nil {
			return err
		}
		setup = TwoFactorSetup{Secret: secret, URL: totp.URL(applicationName(ctx), account, secret)}

		return nil
	})

	return setup, err
}

func (g *guard[U]) confirmTwoFactor(ctx context.Context, code string) ([]string, error) {
	if err := g.requireSession("ConfirmTwoFactor"); err != nil {
		return nil, err
	}
	id := g.userID()
	if id == "" {
		return nil, ErrUnauthenticated
	}
	if err := g.throttleTwoFactor(ctx, id, "code"); err != nil {
		return nil, err
	}

	var codes []string
	err := g.changeTwoFactor(ctx, "ConfirmTwoFactor", false, func(ctx context.Context, store TwoFactorStore[U], user *U, state TwoFactor) error {
		switch {
		case !state.hasSecret():
			return ErrTwoFactorNotEnabled
		case state.Enabled():
			return ErrTwoFactorAlreadyEnabled
		}
		switch passed, err := g.checkCode(ctx, user, state, code); {
		case err != nil:
			return err
		case !passed:
			return &web.InputError{Fields: validation.Errors{{Field: "code", Messages: []string{invalidTwoFactorCode}}}}
		}

		plain, hashed := g.newRecoveryCodes()
		now := scope.Now(ctx)
		state.RecoveryCodes, state.ConfirmedAt = &hashed, &now
		if err := store.UpdateTwoFactor(ctx, user, state); err != nil {
			return err
		}
		codes = plain

		return rate.Clear(ctx, g.twoFactorKey(id))
	})

	return codes, err
}

func (g *guard[U]) regenerateRecoveryCodes(ctx context.Context) ([]string, error) {
	var codes []string
	err := g.changeTwoFactor(ctx, "RegenerateRecoveryCodes", true, func(ctx context.Context, store TwoFactorStore[U], user *U, state TwoFactor) error {
		if !state.Enabled() {
			return ErrTwoFactorNotEnabled
		}
		plain, hashed := g.newRecoveryCodes()
		state.RecoveryCodes = &hashed
		if err := store.UpdateTwoFactor(ctx, user, state); err != nil {
			return err
		}
		codes = plain

		return nil
	})

	return codes, err
}

func (g *guard[U]) disableTwoFactor(ctx context.Context) error {
	return g.changeTwoFactor(ctx, "DisableTwoFactor", true, func(ctx context.Context, store TwoFactorStore[U], user *U, state TwoFactor) error {
		if state == (TwoFactor{}) {
			return nil
		}

		return store.UpdateTwoFactor(ctx, user, TwoFactor{})
	})
}

// changeTwoFactor runs change with the logged-in user as the application
// stores them now, while no other request changes or checks their two-factor
// state. Changes that weaken the account need a confirmed password.
func (g *guard[U]) changeTwoFactor(ctx context.Context, operation string, needsPassword bool, change func(ctx context.Context, store TwoFactorStore[U], user *U, state TwoFactor) error) error {
	if err := g.requireSession(operation); err != nil {
		return err
	}
	current := g.currentUser()
	if current == nil {
		return ErrUnauthenticated
	}
	if _, ok := twoFactorOf(current); !ok {
		panic(fmt.Sprintf("auth: %s reads the two-factor state of %s, but %[2]s doesn't implement auth.TwoFactorAuthenticatable: add an AuthTwoFactor method with a value receiver", operation, typeName[U]()))
	}
	store, err := g.twoFactorStore(operation)
	if err != nil {
		return err
	}
	if needsPassword {
		switch confirmed, err := g.passwordConfirmed(ctx, 0); {
		case err != nil:
			return err
		case !confirmed:
			return ErrPasswordConfirmationRequired
		}
	}

	return g.lockTwoFactor(ctx, (*current).AuthIdentifier(), func(ctx context.Context) error {
		user, err := g.users.Find(ctx, (*current).AuthIdentifier())
		if err != nil {
			return err
		}
		if user == nil {
			return ErrUnauthenticated
		}
		state, _ := twoFactorOf(user)
		if err := change(ctx, store, user, state); err != nil {
			return err
		}
		g.set(user)

		return nil
	})
}

func (g *guard[U]) twoFactorStore(operation string) (TwoFactorStore[U], error) {
	store, ok := g.users.(TwoFactorStore[U])
	if !ok {
		return nil, fmt.Errorf("auth: %s stores two-factor state with the application's Users, but %T has no UpdateTwoFactor method: add one, or embed auth.ModelUsers", operation, g.users)
	}

	return store, nil
}

// twoFactorKey names a user's two-factor attempts and lock in the cache.
func (g *guard[U]) twoFactorKey(id string) string {
	return "auth.two-factor:" + g.userType() + ":" + id
}

// throttleTwoFactor counts an attempt before its code is checked, so
// attempts sent at the same moment can't all slip under the limit.
func (g *guard[U]) throttleTwoFactor(ctx context.Context, id, field string) error {
	_, err := rate.Attempt(ctx, g.twoFactorKey(id), twoFactorLimit)
	if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
		return tooMany.On(field, confirmThrottled)
	}

	return err
}

// lockTwoFactor runs fn while no other request reads or writes the user's
// two-factor state, so two requests can't both spend one recovery code, or
// write back each other's.
func (g *guard[U]) lockTwoFactor(ctx context.Context, id string, fn func(ctx context.Context) error) error {
	return cache.Lock(g.twoFactorKey(id), 30*time.Second).BlockRun(ctx, 10*time.Second, fn)
}

// checkCode reports whether code is one of the user's current codes that no
// request has used before.
func (g *guard[U]) checkCode(ctx context.Context, user *U, state TwoFactor, code string) (bool, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return false, err
	}
	secret, err := encrypter.DecryptString(*state.Secret)
	if err != nil {
		return false, fmt.Errorf("auth: the stored two-factor secret doesn't decrypt with APP_KEY or APP_PREVIOUS_KEYS: %w", err)
	}
	step, ok := totp.Verify(secret, code, scope.Now(ctx), codeSkew)
	if !ok {
		return false, nil
	}

	// A code stays valid for its whole time step, so each step passes once.
	return cache.Add(ctx, fmt.Sprintf("%s:step:%d", g.twoFactorKey((*user).AuthIdentifier()), step), true, usedCodeLifetime)
}

// spendRecoveryCode removes code from the user's recovery codes, and reports
// whether it was one of them.
func (g *guard[U]) spendRecoveryCode(ctx context.Context, store TwoFactorStore[U], user *U, state TwoFactor, code string) (bool, error) {
	var hashes []string
	if state.RecoveryCodes != nil && *state.RecoveryCodes != "" {
		if err := json.Unmarshal([]byte(*state.RecoveryCodes), &hashes); err != nil {
			return false, fmt.Errorf("auth: the stored recovery codes aren't the JSON array authentication wrote: %w", err)
		}
	}

	// Every hash is compared, so timing doesn't tell which code came close.
	found, value := -1, recoveryCodeValue(code)
	for i, hashed := range hashes {
		if g.signer.verify(value, hashed) {
			found = i
		}
	}
	if found < 0 {
		return false, nil
	}

	remaining, err := json.Marshal(slices.Delete(hashes, found, found+1))
	if err != nil {
		return false, err
	}
	left := string(remaining)
	state.RecoveryCodes = &left

	return true, store.UpdateTwoFactor(ctx, user, state)
}

// newRecoveryCodes returns new recovery codes, such as
// 7Q2MZKXA4N-HB3TR6WDPV, and the JSON array of their hashes to store. A code
// has a hundred random bits, so a keyed hash protects it as well as a slow
// one would, and checking eight of them stays fast.
func (g *guard[U]) newRecoveryCodes() (codes []string, hashed string) {
	hashes := make([]string, recoveryCodeCount)
	for i := range hashes {
		text := rand.Text()
		code := text[:10] + "-" + text[10:20]
		codes = append(codes, code)
		hashes[i] = g.signer.sign(recoveryCodeValue(code))
	}
	encoded, _ := json.Marshal(hashes)

	return codes, string(encoded)
}

// recoveryCodeValue is what a recovery code's hash signs: the code as the
// user may have typed it, apart from the signer's other signatures.
func recoveryCodeValue(code string) string {
	return "two-factor-recovery-code\n" + strings.ToUpper(strings.TrimSpace(code))
}

// applicationName returns APP_NAME, which authenticator apps show as the
// issuer.
func applicationName(ctx context.Context) string {
	if app, ok := scope.Find[interface{ Config() *config.Config }](ctx); ok {
		return app.Config().App.Name
	}

	return ""
}
