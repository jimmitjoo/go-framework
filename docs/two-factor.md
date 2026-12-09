# Two-Factor Authentication

- [Introduction](#introduction)
- [Setting up two-factor authentication](#setting-up-two-factor-authentication)
- [Turning it on](#turning-it-on)
    - [Showing the QR code](#showing-the-qr-code)
    - [Confirming the first code](#confirming-the-first-code)
- [Logging in with a code](#logging-in-with-a-code)
    - [The challenge page](#the-challenge-page)
    - [Throttling and replayed codes](#throttling-and-replayed-codes)
    - [Logging in a user you already have](#logging-in-a-user-you-already-have)
- [Recovery codes](#recovery-codes)
- [Turning it off](#turning-it-off)
- [Storing the state yourself](#storing-the-state-yourself)
- [Testing](#testing)

<a name="introduction"></a>
## Introduction

A password can be guessed, phished, or leaked by another site. With two-factor authentication, a user who has typed their password must also enter a six-digit code from an authenticator app on their phone, such as 1Password, Google Authenticator, or Authy, so a stolen password alone no longer opens the account.

Laravel generates the secret that the app and your application share, checks the time-based codes (TOTP, [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238)), holds a login back until its code arrives, and gives each user recovery codes for the day they lose their phone. Your application stays in charge of the routes and the pages.

Before you start, set up [authentication](authentication.md) and [password confirmation](authentication.md#confirming-the-password): turning two-factor authentication on or off asks the user for their password.

<a name="setting-up-two-factor-authentication"></a>
## Setting up two-factor authentication

Laravel stores three values for each user: the secret, the recovery codes, and the time the user confirmed their first code. Add a nullable column for each to your `users` table with a [migration](migrations.md):

```go
package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func addTwoFactorToUsersTable(ctx context.Context) error {
	return schema.Alter(ctx, "users", func(table *schema.Blueprint) {
		table.Text("two_factor_secret").Nullable()
		table.Text("two_factor_recovery_codes").Nullable()
		table.Timestamp("two_factor_confirmed_at").Nullable()
	})
}
```

Then add the fields to your `User` model in `models/user.go`, and return them from an `AuthTwoFactor` method. This makes your user type an `auth.TwoFactorAuthenticatable`:

```go
package models

import (
	"time"

	"go.laravel.com/auth"
)

type User struct {
	ID                     int64      `json:"id"`
	Email                  string     `json:"email"`
	Password               string     `json:"-"`
	TwoFactorSecret        *string    `json:"-"`
	TwoFactorRecoveryCodes *string    `json:"-"`
	TwoFactorConfirmedAt   *time.Time `json:"-"`
	// ...
}

func (u User) AuthTwoFactor() auth.TwoFactor {
	return auth.TwoFactor{
		Secret:        u.TwoFactorSecret,
		RecoveryCodes: u.TwoFactorRecoveryCodes,
		ConfirmedAt:   u.TwoFactorConfirmedAt,
	}
}
```

Keep the value receiver and the `json:"-"` tags. Laravel writes these columns itself: the secret is [encrypted](encryption.md) with your application's key, and the recovery codes are stored as hashes, so neither can be read from a leaked database. Your application never needs to read or write them, only to pass them along.

A user for whom all three are `NULL` logs in with their password alone, so adding the columns changes nothing for existing users.

Two-factor authentication needs these routes in `routes/web.go`. The settings routes sit behind `Authenticate`, while the challenge routes are for a user who isn't logged in yet:

```go
import (
	"go.laravel.com/auth"
	"go.laravel.com/routing"

	"app/handlers/twofactor"
)

route.Get("/two-factor-challenge", twofactor.Challenge).Name("two-factor.login")
route.Post("/two-factor-challenge", twofactor.Verify)

route.Middleware(auth.Authenticate{}).Group(func(route *routing.Router) {
	route.Post("/settings/two-factor", twofactor.Enable)
	route.Post("/settings/two-factor/confirm", twofactor.Confirm)
	route.Post("/settings/two-factor/recovery-codes", twofactor.RecoveryCodes)
	route.Delete("/settings/two-factor", twofactor.Disable)
})
```

Laravel finds the challenge page by its [name](authentication.md#naming-pages), so name it `two-factor.login`.

<a name="turning-it-on"></a>
## Turning it on

Turning two-factor authentication on takes two steps, so that a user can't lock themselves out with an app that never got the secret. First `auth.EnableTwoFactor` creates the secret, and then `auth.ConfirmTwoFactor` turns it on once the user has entered a code from their app.

<a name="showing-the-qr-code"></a>
### Showing the QR code

`EnableTwoFactor` creates a new secret for the logged-in user, stores it encrypted, and returns what the user needs to add the account to their app. Pass it the name the app should list the account under, usually the user's email address. This handler lives in `handlers/twofactor/twofactor.go`:

```go
package twofactor

import (
	"go.laravel.com/auth"
	"go.laravel.com/inertia"
	"go.laravel.com/web"

	"app/models"
)

func Enable(r *web.Request) *web.Response {
	user := r.User[models.User]()

	setup, err := auth.EnableTwoFactor(r, user.Email)
	if err != nil {
		return web.Fail(err)
	}

	return inertia.Render("settings/TwoFactorSetup", inertia.Props{
		"secret": setup.Secret,
		"url":    setup.URL,
	})
}
```

`setup.URL` is an `otpauth://` link that holds the secret, your application's name (`APP_NAME`), and the account name. Draw it as a QR code on the page for the user's app to scan, with a library that runs in the browser or on your server, and show `setup.Secret` beside it for users who would rather type it in.

> [!WARNING]
> Anyone who sees the secret can generate the user's codes. Render it straight from this handler rather than flashing it to the session, keep it out of your logs, and don't send the URL to a third-party service that draws QR codes.

`EnableTwoFactor` asks for the password itself. If the user hasn't [confirmed their password](authentication.md#confirming-the-password) within `AUTH_PASSWORD_TIMEOUT`, it returns `auth.ErrPasswordConfirmationRequired`, and `web.Fail` sends the user to your `password.confirm` page, like the `RequirePassword` middleware does. You don't need that middleware on these routes.

Two-factor authentication isn't on yet at this point, and the password alone still logs the user in. If the user asks again before they confirm, `EnableTwoFactor` replaces the secret with a new one. Once two-factor authentication is on, it returns `auth.ErrTwoFactorAlreadyEnabled`, a `409`, so nothing can swap the secret of a protected account without [turning it off](#turning-it-off) first.

<a name="confirming-the-first-code"></a>
### Confirming the first code

The setup page asks for the code the app now shows, and posts it to a handler that calls `auth.ConfirmTwoFactor`:

```go
type ConfirmTwoFactor struct {
	Code string `json:"code"`
}

func (f *ConfirmTwoFactor) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Code, rule.Required))
}

func Confirm(r *web.Request) *web.Response {
	form, err := r.Validate[ConfirmTwoFactor]()
	if err != nil {
		return web.Fail(err)
	}

	codes, err := auth.ConfirmTwoFactor(r, form.Code)
	if err != nil {
		return web.Fail(err)
	}

	return inertia.Render("settings/RecoveryCodes", inertia.Props{"codes": codes})
}
```

When the code matches, `ConfirmTwoFactor` turns two-factor authentication on and returns eight [recovery codes](#recovery-codes). Show them to the user now and ask them to keep them somewhere safe: Laravel stores only a hash of each one, so this is the only time they can be read.

A wrong code returns a validation error, so `web.Fail` sends the user back to the form with "The provided two-factor authentication code is invalid." on the `code` field. A user with no secret to confirm gets `auth.ErrTwoFactorNotEnabled`, a `409`.

The session that turned two-factor authentication on stays logged in, and so do the user's other devices. They're asked for a code the next time they log in.

<a name="logging-in-with-a-code"></a>
## Logging in with a code

Your login handler doesn't change. When a user with two-factor authentication on enters the right password, [`auth.Attempt`](authentication.md#attempting-a-login) doesn't log them in. It keeps the login in the session and returns `auth.ErrTwoFactorRequired`:

```go
if err := auth.Attempt(r, form.Email, form.Password, form.Remember); err != nil {
	return web.Fail(err)
}

return auth.RedirectIntendedRoute("dashboard")
```

`web.Fail` then redirects the browser to your `two-factor.login` page, or shows a `409` error page in an application without that route. A request that expects JSON gets a `409` whose JSON body has `two_factor` set to `true`, so a client of your own can show its code form:

```json
{
    "message": "Two-factor authentication required.",
    "two_factor": true
}
```

Until the code arrives the login hasn't happened: a guest is still a guest, so `Authenticate` keeps them out of every protected page, and a session that was already logged in keeps the user it had. The started login waits for ten minutes. After that, the user enters their password again.

<a name="the-challenge-page"></a>
### The challenge page

The challenge page asks for a code, or for a recovery code. Send anyone who hasn't just entered their password back to the login page with `auth.TwoFactorPending`:

```go
func Challenge(r *web.Request) *web.Response {
	if !auth.TwoFactorPending(r) {
		return web.RedirectRoute("login")
	}

	return inertia.Render("auth/TwoFactorChallenge")
}
```

The page's form posts to a handler that finishes the login with `auth.VerifyTwoFactor`, or with `auth.VerifyRecoveryCode` when the user filled in a recovery code instead:

```go
type Challenge struct {
	Code         string `json:"code"`
	RecoveryCode string `json:"recovery_code"`
}

func (f *Challenge) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Code, rule.Max(16)),
		rule.Field(&f.RecoveryCode, rule.Max(32)),
	)
}

func Verify(r *web.Request) *web.Response {
	form, err := r.Validate[Challenge]()
	if err != nil {
		return web.Fail(err)
	}

	if form.RecoveryCode != "" {
		err = auth.VerifyRecoveryCode(r, form.RecoveryCode)
	} else {
		err = auth.VerifyTwoFactor(r, form.Code)
	}
	if err != nil {
		return web.Fail(err)
	}

	return auth.RedirectIntendedRoute("dashboard")
}
```

The form needs no `Required` rule, since an empty code fails like a wrong one. Both functions log the user in exactly as `Attempt` would have: the session gets a new ID, the user is [remembered](authentication.md#remembering-users) if the login form asked for it, and `RedirectIntended` sends them to the page they first wanted.

A wrong code returns a validation error on the `code` field, and a wrong recovery code one on `recovery_code` ("The provided recovery code is invalid."). When the session has no started login, or it started more than ten minutes ago, both return `auth.ErrUnauthenticated`, which sends the browser to the login page.

<a name="throttling-and-replayed-codes"></a>
### Throttling and replayed codes

A six-digit code has only a million possible values, so Laravel limits the guesses. `VerifyTwoFactor`, `VerifyRecoveryCode`, and `ConfirmTwoFactor` throttle themselves, and you don't need a [rate limit](rate-limiting.md) of your own on these handlers. Each user gets five attempts a minute, counted together across all three functions and all of their devices. After that, the code isn't checked at all, and its field gets "Too many attempts. Please try again in 12 seconds." with the time the user has to wait. A correct code clears the count.

A code is accepted during its own thirty seconds and the thirty before and after, which allows for a phone whose clock is slightly off. Within that time each code works once: a code that has logged the user in, or confirmed their secret, is refused when it's entered again, so a code that someone read over the user's shoulder is worthless.

The counts, the used codes, and the lock that keeps two requests from spending one recovery code live in your [cache](cache.md). Servers that share a cache share them too.

<a name="logging-in-a-user-you-already-have"></a>
### Logging in a user you already have

[`auth.Login`](authentication.md#logging-in-a-user-you-already-have) logs in whoever you hand it and never asks for a code, which is what you want right after a user signs up. Where your application has checked a returning user's identity some other way, such as with [`auth.Validate`](authentication.md#handling-a-failed-login-yourself) or a [social login](social-login.md), call `auth.LoginWithTwoFactor` instead:

```go
if err := auth.LoginWithTwoFactor(r, user, form.Remember); err != nil {
	return web.Fail(err)
}
```

It logs the user in like `Login`, unless their account has two-factor authentication on. Then it starts the challenge and returns `auth.ErrTwoFactorRequired`, as `Attempt` does.

A user whom a ["remember me" cookie](authentication.md#remembering-users) logs back in isn't asked for a code. A login that starts after two-factor authentication is on only gives the cookie out once a code has passed, but a cookie from before the user turned it on keeps logging them in without one. A user who logs in with a [passkey](passkeys.md#passkeys-and-two-factor-authentication), which is two factors in itself, isn't asked for a code either.

<a name="recovery-codes"></a>
## Recovery codes

A recovery code, such as `7Q2MZKXA4N-HB3TR6WDPV`, logs a user in when they can't reach their authenticator app. Each one works once and is removed when it's used. Users may type them in lowercase.

A user who has used several codes, or who thinks someone else has seen them, may replace all of them with `auth.RegenerateRecoveryCodes`. It returns eight new codes, and the old ones stop working:

```go
func RecoveryCodes(r *web.Request) *web.Response {
	codes, err := auth.RegenerateRecoveryCodes(r)
	if err != nil {
		return web.Fail(err)
	}

	return inertia.Render("settings/RecoveryCodes", inertia.Props{"codes": codes})
}
```

Like `EnableTwoFactor`, it asks for a [confirmed password](authentication.md#confirming-the-password) itself. It returns `auth.ErrTwoFactorNotEnabled` for a user whose two-factor authentication is off.

The codes can't be shown again later, since only their hashes are stored. To show how many are left, count the entries of the JSON array in the user's `TwoFactorRecoveryCodes` field.

> [!NOTE]
> When a form fails validation, Laravel flashes its fields to the session as [old input](validation.md#errors-and-old-input). To keep mistyped recovery codes out of the session, add `recovery_code` to [`DontFlash`](errors.md#keeping-input-out-of-old-input).

<a name="turning-it-off"></a>
## Turning it off

`auth.DisableTwoFactor` removes the logged-in user's secret and recovery codes, so the password alone logs them in again:

```go
func Disable(r *web.Request) *web.Response {
	if err := auth.DisableTwoFactor(r); err != nil {
		return web.Fail(err)
	}

	inertia.Flash(r, "status", "Two-factor authentication is off.")

	return web.Back()
}
```

It asks for a confirmed password too, so someone who finds the user's laptop unlocked can't remove the protection. To let a user move to a new phone, turn two-factor authentication off and [on again](#turning-it-on), which creates a new secret.

To check whether a user has two-factor authentication on (for example, to show the right button on the settings page), call `Enabled` on their state:

```go
if user.AuthTwoFactor().Enabled() {
	// ...
}
```

A user who has lost both their phone and their recovery codes can't get in on their own. To help them once you've made sure who they are, clear the three columns, such as from a [command](console.md):

```go
err := model.Update(ctx, &user, db.Values{
	"two_factor_secret":         nil,
	"two_factor_recovery_codes": nil,
	"two_factor_confirmed_at":   nil,
})
```

<a name="storing-the-state-yourself"></a>
## Storing the state yourself

By default, `auth.ModelUsers` writes the three columns named above. If you [find users yourself](authentication.md#finding-users-yourself) with a type that embeds `auth.ModelUsers`, you get this for free. A `Users` type written from scratch needs an `UpdateTwoFactor` method, which makes it an `auth.TwoFactorStore`:

```go
func (Users) UpdateTwoFactor(ctx context.Context, user *models.User, state auth.TwoFactor) error {
	return model.Update(ctx, user, db.Values{
		"otp_secret":       state.Secret,
		"otp_backup_codes": state.RecoveryCodes,
		"otp_confirmed_at": state.ConfirmedAt,
	})
}
```

The method replaces all three values and sets them on `user`. A `nil` field clears its column.

Laravel decrypts each secret with `APP_KEY`, and then with each of your [`APP_PREVIOUS_KEYS`](encryption.md#rotating-your-encryption-key), so secrets and recovery codes keep working after you rotate the key.

<a name="testing"></a>
## Testing

To test a login with a code, create a user whose two-factor authentication is already on. Encrypt a new secret the way Laravel does, with `crypt.EncryptString`, and compute the code the user's app would show with `totp.Code`:

```go
package feature_test

import (
	"net/url"
	"testing"

	"go.laravel.com/auth/totp"
	"go.laravel.com/crypt"

	"app/database/factories"
	"app/models"
	"app/tests"
)

func TestUsersLogInWithACode(t *testing.T) {
	client := tests.New(t)
	secret := totp.NewSecret()
	encrypted, err := crypt.EncryptString(client.Context(), secret)
	if err != nil {
		t.Fatal(err)
	}
	now := client.Now()
	user := client.Create(factories.User, func(u *models.User) {
		u.TwoFactorSecret, u.TwoFactorConfirmedAt = &encrypted, &now
	})

	client.Post("/login", url.Values{"email": {user.Email}, "password": {"password"}}).
		AssertRedirect("/two-factor-challenge").
		AssertGuest()

	code, err := totp.Code(secret, client.Now())
	if err != nil {
		t.Fatal(err)
	}
	client.Post("/two-factor-challenge", url.Values{"code": {code}}).
		AssertRedirect("/dashboard").
		AssertAuthenticatedAs(&user)
}
```

A code works once, so a test that enters two codes for one user moves the [clock](testing.md#time-travel) to the next code in between, with `client.Travel(30 * time.Second)`.

To test your settings pages without posting to the confirmation page first, put the time of the [password confirmation](authentication.md#testing) in the session with `WithSession`:

```go
client.ActingAs(&user).
	WithSession(map[string]any{auth.PasswordConfirmedKey: client.Now().Unix()}).
	Post("/settings/two-factor", nil).
	AssertOK()
```

`ActingAs` logs its user in without a password, and without a code.
