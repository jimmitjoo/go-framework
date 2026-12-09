# Passkeys

- [Introduction](#introduction)
- [Setting up passkeys](#setting-up-passkeys)
    - [The site passkeys belong to](#the-site-passkeys-belong-to)
- [Adding a passkey](#adding-a-passkey)
    - [In the browser](#adding-a-passkey-in-the-browser)
- [Logging in with a passkey](#logging-in-with-a-passkey)
    - [In the browser](#logging-in-in-the-browser)
    - [What a login checks](#what-a-login-checks)
    - [Passkeys and two-factor authentication](#passkeys-and-two-factor-authentication)
- [Listing, renaming, and removing passkeys](#listing-renaming-and-removing-passkeys)
- [When a passkey is refused](#when-a-passkey-is-refused)
- [Testing](#testing)

<a name="introduction"></a>
## Introduction

A passkey is a key that lives in a user's phone, laptop, password manager, or security key. To log in, the user unlocks it with their fingerprint, face, or PIN, and the device signs a challenge from your application. There is no password to guess, reuse, or leak, and since the browser only offers a passkey to the site it was made for, a phishing page can't ask for it.

Laravel's `passkey` package handles the server side of the standard behind passkeys, WebAuthn: it creates the challenges, checks what the browser answers, stores each user's passkeys, and logs the user in. The protocol itself is checked by [go-webauthn](https://github.com/go-webauthn/webauthn), a widely used library, so that Laravel doesn't carry its own cryptography for it. Your application stays in charge of the routes and the pages.

Passkeys sit beside passwords here, not in their place. Before you start, set up [authentication](authentication.md) and [password confirmation](authentication.md#confirming-the-password): adding or removing a passkey asks the user for their password.

<a name="setting-up-passkeys"></a>
## Setting up passkeys

Laravel stores passkeys in a `passkeys` table. Add a [migration](migrations.md) that creates it to `database/migrations/migrations.go`:

```go
import "go.laravel.com/auth/passkey"

{Name: "2026_01_01_000000_create_passkeys_table", Run: passkey.CreateTable},
```

Each row belongs to a user through the `user_type` and `user_id` columns, which hold the [morph name](model-relationships.md#polymorphic-relationships) of your user type and the user's `AuthIdentifier`, so your `User` model needs no new fields. The row keeps the passkey's public key and a hash of its ID. The private key never leaves the user's device, so a leaked database gives nobody a way to log in.

Passkeys need these routes in `routes/web.go`. The login routes are for guests, while the settings routes sit behind `Authenticate`:

```go
import (
	"go.laravel.com/auth"
	"go.laravel.com/routing"

	"app/handlers/passkeys"
)

route.Post("/login/passkey/options", passkeys.LoginOptions)
route.Post("/login/passkey", passkeys.Login)

route.Middleware(auth.Authenticate{}).Group(func(route *routing.Router) {
	route.Get("/settings/passkeys", passkeys.Index)
	route.Post("/settings/passkeys/options", passkeys.RegistrationOptions)
	route.Post("/settings/passkeys", passkeys.Store)
	route.Patch("/settings/passkeys/{passkey}", passkeys.Update)
	route.Delete("/settings/passkeys/{passkey}", passkeys.Destroy)
})
```

Adding a passkey, removing one, and logging in with one need the [session](session.md), so the routes belong in the `web` group.

<a name="the-site-passkeys-belong-to"></a>
### The site passkeys belong to

A passkey is bound to a domain, and the browser refuses to use it anywhere else. By default that domain is the host of your `APP_URL`, and Laravel accepts passkeys from pages of that URL's origin only:

```ini
APP_URL=https://example.com
```

> [!WARNING]
> Make sure `APP_URL` is the address that users see in their browser, including `https` and any port. If it isn't, every passkey is refused. Browsers offer passkeys on `https` pages and on `localhost` only.

To share passkeys between subdomains, such as `app.example.com` and `admin.example.com`, bind them to the domain above both with `PASSKEY_RELYING_PARTY`, and list the origins whose pages may use them in `PASSKEY_ORIGINS`:

```ini
PASSKEY_RELYING_PARTY=example.com
PASSKEY_ORIGINS=https://app.example.com,https://admin.example.com
```

> [!WARNING]
> Choose the domain before your users add passkeys. Existing passkeys stop working when it changes, and users have to add them again.

<a name="adding-a-passkey"></a>
## Adding a passkey

A logged-in user adds a passkey in two requests. First the page asks your application for options, which hold a random challenge. The browser hands them to the user's device, which creates the key. Then the page posts the browser's answer back.

`passkey.RegistrationOptions` creates the options, and `passkey.Register` checks the answer and stores the passkey. These handlers live in `handlers/passkeys/passkeys.go`:

```go
package passkeys

import (
	"encoding/json/jsontext"
	"net/http"

	"go.laravel.com/auth/passkey"
	"go.laravel.com/web"

	"app/models"
)

func RegistrationOptions(r *web.Request) *web.Response {
	user := r.User[models.User]()

	options, err := passkey.RegistrationOptions(r, passkey.Account{
		Name:        user.Email,
		DisplayName: user.Name,
	})
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(options)
}

type StorePasskey struct {
	Name       string         `json:"name"`
	Credential jsontext.Value `json:"credential"`
}

func Store(r *web.Request) *web.Response {
	form, err := r.JSON[StorePasskey]()
	if err != nil {
		return web.Fail(err)
	}
	if len(form.Name) > 255 {
		return web.Invalid("name", "The name may not be longer than 255 characters.")
	}

	created, err := passkey.Register(r, form.Name, form.Credential)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(created).WithStatus(http.StatusCreated)
}
```

[`r.JSON`](requests.md) reads the page's JSON body, and the `jsontext.Value` field keeps the browser's answer as it was sent, for `Register` to check.

The `Account` is how the user's device lists the passkey: `Name` tells the user's accounts on your site apart, and is usually their email address, and `DisplayName` is their own name. The name that `Register` takes is for your settings page instead, such as "MacBook" or "YubiKey". A passkey without one is called "Passkey". The `name` column holds 255 characters and `Register` doesn't check the length itself, which is why `Store` does.

The options ask for a passkey that the device can find without a username and that verifies the user with a fingerprint, face, or PIN. They also list the user's existing passkeys, so a device that already holds one declines to add a second.

Both functions ask for the password themselves. If the user hasn't [confirmed their password](authentication.md#confirming-the-password) within `AUTH_PASSWORD_TIMEOUT`, they return `auth.ErrPasswordConfirmationRequired`: a `423` for a request that expects JSON, and a redirect to your `password.confirm` page otherwise. You don't need the `RequirePassword` middleware on these routes. This way, someone who finds a laptop unlocked can't add a key of their own to the account.

The session keeps the challenge for five minutes, and until an answer arrives. `Register` returns the stored `passkey.Passkey`, whose JSON form holds the `id`, the `name`, `created_at`, `updated_at`, and `last_used_at`.

<a name="adding-a-passkey-in-the-browser"></a>
### In the browser

On the page, pass the options to `navigator.credentials.create`, and post what it resolves to. Current browsers convert both to and from JSON themselves:

```js
async function addPasskey(name) {
	const options = await post("/settings/passkeys/options");

	const credential = await navigator.credentials.create({
		publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
	});

	return post("/settings/passkeys", { name, credential: credential.toJSON() });
}

async function post(url, body = {}) {
	const response = await fetch(url, {
		method: "POST",
		headers: {
			"Accept": "application/json",
			"Content-Type": "application/json",
			"X-CSRF-TOKEN": document.querySelector('meta[name="csrf-token"]').content,
		},
		body: JSON.stringify(body),
	});
	if (!response.ok) {
		throw new Error((await response.json()).message);
	}

	return response.json();
}
```

The `post` helper sends the [CSRF token](csrf.md#javascript-and-inertia) that every `POST` in the `web` group needs. If you'd rather support older browsers too, a library such as [`@simplewebauthn/browser`](https://simplewebauthn.dev/docs/packages/browser) takes the same options and returns the same answer.

`navigator.credentials.create` rejects when the user cancels, or when their device already holds a passkey for the account, so catch its error and tell the user.

<a name="logging-in-with-a-passkey"></a>
## Logging in with a passkey

A login takes the same two requests. `passkey.LoginOptions` creates the options, and `passkey.Login` checks the browser's answer and logs in the user the passkey belongs to:

```go
func LoginOptions(r *web.Request) *web.Response {
	options, err := passkey.LoginOptions(r)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(options)
}

type LoginWithPasskey struct {
	Credential jsontext.Value `json:"credential"`
	Remember   bool           `json:"remember"`
}

func Login(r *web.Request) *web.Response {
	form, err := r.JSON[LoginWithPasskey]()
	if err != nil {
		return web.Fail(err)
	}

	if err := passkey.Login[models.User](r, form.Credential, form.Remember); err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]string{"redirect": "/dashboard"})
}
```

The options name no user, so the login page needs no email field. The browser shows the passkeys it holds for your site, and the one the user picks says who they are.

`Login` logs the user in exactly as [`auth.Login`](authentication.md#logging-in-a-user-you-already-have) does: the session gets a new ID, and the user is [remembered](authentication.md#remembering-users) when `remember` is true. It finds the user through your application's [`Users`](authentication.md#finding-users-yourself), so a user that your `Find` method leaves out, such as a suspended one, can't log in with a passkey either.

<a name="logging-in-in-the-browser"></a>
### In the browser

The page mirrors the one that adds a passkey, with `navigator.credentials.get`:

```js
async function logInWithPasskey() {
	const options = await post("/login/passkey/options");

	const credential = await navigator.credentials.get({
		publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
	});

	const { redirect } = await post("/login/passkey", { credential: credential.toJSON() });
	window.location.assign(redirect);
}
```

<a name="what-a-login-checks"></a>
### What a login checks

Before it logs anyone in, `Login` makes sure that:

- the answer signs the challenge that this session's `LoginOptions` created, within five minutes. An answer takes the challenge out of the session, so the session can't answer it a second time;
- the browser collected it on a page of your own [origin](#the-site-passkeys-belong-to), so an answer relayed by a phishing site fails;
- the signature matches the public key that was stored when the passkey was added;
- the device verified the user with a fingerprint, face, or PIN, and didn't just detect a touch;
- the passkey's count of uses went up.

The last check is about copied keys. A security key counts each use, and reports the count when it signs. If a passkey reports a count that isn't higher than the last one Laravel saw, a copy of it may be in use, and `Login` refuses it. Passkeys that sync between devices, such as those in iCloud Keychain or a password manager, don't count at all, and aren't affected. To compare the count, `Login` lets one login at a time through for each passkey with a lock in your [cache](cache.md), so an application that runs on several servers needs a cache store that they share.

A passkey can't be guessed, so `Login` doesn't throttle attempts the way [`ConfirmPassword`](authentication.md#confirming-the-password) does. You may still put a [rate limit](rate-limiting.md) on the two login routes to keep load down.

<a name="passkeys-and-two-factor-authentication"></a>
### Passkeys and two-factor authentication

A user with [two-factor authentication](two-factor.md) on isn't asked for a code after a passkey login. A passkey is already two factors: something the user has (the device) and something they are or know (the fingerprint or PIN that unlocks it), which is why `Login` insists that the device verified the user.

Logging in with a passkey doesn't count as a [confirmed password](authentication.md#confirming-the-password), so sensitive pages behind `RequirePassword` still ask for the password.

<a name="listing-renaming-and-removing-passkeys"></a>
## Listing, renaming, and removing passkeys

`passkey.All` returns the logged-in user's passkeys, oldest first, for the settings page. `passkey.Rename` and `passkey.Delete` take the ID of one of them, as the route parameter holds it:

```go
func Index(r *web.Request) *web.Response {
	passkeys, err := passkey.All(r)
	if err != nil {
		return web.Fail(err)
	}

	return inertia.Render("settings/Passkeys", inertia.Props{"passkeys": passkeys})
}

type RenamePasskey struct {
	Name string `json:"name"`
}

func (f *RenamePasskey) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Name, rule.Required, rule.Max(255)))
}

func Update(r *web.Request) *web.Response {
	form, err := r.Validate[RenamePasskey]()
	if err != nil {
		return web.Fail(err)
	}

	if err := passkey.Rename(r, r.PathValue("passkey"), form.Name); err != nil {
		return web.Fail(err)
	}

	return web.Back()
}

func Destroy(r *web.Request) *web.Response {
	if err := passkey.Delete(r, r.PathValue("passkey")); err != nil {
		return web.Fail(err)
	}

	return web.Back()
}
```

Both functions only reach the logged-in user's own passkeys. For an ID that belongs to someone else, or to no passkey at all, they return a "not found" error, and `web.Fail` answers with a `404`.

`Delete` asks for a [confirmed password](authentication.md#confirming-the-password) itself, like `Register`. `Rename` doesn't. Once a passkey is removed it no longer logs the user in, though their device goes on offering it until they remove it there as well.

A user may have any number of passkeys, and it's a good idea to encourage a second one on another device. Users who lose all of them still log in with their password.

`passkey.Passkey` is an ordinary [model](models.md), so you may query it yourself. For example, remove a user's passkeys when you delete their account:

```go
_, err := model.Query[passkey.Passkey]().
	Where("user_type", "=", model.MorphName[models.User]()).
	Where("user_id", "=", user.AuthIdentifier()).
	Delete(ctx)
```

<a name="when-a-passkey-is-refused"></a>
## When a passkey is refused

`Register` and `Login` return a validation error on the `credential` field when an answer doesn't pass. `web.Fail` answers a JSON request with a `422`:

```json
{
    "message": "The passkey could not be verified.",
    "errors": {
        "credential": ["The passkey could not be verified."]
    }
}
```

The message is the same whatever went wrong, so the response doesn't tell an attacker which passkeys exist. The reason goes to your [log](logging.md) instead, at the `info` level:

```text
INFO passkey: a login was refused reason="Error validating origin" info="Expected Values: [https://example.com], Received: https://www.example.com"
```

That line is the first place to look when passkeys don't work during setup. An origin that doesn't match nearly always means that [`APP_URL`](#the-site-passkeys-belong-to) isn't the address in the browser.

When the session holds no started request, or it started more than five minutes ago, the message is "The passkey request has expired. Please try again." instead. Ask for new options and start over.

<a name="testing"></a>
## Testing

No browser or fingerprint reader is needed to test passkeys. The `passkeytest` package provides a software authenticator that answers the options the way a browser does. Create one for your site's origin, and use its `Create` and `Get` methods where the page would call `navigator.credentials.create` and `navigator.credentials.get`:

```go
package feature_test

import (
	"encoding/json/jsontext"
	"testing"

	"go.laravel.com/auth"
	"go.laravel.com/auth/passkey/passkeytest"

	"app/database/factories"
	"app/tests"
)

func TestUsersLogInWithAPasskey(t *testing.T) {
	client := tests.New(t)
	user := client.Create(factories.User)
	authenticator := passkeytest.New("http://localhost")

	// Add a passkey as the logged-in user.
	settings := client.ActingAs(&user).
		WithSession(map[string]any{auth.PasswordConfirmedKey: client.Now().Unix()})
	options := settings.PostJSON("/settings/passkeys/options", nil).AssertOK().Body
	credential, err := authenticator.Create([]byte(options))
	if err != nil {
		t.Fatal(err)
	}
	settings.PostJSON("/settings/passkeys", map[string]any{
		"name":       "MacBook",
		"credential": jsontext.Value(credential),
	}).AssertCreated()

	// Log in with it from another browser.
	browser := client.NewBrowser()
	options = browser.PostJSON("/login/passkey/options", nil).AssertOK().Body
	credential, err = authenticator.Get([]byte(options))
	if err != nil {
		t.Fatal(err)
	}
	browser.PostJSON("/login/passkey", map[string]any{"credential": jsontext.Value(credential)}).
		AssertOK().
		AssertAuthenticatedAs(&user)
}
```

The origin you pass to `passkeytest.New` is the page the pretend browser has open, so it must match your test environment's `APP_URL`, which is `http://localhost` unless you set it. `WithSession` puts the time of a [password confirmation](authentication.md#testing) in the session, so the test doesn't have to post to the confirmation page first.

The authenticator's fields let a test play the cases a login must refuse:

| Field or method | What it stands for |
| --- | --- |
| `Origin` | The page the browser has open. Another origin is a phishing site. |
| `SkipUserVerification` | A security key without a PIN, which only detects a touch. |
| `Synced` | A passkey that syncs between devices and never counts its uses. |
| `Clone()` | A copy of the authenticator and its keys, whose count of uses falls behind the original's. |

For example, a passkey used from a page on another origin is refused:

```go
phishing := authenticator.Clone()
phishing.Origin = "http://evil.localhost"

credential, err := phishing.Get([]byte(options))
// ...
browser.PostJSON("/login/passkey", map[string]any{"credential": jsontext.Value(credential)}).
	AssertInvalid("credential").
	AssertGuest()
```
