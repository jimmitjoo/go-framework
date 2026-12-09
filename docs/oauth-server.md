# OAuth Server

- [Introduction](#introduction)
- [Setting up](#setting-up)
    - [The tables](#the-tables)
    - [The server](#the-server)
    - [The routes](#the-routes)
- [Registering clients](#registering-clients)
- [Asking the user](#asking-the-user)
    - [The consent page](#the-consent-page)
    - [Skipping the question](#skipping-the-question)
- [Issuing tokens](#issuing-tokens)
    - [Authorization codes](#authorization-codes)
    - [Refresh tokens](#refresh-tokens)
    - [Client credentials](#client-credentials)
    - [Issuing a token yourself](#issuing-a-token-yourself)
- [Protecting routes](#protecting-routes)
    - [Scopes](#scopes)
    - [Routes for machines](#routes-for-machines)
- [Revoking tokens](#revoking-tokens)
- [Pruning tokens](#pruning-tokens)
- [Testing](#testing)

<a name="introduction"></a>
## Introduction

Sometimes other applications need to use your application's API: a mobile app that shows a user's orders, a partner's site that places orders for them, or a reporting job that reads statistics every night. OAuth 2 lets you give each of them an access token with limited rights, so none of them ever sees a user's password. The `go.laravel.com/auth/oauth` package makes your application an OAuth 2 authorization server, while your application stays in charge of the routes and the consent page.

The server issues tokens in three ways:

| Grant | For |
|-------|-----|
| Authorization code with PKCE | An application that acts for a user, who approves it on your consent page |
| Refresh token | Trading a refresh token for new tokens, without asking the user again |
| Client credentials | A machine that acts for itself, without a user |

The server has no implicit grant and no password grant, which current OAuth guidance advises against. PKCE is required for every authorization code. Authorization codes, tokens, and client secrets are long random strings, and the database holds only their SHA-256 hashes.

If you only need to authenticate your own API clients with a token per user, a [request guard](authentication.md#stateless-authentication) is simpler. If you'd like your users to log in with their Google or GitHub account, see [social login](social-login.md), where your application is the client.

Before you start, set up [authentication](authentication.md), so users can log in.

<a name="setting-up"></a>
## Setting up

<a name="the-tables"></a>
### The tables

The server stores clients, authorization codes, and tokens in three tables: `oauth_clients`, `oauth_auth_codes`, and `oauth_tokens`. `oauth.CreateTables` creates them. Register it in `database/migrations/migrations.go`, then run `migrate`:

```go
import "go.laravel.com/auth/oauth"

{Name: "2026_01_01_000000_create_oauth_tables", Run: oauth.CreateTables},
```

<a name="the-server"></a>
### The server

An `oauth.Server` holds the scopes that tokens can carry and how long tokens last. It has no state of its own, so declare it once as a package variable, parameterized by your user type. For example, in `handlers/oauthpages/oauthpages.go`:

```go
package oauthpages

import (
	"go.laravel.com/auth/oauth"

	"app/models"
)

var Server = oauth.Server[models.User]{
	Scopes: map[string]string{
		"orders:read":  "Read your orders",
		"orders:write": "Place orders for you",
	},
}
```

Each scope has a description, which your consent page shows the user. A client that asks for a scope that isn't listed is refused.

An access token works for one hour and a refresh token for 30 days. To change that, set the lifetimes:

```go
var Server = oauth.Server[models.User]{
	Scopes:               scopes,
	AccessTokenLifetime:  15 * time.Minute,
	RefreshTokenLifetime: 14 * 24 * time.Hour,
}
```

<a name="the-routes"></a>
### The routes

The server's methods are the endpoints of the protocol. The consent page and its two answers belong in `routes/web.go`, since they need the user's session and [CSRF protection](csrf.md):

```go
route.Get("/oauth/authorize", oauthpages.Authorize)
route.Post("/oauth/authorize", oauthpages.Server.Approve)
route.Delete("/oauth/authorize", oauthpages.Server.Deny)
```

The token and revocation endpoints are called by clients, which send no session cookie and no CSRF token. Register them as bare routes, in the function you give `laravel.Routes.Bare`, and [throttle](rate-limiting.md#throttling-routes) them:

```go
route.Middleware(middleware.ThrottlePerMinute(60)).Group(func(route *routing.Router) {
	route.Post("/oauth/token", oauthpages.Server.Token)
	route.Post("/oauth/revoke", oauthpages.Server.Revoke)
})
```

You may choose other paths. Clients are told the paths when you register them.

<a name="registering-clients"></a>
## Registering clients

Each application that asks for tokens is a client. `oauth.CreateClient` registers one and returns it with its secret:

```go
client, secret, err := oauth.CreateClient(ctx, oauth.NewClient{
	Name:      "Partner site",
	Redirects: []string{"https://partner.example/oauth/callback"},
})
```

The client's `ID` is its `client_id`, and the secret is its `client_secret`. Only the hash of the secret is stored, so show the secret right away. It can't be shown again.

The fields of `oauth.NewClient` decide what the client may do:

| Field | Meaning |
|-------|---------|
| `Name` | What your consent page calls the client. |
| `Redirects` | The callback URLs that the client may send users back to. A request must name one of them exactly. |
| `Public` | Registers a client without a secret, such as a mobile or single-page app, which can't keep one. |
| `Grants` | The grants that the client may use. When empty, a client with `Redirects` gets `oauth.GrantAuthorizationCode` and `oauth.GrantRefreshToken`, and a client without gets `oauth.GrantClientCredentials`. |
| `Scopes` | The scopes that the client may ask for. When empty, every scope of the server. |

A mobile app is a public client:

```go
client, _, err := oauth.CreateClient(ctx, oauth.NewClient{
	Name:      "Mobile app",
	Redirects: []string{"com.example.app:/oauth/callback"},
	Public:    true,
})
```

A machine that acts for itself has no callback, and should only get the scopes it needs:

```go
client, secret, err := oauth.CreateClient(ctx, oauth.NewClient{
	Name:   "Nightly reports",
	Scopes: []string{"stats:read"},
})
```

`oauth.Client` is a [model](models.md), so you may list clients with `model.Query[oauth.Client]()`. To end a client, call `oauth.RevokeClient` with its ID. The client can't ask for access or get tokens anymore, and the tokens it has stop working:

```go
err := oauth.RevokeClient(ctx, client.ID)
```

<a name="asking-the-user"></a>
## Asking the user

An application that wants to act for a user sends the user's browser to your authorization route, with a query string that names the client, the callback, the scopes, and a PKCE challenge:

```text
https://shop.example/oauth/authorize?response_type=code
    &client_id=0197a0c8-3a52-7c1e-9d5b-2f6f0d0a4b11
    &redirect_uri=https%3A%2F%2Fpartner.example%2Foauth%2Fcallback
    &scope=orders%3Aread
    &state=af0ifjsldkj
    &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
    &code_challenge_method=S256
```

The `code_challenge` is the base64url-encoded SHA-256 hash of a random `code_verifier` that the client keeps to itself. Only the `S256` method is accepted.

<a name="the-consent-page"></a>
### The consent page

`Server.Authorize` checks the request and returns what to ask the user: the client and the scopes with their descriptions. Your handler renders the question:

```go
func Authorize(r *web.Request) *web.Response {
	authorization, err := Server.Authorize(r)
	if err != nil {
		return web.Fail(err)
	}

	return web.View("oauth.authorize", authorization)
}
```

Pass the error to `web.Fail`, since it decides where the user goes:

- A guest is sent to your login page and comes back to the question after they log in.
- When the client is unknown, or the callback isn't one of its registered ones, the user sees an HTTP 400 page. They are never sent to an address that isn't registered.
- Any other mistake, such as an unknown scope or a missing challenge, sends the user back to the client's callback with an `error` parameter, as the protocol asks.

The view shows the client's name and the scopes, with one form for each answer:

```html
<h1>{{.Client.Name}} would like to:</h1>

<ul>
    {{range .Scopes}}<li>{{.Description}}</li>{{end}}
</ul>

<form method="POST" action="/oauth/authorize">
    {{csrfField}}
    <button>Allow</button>
</form>

<form method="POST" action="/oauth/authorize">
    {{csrfField}}
    {{methodField "DELETE"}}
    <button>Deny</button>
</form>
```

The session keeps the request for ten minutes. `Server.Approve` sends the user back to the client's callback with an authorization `code` and the client's `state`. `Server.Deny` sends them back with `error=access_denied`. An answer takes the request out of the session, and it must come from the user who was asked. The session holds one request at a time, so when a user opens a second consent page before answering the first, the answer goes to the second.

<a name="skipping-the-question"></a>
### Skipping the question

For a client of your own, such as your own mobile app, you may not want to ask. Approve the request right away instead of rendering the page. Here, `firstParty` is a function of your own that knows your clients' IDs:

```go
authorization, err := Server.Authorize(r)
if err != nil {
	return web.Fail(err)
}
if firstParty(authorization.Client.ID) {
	return Server.Approve(r)
}

return web.View("oauth.authorize", authorization)
```

<a name="issuing-tokens"></a>
## Issuing tokens

Clients get their tokens from `Server.Token` with a form-encoded `POST` request. A confidential client proves who it is with its ID and secret, either as HTTP Basic authentication or as the `client_id` and `client_secret` fields. A public client sends its `client_id`.

A successful response is JSON, and is never cached:

```json
{
    "token_type": "Bearer",
    "access_token": "MZ4Q3F...",
    "expires_in": 3600,
    "refresh_token": "K7P2XW...",
    "scope": "orders:read"
}
```

A refused request gets the error JSON of the OAuth specification, such as `{"error": "invalid_grant", "error_description": "..."}` with an HTTP 400, or `invalid_client` with an HTTP 401.

<a name="authorization-codes"></a>
### Authorization codes

The client trades the code from its callback for tokens, together with the `code_verifier` that its challenge was made from:

```text
POST /oauth/token

grant_type=authorization_code
&client_id=0197a0c8-3a52-7c1e-9d5b-2f6f0d0a4b11
&code=5XJ6...
&redirect_uri=https%3A%2F%2Fpartner.example%2Foauth%2Fcallback
&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

A code works once, for ten minutes, and only for the client and the callback it was issued for. An attempt with the wrong verifier uses the code up. When a code shows up a second time, it may have been stolen, so the tokens that it was traded for stop working.

<a name="refresh-tokens"></a>
### Refresh tokens

When the access token expires, the client trades its refresh token for a new pair:

```text
POST /oauth/token

grant_type=refresh_token
&client_id=0197a0c8-3a52-7c1e-9d5b-2f6f0d0a4b11
&refresh_token=K7P2XW...
```

Every trade ends the old access token and the old refresh token, so the client must store the new refresh token each time. The optional `scope` field narrows the scopes of the new tokens. It can't add any.

A refresh token is traded once. When one that was already traded shows up again, either the client or a thief holds a copy, so every token of that grant stops working and the user has to approve the client again.

<a name="client-credentials"></a>
### Client credentials

A machine gets a token for itself with its own ID and secret:

```text
POST /oauth/token
Authorization: Basic MDE5N2EwYzgtLi4uOnNlY3JldA==

grant_type=client_credentials&scope=stats%3Aread
```

The token stands for the client, not for a user, and comes without a refresh token. The machine asks for a new one when it expires. Only a client with a secret can use this grant.

<a name="issuing-a-token-yourself"></a>
### Issuing a token yourself

To issue tokens for a user without the authorization code flow, such as for a client of your own after the user logged in some other way, call `Server.Issue`:

```go
issued, err := Server.Issue(ctx, client, &user, "orders:read")
```

`issued` holds the same fields as the token response. A refresh token comes with it when the client has the refresh token grant.

<a name="protecting-routes"></a>
## Protecting routes

`Server.Bearer` is the middleware that protects API routes with the access tokens. Clients send the token in the `Authorization: Bearer` header:

```go
route.Middleware(oauthpages.Server.Bearer()).Group(func(route *routing.Router) {
	route.Get("/me", users.Me)
})
```

Behind the middleware, the token's user is logged in for the request, just as with a [request guard](authentication.md#stateless-authentication): `r.User`, `auth.User`, and [policies](authorization.md) all work. The user is found with your application's [`auth.Users`](authentication.md#finding-users-yourself), so the tokens of a user it leaves out, such as a suspended one, don't work behind `Server.Bearer`.

```go
func Me(r *web.Request) *web.Response {
	return web.JSON(r.User[models.User]())
}
```

A request without a working token gets an HTTP 401 with a `WWW-Authenticate: Bearer` header: no token, an unknown, expired, or revoked one, or a refresh token.

<a name="scopes"></a>
### Scopes

Pass the scopes a route needs to `Server.Bearer`. The token must have every one of them, and a token that lacks one gets an HTTP 403:

```go
route.Middleware(oauthpages.Server.Bearer("orders:read")).Get("/orders", orders.Index)
route.Middleware(oauthpages.Server.Bearer("orders:read", "orders:write")).Post("/orders", orders.Store)
```

To check a scope inside a handler, read the request's token with `oauth.CurrentToken`:

```go
token := oauth.CurrentToken(r)
if token.Can("orders:write") {
	// ...
}
```

The token's `ClientID` names the client that sent the request.

<a name="routes-for-machines"></a>
### Routes for machines

A token of the client credentials grant has no user, so `Server.Bearer` refuses it. For routes that serve other machines, use `Server.Client`. It lets in any working access token with the given scopes, logs in no user, and doesn't look up the user of a token that has one:

```go
route.Middleware(oauthpages.Server.Client("stats:read")).Get("/stats", stats.Show)
```

<a name="revoking-tokens"></a>
## Revoking tokens

A client ends a token it no longer needs, such as when its user logs out, at `Server.Revoke`. It proves who it is as it does for a token, and sends the token in the `token` field:

```text
POST /oauth/revoke

client_id=0197a0c8-3a52-7c1e-9d5b-2f6f0d0a4b11&token=K7P2XW...
```

Revoking a refresh token that still works also ends the access tokens of its grant. Revoking an access token ends that token alone. A token that was already revoked, or a refresh token that was already traded for a new one, is left as it is, along with the newer tokens of its grant. The response is an HTTP 200 whether or not the token was known, and a token of another client is left alone.

Your users should be able to take back what they approved. `Server.RevokeAccess` ends every token that a client has for a user, which a settings page may call:

```go
err := Server.RevokeAccess(r, r.User[models.User](), r.PathValue("client"))
```

To list the clients that a user has approved, query the `oauth.Token` model for the user's tokens that still work:

```go
tokens, err := model.Query[oauth.Token]().
	Where("user_type", "=", model.MorphName[models.User]()).
	Where("user_id", "=", user.AuthIdentifier()).
	WhereNull("revoked_at").
	Where("expires_at", ">", date.Now(ctx)).
	Get(ctx)
```

Each row is one token, so a client with an access token and a refresh token appears twice. Collect the `ClientID` of each row to get the clients.

<a name="pruning-tokens"></a>
## Pruning tokens

Expired codes and tokens stay in the database until you remove them. `oauth.Prune` deletes them. [Schedule](scheduling.md) it, such as daily:

```go
s.Call("oauth:prune", oauth.Prune).Daily()
```

Revoked tokens stay until they expire, since a revoked refresh token that shows up again is how the server notices a stolen one. Once a revoked token has expired and `Prune` has removed it, the server no longer notices its reuse, even while newer tokens of the same grant still work.

<a name="testing"></a>
## Testing

To test a route behind `Server.Bearer` without running the whole flow, give the request a user with `auth.WithUser` and a token with `oauth.WithToken`. The middleware then checks the scopes of that token instead of reading the `Authorization` header:

```go
func TestOrdersNeedTheReadScope(t *testing.T) {
	client := tests.New(t)
	user := client.Create(factories.User)

	acting := func(scopes string) *laraveltest.Client {
		return client.WithContext(func(ctx context.Context) context.Context {
			return oauth.WithToken(auth.WithUser(ctx, &user), &oauth.Token{Scopes: scopes})
		})
	}

	acting("orders:read").Get("/api/orders").AssertOK()
	acting("").Get("/api/orders").AssertForbidden()
}
```

To test with a real token, register a client and issue one:

```go
mobile, _, err := oauth.CreateClient(client.Context(), oauth.NewClient{
	Name:      "Mobile app",
	Redirects: []string{"com.example.app:/oauth/callback"},
	Public:    true,
})
// ...
issued, err := oauthpages.Server.Issue(client.Context(), mobile, &user, "orders:read")
// ...
client.WithToken(issued.AccessToken).Get("/api/orders").AssertOK()
```
