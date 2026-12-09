package oauth

import (
	"context"
	"net/http"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/internal/authguard"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// Bearer returns a middleware that lets in requests with an access token
// that a user approved, sent as the Authorization: Bearer header, and logs
// in that user for the request:
//
//	route.Middleware(Server.Bearer("orders:read")).Get("/orders", orders.Index)
//
// The token must have every one of the given scopes. Behind the middleware,
// [auth.User], r.User, [auth.Can], and [auth.Authorize] read the token's
// user, as with [auth.Via], and [CurrentToken] returns the token. The user
// is found with the application's [auth.Users], so the tokens of a user it
// leaves out don't work behind Bearer.
//
// A request without a token that works gets an HTTP 401: no token, an
// unknown, expired, or revoked one, a refresh token, or a token of the
// client credentials grant, which has no user. A token without the scopes
// gets an HTTP 403. Both carry the WWW-Authenticate header of RFC 6750.
func (s Server[U]) Bearer(scopes ...string) web.Middleware {
	return bearer[U]{scopes: scopes, user: true}
}

// Client returns a middleware that lets in requests with any working access
// token that has the given scopes, including a token of the client
// credentials grant, for routes that serve other machines:
//
//	route.Middleware(Server.Client("stats:read")).Get("/stats", stats.Show)
//
// It logs in no user, and doesn't look up the user of a token that has one.
// [CurrentToken] returns the token, whose [Token.ClientID] names the client.
// Requests are refused as by [Server.Bearer].
func (s Server[U]) Client(scopes ...string) web.Middleware {
	return bearer[U]{scopes: scopes}
}

// CurrentToken returns the access token that [Server.Bearer] or
// [Server.Client] let the request in with, or nil on other routes:
//
//	if oauth.CurrentToken(r).Can("orders:write") {
//		// ...
//	}
func CurrentToken(ctx context.Context) *Token {
	token, _ := ctx.Value(tokenKey{}).(*Token)

	return token
}

// WithToken returns a copy of ctx that carries token as the request's
// access token, so [Server.Bearer] and [Server.Client] check its scopes
// instead of reading the Authorization header. Use it with [auth.WithUser]
// to test routes behind them without issuing a token:
//
//	client.WithContext(func(ctx context.Context) context.Context {
//		return oauth.WithToken(auth.WithUser(ctx, &user), &oauth.Token{Scopes: "orders:read"})
//	}).Get("/api/orders").AssertOK()
func WithToken(ctx context.Context, token *Token) context.Context {
	return context.WithValue(ctx, tokenKey{}, token)
}

type tokenKey struct{}

type bearer[U auth.Authenticatable] struct {
	scopes []string
	// user reports whether the token must be one that a user approved.
	user bool
}

func (m bearer[U]) Handle(r *web.Request, next web.Next) *web.Response {
	ctx := r.Context()
	token, user := CurrentToken(ctx), (*U)(nil)
	if token != nil {
		// WithToken or a middleware around this one let the request in,
		// and logged in its user.
		if m.user && authguard.Find(ctx) != nil {
			user = auth.User[U](ctx)
		}
	} else {
		sent := r.BearerToken()
		if sent == "" {
			return web.Fail(&bearerError{status: http.StatusUnauthorized})
		}
		invalid := &bearerError{status: http.StatusUnauthorized, code: "invalid_token", description: "The access token is unknown, expired, or revoked."}

		found, err := first(ctx, model.Query[Token]().Where("token_hash", "=", hashOf(sent)).Where("type", "=", accessToken).WhereNull("revoked_at"))
		switch {
		case err != nil:
			return web.Fail(err)
		case found == nil || expired(ctx, found.ExpiresAt):
			return web.Fail(invalid)
		}
		token = found

		if m.user {
			if token.UserID == nil || token.UserType == nil || *token.UserType != model.MorphName[U]() {
				return web.Fail(invalid)
			}
			if user, err = usersOf[U](ctx).Find(ctx, *token.UserID); err != nil {
				return web.Fail(err)
			}
			if user == nil {
				return web.Fail(invalid)
			}
		}
	}

	for _, name := range m.scopes {
		if !token.Can(name) {
			return web.Fail(&bearerError{status: http.StatusForbidden, code: "insufficient_scope", description: "The access token does not have the scopes that the request needs.", scopes: m.scopes})
		}
	}

	r = r.WithContext(WithToken(ctx, token))
	if !m.user {
		return next(r)
	}

	return auth.Via(func(*web.Request) (*U, error) { return user, nil }).Handle(r, next)
}

// bearerError is a request that a protected route refused, in the form that
// RFC 6750 gives it.
type bearerError struct {
	status            int
	code, description string
	// scopes are the scopes that the route needs, when the token lacks
	// one.
	scopes []string
}

func (e *bearerError) Error() string {
	if e.status == http.StatusForbidden {
		return e.description
	}

	return "Unauthenticated."
}

func (e *bearerError) StatusCode() int { return e.status }

// Header returns the WWW-Authenticate header that tells the client why.
func (e *bearerError) Header() http.Header {
	challenge := "Bearer"
	if e.code != "" {
		challenge += ` error="` + e.code + `", error_description="` + e.description + `"`
	}
	if len(e.scopes) > 0 {
		challenge += `, scope="` + strings.Join(e.scopes, " ") + `"`
	}

	return http.Header{"Www-Authenticate": {challenge}}
}
