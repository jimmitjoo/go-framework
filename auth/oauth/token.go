package oauth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/internal/scope"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// Issued is what a client receives from the token endpoint. Its JSON form is
// the token response of RFC 6749.
type Issued struct {
	// TokenType is "Bearer".
	TokenType string `json:"token_type"`
	// AccessToken is what the client sends in the Authorization header.
	AccessToken string `json:"access_token"`
	// ExpiresIn is how many seconds the access token works.
	ExpiresIn int `json:"expires_in"`
	// RefreshToken is what the client trades for new tokens, or empty when
	// it gets none.
	RefreshToken string `json:"refresh_token,omitempty"`
	// Scope holds the scopes of the tokens, separated by spaces.
	Scope string `json:"scope"`
}

// Token is the handler of the token endpoint, where clients get their
// tokens:
//
//	route.Post("/oauth/token", Server.Token)
//
// Register it without the web middleware group, such as in
// laravel.Routes.Bare, since clients send no session cookie and no CSRF
// token. Limit how often one address can call it with the rate package.
//
// The client sends a form with a grant_type:
//
//   - authorization_code trades the code from [Server.Approve] for an access
//     token and a refresh token. The form also holds the code, the
//     redirect_uri of the authorization request, and the PKCE code_verifier.
//     A code works once and for ten minutes. When a code shows up a second
//     time, the tokens that it was traded for stop working.
//   - refresh_token trades the refresh_token for a new access token and a
//     new refresh token, and ends the old ones. An optional scope narrows the
//     scopes. When a refresh token that was already traded shows up again,
//     it may have been stolen, so every token of that grant stops working.
//   - client_credentials issues an access token for the client itself, with
//     the scopes in scope, and no refresh token.
//
// A confidential client proves who it is with its ID and secret, as HTTP
// Basic authentication or as the client_id and client_secret fields. A
// public client sends its client_id.
//
// Token answers with the JSON of [Issued], or with the error JSON of RFC
// 6749, such as invalid_grant with an HTTP 400 or invalid_client with an
// HTTP 401. Neither is ever cached.
func (s Server[U]) Token(r *web.Request) *web.Response {
	issued, err := s.token(r)
	if err != nil {
		return failed(err)
	}

	return uncached(web.JSON(issued))
}

func (s Server[U]) token(r *web.Request) (*Issued, error) {
	client, err := authenticate(r)
	if err != nil {
		return nil, err
	}

	grant := r.PostFormValue("grant_type")
	switch {
	case !slices.Contains([]string{GrantAuthorizationCode, GrantRefreshToken, GrantClientCredentials}, grant):
		return nil, &tokenError{code: "unsupported_grant_type", description: "The grant_type must be authorization_code, refresh_token, or client_credentials."}
	case !client.Allows(grant):
		return nil, &tokenError{code: "unauthorized_client", description: "The client may not use this grant."}
	}

	switch grant {
	case GrantAuthorizationCode:
		return s.exchange(r, client)
	case GrantRefreshToken:
		return s.refresh(r, client)
	}

	return s.credentials(r, client)
}

// exchange trades an authorization code for tokens.
func (s Server[U]) exchange(r *web.Request, client *Client) (*Issued, error) {
	ctx := r.Context()
	code, err := first(ctx, model.Query[authCode]().Where("code_hash", "=", hashOf(r.PostFormValue("code"))))
	switch {
	case err != nil:
		return nil, err
	case code == nil || code.ClientID != client.ID:
		return nil, invalidGrant("The authorization code is not valid.")
	}

	// Only one request gets to use the code.
	claimed, err := model.Query[authCode]().Where("id", "=", code.ID).WhereNull("used_at").Update(ctx, db.Values{"used_at": scope.Now(ctx)})
	switch {
	case err != nil:
		return nil, err
	case claimed == 0:
		// The code was used before, so someone other than the client may
		// hold it, or the tokens it was traded for.
		if err := revokeFamily(ctx, code.Family); err != nil {
			return nil, err
		}

		return nil, invalidGrant("The authorization code was already used.")
	case expired(ctx, code.ExpiresAt):
		return nil, invalidGrant("The authorization code has expired.")
	case r.PostFormValue("redirect_uri") != code.Redirect:
		return nil, invalidGrant("The redirect_uri is not the one that the code was issued for.")
	case !verifies(r.PostFormValue("code_verifier"), code.Challenge):
		return nil, invalidGrant("The code_verifier does not match the code_challenge.")
	}

	return s.issue(ctx, grant{
		family:   code.Family,
		clientID: client.ID,
		userType: &code.UserType,
		userID:   &code.UserID,
		scopes:   code.Scopes,
		refresh:  client.Allows(GrantRefreshToken),
	})
}

// refresh trades a refresh token for new tokens.
func (s Server[U]) refresh(r *web.Request, client *Client) (*Issued, error) {
	ctx := r.Context()
	token, err := first(ctx, model.Query[Token]().Where("token_hash", "=", hashOf(r.PostFormValue("refresh_token"))).Where("type", "=", refreshToken))
	switch {
	case err != nil:
		return nil, err
	case token == nil || token.ClientID != client.ID:
		return nil, invalidGrant("The refresh token is not valid.")
	case token.RevokedAt != nil:
		// A refresh token is traded once, so this one is a copy.
		if err := revokeFamily(ctx, token.Family); err != nil {
			return nil, err
		}

		return nil, invalidGrant("The refresh token was already used or revoked.")
	case expired(ctx, token.ExpiresAt):
		return nil, invalidGrant("The refresh token has expired.")
	}

	scopes := token.Scopes
	if requested := strings.Fields(r.PostFormValue("scope")); len(requested) > 0 {
		for _, name := range requested {
			if !token.Can(name) {
				return nil, &tokenError{code: "invalid_scope", description: "A refresh can't add scopes."}
			}
		}
		scopes = strings.Join(slices.Compact(requested), " ")
	}

	// Only one request gets to trade the token.
	claimed, err := model.Query[Token]().Where("id", "=", token.ID).WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": scope.Now(ctx)})
	if err != nil {
		return nil, err
	}
	// The access token that came with it ends too.
	if err := revokeFamily(ctx, token.Family); err != nil {
		return nil, err
	}
	if claimed == 0 {
		return nil, invalidGrant("The refresh token was already used or revoked.")
	}

	return s.issue(ctx, grant{
		family:   token.Family,
		clientID: client.ID,
		userType: token.UserType,
		userID:   token.UserID,
		scopes:   scopes,
		refresh:  true,
	})
}

// credentials issues a token for the client itself.
func (s Server[U]) credentials(r *web.Request, client *Client) (*Issued, error) {
	if !client.Confidential() {
		return nil, &tokenError{code: "unauthorized_client", description: "A client without a secret can't use the client credentials grant."}
	}
	scopes, ok := s.scopes(r.PostFormValue("scope"), client)
	if !ok {
		return nil, &tokenError{code: "invalid_scope", description: "The client asked for a scope that it may not have."}
	}

	return s.issue(r.Context(), grant{family: newFamily(), clientID: client.ID, scopes: scopes})
}

// Issue issues tokens for the client to act for user, without the
// authorization code flow, such as for a client of your own or in a test:
//
//	issued, err := Server.Issue(ctx, client, &user, "orders:read")
//
// The access token has the given scopes, which must be scopes of the server
// that the client may ask for. A refresh token comes with it when the client
// has [GrantRefreshToken].
func (s Server[U]) Issue(ctx context.Context, client *Client, user *U, scopes ...string) (*Issued, error) {
	names, ok := s.scopes(strings.Join(scopes, " "), client)
	if !ok {
		return nil, fmt.Errorf("oauth: Issue was given the scopes %q, but the server or the client `%s` doesn't have them all", scopes, client.Name)
	}
	userType, userID := model.MorphName[U](), (*user).AuthIdentifier()

	return s.issue(ctx, grant{
		family:   newFamily(),
		clientID: client.ID,
		userType: &userType,
		userID:   &userID,
		scopes:   names,
		refresh:  client.Allows(GrantRefreshToken),
	})
}

// grant is what new tokens are issued for.
type grant struct {
	family, clientID string
	userType, userID *string
	scopes           string
	// refresh reports whether a refresh token comes with the access token.
	refresh bool
}

func (s Server[U]) issue(ctx context.Context, g grant) (*Issued, error) {
	lifetime := s.AccessTokenLifetime
	if lifetime <= 0 {
		lifetime = defaultAccessLifetime
	}
	refreshLifetime := s.RefreshTokenLifetime
	if refreshLifetime <= 0 {
		refreshLifetime = defaultRefreshLifetime
	}
	issued := &Issued{TokenType: "Bearer", AccessToken: newSecret(), ExpiresIn: int(lifetime / time.Second), Scope: g.scopes}
	store := func(ctx context.Context, kind, token string, lifetime time.Duration) error {
		return model.Create(ctx, &Token{
			Type:      kind,
			TokenHash: hashOf(token),
			Family:    g.family,
			ClientID:  g.clientID,
			UserType:  g.userType,
			UserID:    g.userID,
			Scopes:    g.scopes,
			ExpiresAt: expiry(ctx, lifetime),
		})
	}

	err := db.Transaction(ctx, func(ctx context.Context) error {
		if err := store(ctx, accessToken, issued.AccessToken, lifetime); err != nil {
			return err
		}
		if !g.refresh {
			return nil
		}
		issued.RefreshToken = newSecret()

		return store(ctx, refreshToken, issued.RefreshToken, refreshLifetime)
	})
	if err != nil {
		return nil, err
	}

	return issued, nil
}

// Revoke is the handler of the revocation endpoint of RFC 7009, where a
// client ends a token that it no longer needs, such as when its user logs
// out:
//
//	route.Post("/oauth/revoke", Server.Revoke)
//
// Register it next to [Server.Token]. The client proves who it is the same
// way, and sends the token in the token field. Revoking a refresh token also
// ends the access tokens of its grant. Revoking an access token ends that
// token alone.
//
// As the RFC asks, Revoke answers with an HTTP 200 whether or not the token
// was known, and a token of another client is left alone.
func (s Server[U]) Revoke(r *web.Request) *web.Response {
	if err := revoke(r); err != nil {
		return failed(err)
	}

	return uncached(web.Text(""))
}

func revoke(r *web.Request) error {
	ctx := r.Context()
	client, err := authenticate(r)
	if err != nil {
		return err
	}
	sent := r.PostFormValue("token")
	if sent == "" {
		return &tokenError{code: "invalid_request", description: "The token field is required."}
	}

	token, err := first(ctx, model.Query[Token]().Where("token_hash", "=", hashOf(sent)))
	switch {
	case err != nil:
		return err
	case token == nil || token.ClientID != client.ID || token.RevokedAt != nil:
		return nil
	case token.Type == refreshToken:
		return revokeFamily(ctx, token.Family)
	}
	_, err = model.Query[Token]().Where("id", "=", token.ID).Update(ctx, db.Values{"revoked_at": scope.Now(ctx)})

	return err
}

// authenticate returns the client that sent the request, which a
// confidential client proves with its secret.
func authenticate(r *web.Request) (*Client, error) {
	id, secret, basic := r.BasicAuth()
	if basic {
		// RFC 6749 has the client form-encode both before joining them.
		if decoded, err := url.QueryUnescape(id); err == nil {
			id = decoded
		}
		if decoded, err := url.QueryUnescape(secret); err == nil {
			secret = decoded
		}
	} else {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	unknown := &tokenError{status: http.StatusUnauthorized, code: "invalid_client", description: "The client is not known, or its secret is wrong.", basic: basic}

	client, err := findClient(r.Context(), id)
	switch {
	case err != nil:
		return nil, err
	case client == nil:
		return nil, unknown
	case client.Confidential() && !same(hashOf(secret), *client.Secret):
		return nil, unknown
	case !client.Confidential() && secret != "":
		return nil, unknown
	}

	return client, nil
}

// verifies reports whether a PKCE code verifier is the one that the code
// challenge was made from.
func verifies(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || !isUnreserved(verifier, "-._~") {
		return false
	}

	return same(challengeOf(verifier), challenge)
}

// tokenError is an error of the token or revocation endpoint, in the form
// that RFC 6749 gives it.
type tokenError struct {
	// status is the HTTP status, or 0 for a 400.
	status            int
	code, description string
	// basic reports whether the client used HTTP Basic authentication, and
	// so is asked for it again.
	basic bool
}

func (e *tokenError) Error() string {
	return "oauth: " + e.code + ": " + e.description
}

func invalidGrant(description string) error {
	return &tokenError{code: "invalid_grant", description: description}
}

// failed returns the response for an error of the token or revocation
// endpoint.
func failed(err error) *web.Response {
	refused, ok := errors.AsType[*tokenError](err)
	if !ok {
		return web.Fail(err)
	}

	status := refused.status
	if status == 0 {
		status = http.StatusBadRequest
	}
	res := uncached(web.JSON(map[string]string{"error": refused.code, "error_description": refused.description})).WithStatus(status)
	if refused.basic {
		res = res.WithHeader("WWW-Authenticate", `Basic realm="oauth"`)
	}

	return res
}

// uncached keeps a response with tokens, or about them, out of caches.
func uncached(res *web.Response) *web.Response {
	return res.WithHeader("Cache-Control", "no-store").WithHeader("Pragma", "no-cache")
}

// newFamily returns the name of a new grant, which its tokens share.
func newFamily() string {
	return rand.Text()
}
