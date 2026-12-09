package oauth

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/internal/scope"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// pendingKey is the session key of the question that waits for the user's
// answer.
const pendingKey = "oauth.authorization"

// Authorization is a client's request to act for the logged-in user, which
// your consent page shows them. Its JSON form holds the client's ID and
// name, and the scopes.
type Authorization struct {
	// Client is the application that asks.
	Client *Client `json:"client"`
	// Scopes are the scopes it asks for, in the order it named them.
	Scopes []Scope `json:"scopes"`
}

// Scope is a scope that a client asks for.
type Scope struct {
	// Name is the scope's name, as the client sent it, such as "orders:read".
	Name string `json:"name"`
	// Description is the scope's description in [Server.Scopes].
	Description string `json:"description"`
}

// pending is what the session keeps of an [Authorization] until the user
// answers.
type pending struct {
	ClientID  string `json:"client_id"`
	Redirect  string `json:"redirect"`
	Scopes    string `json:"scopes"`
	State     string `json:"state"`
	Challenge string `json:"challenge"`
	UserID    string `json:"user_id"`
	StartedAt int64  `json:"started_at"`
}

// Authorize starts the authorization code flow. It checks the request that a
// client sent the user's browser here with, and returns what your consent
// page asks the user:
//
//	route.Get("/oauth/authorize", func(r *web.Request) *web.Response {
//		authorization, err := Server.Authorize(r)
//		if err != nil {
//			return web.Fail(err)
//		}
//
//		return web.View("oauth.authorize", authorization)
//	})
//
// The session keeps the request for ten minutes, until [Server.Approve] or
// [Server.Deny] answers it. To skip the question for a client of your own,
// return Server.Approve(r) right away.
//
// A request needs response_type=code, a client_id, one of the client's
// registered callbacks as redirect_uri, and a code_challenge with
// code_challenge_method=S256. PKCE is required for every client, and the
// plain method is not accepted. The scope and state parameters are
// optional.
//
// When the client is unknown or the callback isn't one of its own, the error
// is an HTTP 400 that the user sees, since nothing says where to send them.
// Every other mistake of the client redirects to its callback with an error
// parameter, such as invalid_scope, as the protocol asks. A guest gets
// [auth.ErrUnauthenticated], which sends them to log in and back.
//
// Authorize returns an error on routes without a session, and panics if r
// has no authentication guard.
func (s Server[U]) Authorize(r *web.Request) (*Authorization, error) {
	if err := requireSession(r, "Authorize"); err != nil {
		return nil, err
	}
	r.Session().Forget(pendingKey)

	query := r.URL.Query()
	client, err := findClient(r.Context(), query.Get("client_id"))
	if err != nil {
		return nil, err
	}
	redirect := query.Get("redirect_uri")
	switch {
	case client == nil:
		return nil, &web.Error{Status: http.StatusBadRequest, Message: "The application that sent you here is not known."}
	case !slices.Contains(client.RedirectURIs(), redirect):
		return nil, &web.Error{Status: http.StatusBadRequest, Message: "The application that sent you here asked to return to an address that is not registered for it."}
	}

	refuse := func(code, description string) error {
		return &refusal{redirect: redirect, code: code, description: description, state: query.Get("state")}
	}
	switch {
	case query.Get("response_type") != "code":
		return nil, refuse("unsupported_response_type", "The response_type must be code.")
	case !client.Allows(GrantAuthorizationCode):
		return nil, refuse("unauthorized_client", "The client may not use the authorization code grant.")
	case query.Get("code_challenge_method") != "S256" || !isChallenge(query.Get("code_challenge")):
		return nil, refuse("invalid_request", "A code_challenge with the code_challenge_method S256 is required.")
	}
	scopes, ok := s.scopes(query.Get("scope"), client)
	if !ok {
		return nil, refuse("invalid_scope", "The client asked for a scope that it may not have.")
	}

	if !auth.Check(r.Context()) {
		return nil, auth.ErrUnauthenticated
	}
	r.Session().Put(pendingKey, pending{
		ClientID:  client.ID,
		Redirect:  redirect,
		Scopes:    scopes,
		State:     query.Get("state"),
		Challenge: query.Get("code_challenge"),
		UserID:    auth.ID(r.Context()),
		StartedAt: scope.Now(r.Context()).Unix(),
	})

	authorization := &Authorization{Client: client, Scopes: []Scope{}}
	for _, name := range strings.Fields(scopes) {
		authorization.Scopes = append(authorization.Scopes, Scope{Name: name, Description: s.Scopes[name]})
	}

	return authorization, nil
}

// Approve is the handler for the user saying yes on your consent page. It
// sends them back to the client's callback with an authorization code, which
// the client trades for tokens at [Server.Token] within ten minutes:
//
//	route.Post("/oauth/authorize", Server.Approve)
//
// Register it on a route of the web middleware group, whose CSRF protection
// keeps another site from approving for the user.
//
// The answer is for the request that [Server.Authorize] left in the session,
// and takes it out of the session. The session holds one request at a time,
// so a later call to [Server.Authorize] replaces an earlier one, and the
// answer goes to the latest. Approve fails with an HTTP 400 when
// there is none, when it has waited more than ten minutes, or when another
// user logged in since. A guest fails with [auth.ErrUnauthenticated].
func (s Server[U]) Approve(r *web.Request) *web.Response {
	asked, err := answered(r, "Approve")
	if err != nil {
		return web.Fail(err)
	}

	code := newSecret()
	stored := authCode{
		CodeHash:  hashOf(code),
		Family:    newFamily(),
		ClientID:  asked.ClientID,
		UserType:  model.MorphName[U](),
		UserID:    asked.UserID,
		Scopes:    asked.Scopes,
		Redirect:  asked.Redirect,
		Challenge: asked.Challenge,
		ExpiresAt: expiry(r.Context(), codeLifetime),
	}
	if err := model.Create(r.Context(), &stored); err != nil {
		return web.Fail(err)
	}

	return callback(asked.Redirect, url.Values{"code": {code}}, asked.State)
}

// Deny is the handler for the user saying no on your consent page. It sends
// them back to the client's callback with the error access_denied:
//
//	route.Delete("/oauth/authorize", Server.Deny)
//
// Like [Server.Approve], it answers the request that [Server.Authorize] left
// in the session, and fails with an HTTP 400 when there is none.
func (s Server[U]) Deny(r *web.Request) *web.Response {
	asked, err := answered(r, "Deny")
	if err != nil {
		return web.Fail(err)
	}

	return callback(asked.Redirect, url.Values{"error": {"access_denied"}, "error_description": {"The user denied the request."}}, asked.State)
}

// answered takes the question that waits for the logged-in user out of the
// session, so the session doesn't answer it a second time.
func answered(r *web.Request, operation string) (pending, error) {
	if err := requireSession(r, operation); err != nil {
		return pending{}, err
	}
	if !auth.Check(r.Context()) {
		return pending{}, auth.ErrUnauthenticated
	}

	asked, ok := r.Session().Value[pending](pendingKey)
	r.Session().Forget(pendingKey)
	waited := scope.Now(r.Context()).Sub(time.Unix(asked.StartedAt, 0))
	if !ok || waited >= codeLifetime || asked.UserID != auth.ID(r.Context()) {
		return pending{}, &web.Error{Status: http.StatusBadRequest, Message: "The authorization request has expired. Please start again from the application."}
	}

	return asked, nil
}

// refusal is a request that the client got wrong, which is told so at its
// callback.
type refusal struct {
	redirect, code, description, state string
}

func (e *refusal) Error() string {
	return "oauth: the authorization request was refused with " + e.code + ": " + e.description
}

func (e *refusal) StatusCode() int { return http.StatusBadRequest }

func (e *refusal) Respond(*web.Request) *web.Response {
	return callback(e.redirect, url.Values{"error": {e.code}, "error_description": {e.description}}, e.state)
}

// callback redirects to the client's callback with the parameters, and the
// state that the client sent.
func callback(redirect string, params url.Values, state string) *web.Response {
	target, err := url.Parse(redirect)
	if err != nil {
		return web.Fail(fmt.Errorf("oauth: the registered callback %q isn't a URL: %w", redirect, err))
	}
	if state != "" {
		params.Set("state", state)
	}
	query := target.Query()
	for name, values := range params {
		query[name] = values
	}
	target.RawQuery = query.Encode()

	return web.Redirect(target.String())
}

// isChallenge reports whether text has the form of an S256 code challenge:
// the 43 base64url characters of a SHA-256 hash.
func isChallenge(text string) bool {
	return len(text) == 43 && isUnreserved(text, "-_")
}

// isUnreserved reports whether text is ASCII letters, digits, and the extra
// characters.
func isUnreserved(text, extra string) bool {
	for _, c := range []byte(text) {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !letter && !strings.ContainsRune(extra, rune(c)) {
			return false
		}
	}

	return true
}

func requireSession(r *web.Request, operation string) error {
	if r.HasSession() {
		return nil
	}

	return fmt.Errorf("oauth: %s needs a session: use it on routes of the web middleware group, after StartSession", operation)
}
