// Package passkey lets users log in with passkeys: keys that live in their
// phone, laptop, password manager, or security key, and that a fingerprint,
// face, or PIN unlocks. It implements the server side of WebAuthn on top of
// the auth package.
//
// A logged-in user adds a passkey in two steps. [RegistrationOptions] returns
// the options for the browser's navigator.credentials.create, and [Register]
// checks what the browser answered and stores the passkey:
//
//	options, err := passkey.RegistrationOptions(r, passkey.Account{Name: user.Email})
//	// ...
//	created, err := passkey.Register(r, form.Name, form.Credential)
//
// A guest logs in the same way: [LoginOptions] returns the options for
// navigator.credentials.get, and [Login] checks the answer and logs in the
// user the passkey belongs to:
//
//	options, err := passkey.LoginOptions(r)
//	// ...
//	err := passkey.Login[models.User](r, form.Credential, form.Remember)
//
// [All], [Rename], and [Delete] manage the logged-in user's passkeys, which
// the [Passkey] model stores in the table that [CreateTable] creates. The
// passkeytest package answers the options in tests.
//
// Passkeys are bound to the site in APP_URL, unless PASSKEY_RELYING_PARTY and
// PASSKEY_ORIGINS name another. The protocol itself is checked by
// github.com/go-webauthn/webauthn.
package passkey

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json" // The WebAuthn library's types are written for encoding/json, not v2.
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/internal/authguard"
	"go.laravel.com/internal/scope"
	"go.laravel.com/model"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

const (
	// registrationKey and loginKey are the session keys of a ceremony that
	// waits for the browser's answer.
	registrationKey = "passkey.registration"
	loginKey        = "passkey.login"
	// ceremonyLifetime is how long a ceremony waits.
	ceremonyLifetime = 5 * time.Minute
	defaultName      = "Passkey"

	unverified = "The passkey could not be verified."
	expired    = "The passkey request has expired. Please try again."
)

// Passkey is a passkey that a user registered, stored in the passkeys table.
// Its JSON form holds what a settings page lists: the ID, the name, and when
// the passkey was created, last updated, and last used.
//
// Query it like any model, such as to remove the passkeys of a deleted user:
//
//	_, err := model.Query[passkey.Passkey]().
//		Where("user_type", "=", model.MorphName[models.User]()).
//		Where("user_id", "=", user.AuthIdentifier()).
//		Delete(ctx)
type Passkey struct {
	// ID is the passkey's key in the passkeys table, which [Rename] and
	// [Delete] take.
	ID int64 `json:"id"`
	// UserType is the morph name of the type of the user the passkey belongs
	// to, as [model.MorphName] returns it.
	UserType string `json:"-"`
	// UserID is the [auth.Authenticatable] identifier of the user the passkey
	// belongs to.
	UserID string `json:"-"`
	// Name is what the user calls the passkey, such as "MacBook".
	Name string `json:"name"`
	// CredentialHash is the SHA-256 hash, in hex, of the ID that the user's
	// authenticator gave the passkey, which a login finds the passkey by. The
	// ID itself is part of Credential.
	CredentialHash string `json:"-"`
	// UserHandle identifies the user to their authenticators, in base64url.
	// It is random, and the same for all passkeys of one user.
	UserHandle string `json:"-"`
	// Credential is the public key and the other values that later logins
	// are checked against, including the count of uses, as JSON.
	Credential string `json:"-"`
	// LastUsedAt is when the passkey last logged its user in.
	LastUsedAt *time.Time `json:"last_used_at"`
	// CreatedAt is when the user registered the passkey.
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt is when the passkey was last saved: when it was registered,
	// renamed, or last logged its user in.
	UpdatedAt time.Time `json:"updated_at"`
}

// TableName returns "passkeys".
func (Passkey) TableName() string { return "passkeys" }

// Account is how a user's authenticator lists the account that a new passkey
// belongs to.
type Account struct {
	// Name tells the user's accounts on your site apart, and is usually
	// their email address or username.
	Name string
	// DisplayName is the user's own name, such as "Taylor Otwell". Empty
	// means the same as Name.
	DisplayName string
}

// RegistrationOptions starts adding a passkey to the authenticated user. It
// returns the options to pass to the browser's navigator.credentials.create,
// as the JSON that PublicKeyCredential.parseCreationOptionsFromJSON reads:
//
//	options, err := passkey.RegistrationOptions(r, passkey.Account{Name: user.Email, DisplayName: user.Name})
//	if err != nil {
//		return web.Fail(err)
//	}
//
//	return web.JSON(options)
//
// The options hold a random challenge, which the session keeps for five
// minutes until [Register] receives the browser's answer. They ask for a
// passkey that the authenticator can find without a username and that
// verifies the user with a fingerprint, face, or PIN, and they list the
// user's existing passkeys, so one device doesn't register twice.
//
// The user must have confirmed their password recently, as with
// [auth.RequirePassword] and within AUTH_PASSWORD_TIMEOUT. Otherwise
// RegistrationOptions returns [auth.ErrPasswordConfirmationRequired]. It
// returns [auth.ErrUnauthenticated] for a guest, an error on routes without a
// session, and panics if r has no authentication guard.
func RegistrationOptions(r *web.Request, account Account) (jsontext.Value, error) {
	owner, err := confirmedOwner(r, "RegistrationOptions")
	if err != nil {
		return nil, err
	}
	relyingParty, err := relyingPartyOf(r.Context())
	if err != nil {
		return nil, err
	}
	existing, err := owner.passkeys().Get(r.Context())
	if err != nil {
		return nil, err
	}
	user, err := newUser(existing, account)
	if err != nil {
		return nil, err
	}

	creation, data, err := relyingParty.BeginRegistration(user, webauthn.WithExclusions(webauthn.Credentials(user.credentials).CredentialDescriptors()))
	if err != nil {
		return nil, fmt.Errorf("passkey: the registration options couldn't be created: %w", err)
	}
	if err := remember(r, registrationKey, owner, data); err != nil {
		return nil, err
	}

	return json.Marshal(creation.Response)
}

// Register finishes adding a passkey to the authenticated user. credential is
// the JSON of what navigator.credentials.create resolved to, as the browser's
// PublicKeyCredential.toJSON returns it, and name is what the user calls the
// passkey ("Passkey" when empty):
//
//	created, err := passkey.Register(r, form.Name, form.Credential)
//	if err != nil {
//		return web.Fail(err)
//	}
//
// Register checks the answer against the challenge of [RegistrationOptions],
// the site's origin, and that the authenticator verified the user, and then
// stores the passkey. An answer that doesn't pass returns a [*web.InputError]
// with "The passkey could not be verified." on the credential field. When the
// session holds no started registration for this user, or it started more
// than five minutes ago, the message is "The passkey request has expired.
// Please try again." An answer takes the started registration out of the
// session, whether it passes or not.
//
// Like [RegistrationOptions], Register needs a recently confirmed password,
// and returns [auth.ErrPasswordConfirmationRequired] without one.
func Register(r *web.Request, name string, credential []byte) (*Passkey, error) {
	owner, err := confirmedOwner(r, "Register")
	if err != nil {
		return nil, err
	}
	relyingParty, err := relyingPartyOf(r.Context())
	if err != nil {
		return nil, err
	}
	started, data, ok := recall(r, registrationKey)
	if !ok || started.UserType != owner.userType || started.UserID != owner.id {
		return nil, invalid(expired)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credential)
	if err != nil {
		return nil, refuse(r, "registration", err)
	}

	existing, err := owner.passkeys().Get(r.Context())
	if err != nil {
		return nil, err
	}
	user, err := newUser(existing, Account{})
	if err != nil {
		return nil, err
	}
	// The handle that the options named is the one the authenticator stored.
	user.handle = data.UserID
	created, err := relyingParty.CreateCredential(user, data, parsed)
	if err != nil {
		return nil, refuse(r, "registration", err)
	}

	id := hashOf(created.ID)
	taken, err := model.Query[Passkey]().Where("credential_hash", "=", id).Exists(r.Context())
	switch {
	case err != nil:
		return nil, err
	case taken:
		return nil, refuse(r, "registration", errors.New("the credential ID is already registered"))
	}
	record, err := json.Marshal(created)
	if err != nil {
		return nil, fmt.Errorf("passkey: the new credential doesn't encode as JSON: %w", err)
	}
	stored := Passkey{
		UserType:       owner.userType,
		UserID:         owner.id,
		Name:           named(name),
		CredentialHash: id,
		UserHandle:     encode(user.handle),
		Credential:     string(record),
	}
	if err := model.Create(r.Context(), &stored); err != nil {
		return nil, err
	}

	return &stored, nil
}

// LoginOptions starts a login with a passkey. It returns the options to pass
// to the browser's navigator.credentials.get, as the JSON that
// PublicKeyCredential.parseRequestOptionsFromJSON reads:
//
//	options, err := passkey.LoginOptions(r)
//	if err != nil {
//		return web.Fail(err)
//	}
//
//	return web.JSON(options)
//
// The options name no user: the browser offers the passkeys it holds for the
// site, and the one the user picks says who they are. The session keeps the
// options' random challenge for five minutes, until [Login] receives the
// browser's answer. LoginOptions returns an error on routes without a
// session.
func LoginOptions(r *web.Request) (jsontext.Value, error) {
	if err := requireSession(r, "LoginOptions"); err != nil {
		return nil, err
	}
	relyingParty, err := relyingPartyOf(r.Context())
	if err != nil {
		return nil, err
	}

	assertion, data, err := relyingParty.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("passkey: the login options couldn't be created: %w", err)
	}
	if err := remember(r, loginKey, owner{}, data); err != nil {
		return nil, err
	}

	return json.Marshal(assertion.Response)
}

// Login finishes a login with a passkey: it checks the browser's answer and
// logs in the user the passkey belongs to, like [auth.Login], remembering
// them when remember is true. credential is the JSON of what
// navigator.credentials.get resolved to, as PublicKeyCredential.toJSON
// returns it:
//
//	if err := passkey.Login[models.User](r, form.Credential, form.Remember); err != nil {
//		return web.Fail(err)
//	}
//
//	return auth.RedirectIntendedRoute("dashboard")
//
// Login checks the passkey's signature over the challenge of [LoginOptions]
// and the site's origin, and that the authenticator verified the user with a
// fingerprint, face, or PIN. Since that makes a passkey two factors in one,
// Login asks for no password and no two-factor code. The user is found with
// the application's [auth.Users], so a user it leaves out can't log in.
//
// An answer that doesn't pass, for whatever reason, returns a
// [*web.InputError] with "The passkey could not be verified." on the
// credential field. When the session holds no started login, or it started
// more than five minutes ago, the message is "The passkey request has
// expired. Please try again." An answer takes the started login out of the
// session, whether it passes or not. The session is the only record of the
// challenge, so a copy of the session from before the answer still holds it.
//
// A security key counts its uses. When a passkey reports a count that isn't
// higher than the last one seen, a copy of it may be in use, and Login
// refuses it. Passkeys that sync between devices don't count, and are not
// affected. Logins with one passkey run one at a time under a lock in the
// application's cache, so the count is only compared reliably when every
// server shares that cache.
//
// Login returns an error on routes without [auth.Session], and panics if r
// has no authentication guard for type U.
func Login[U auth.Authenticatable](r *web.Request, credential []byte, remember bool) error {
	if err := requireSession(r, "Login"); err != nil {
		return err
	}
	relyingParty, err := relyingPartyOf(r.Context())
	if err != nil {
		return err
	}
	_, data, ok := recall(r, loginKey)
	if !ok {
		return invalid(expired)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return refuse(r, "login", err)
	}

	// One login at a time for each passkey, so two of them can't both read
	// the same count of uses.
	lock := cache.Lock("passkey:"+hashOf(parsed.RawID), 30*time.Second)

	return lock.BlockRun(r.Context(), 10*time.Second, func(ctx context.Context) error {
		var (
			stored  Passkey
			account *U
			failure error
		)
		find := func(rawID, handle []byte) (webauthn.User, error) {
			found, err := model.Query[Passkey]().
				Where("credential_hash", "=", hashOf(rawID)).
				Where("user_type", "=", morphName(reflect.TypeFor[U]())).
				First(ctx)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				return nil, errors.New("no passkey has this credential ID")
			case err != nil:
				failure = err

				return nil, err
			}
			stored = found
			if account, failure = usersOf[U](ctx).Find(ctx, stored.UserID); failure != nil {
				return nil, failure
			}
			if account == nil {
				return nil, errors.New("the passkey's user can't log in")
			}
			user, err := newUser([]Passkey{stored}, Account{})
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(user.handle, handle) {
				return nil, errors.New("the passkey names another user handle")
			}

			return user, nil
		}

		_, used, err := relyingParty.ValidatePasskeyLogin(find, data, parsed)
		switch {
		case failure != nil:
			// The database failed, not the passkey.
			return failure
		case err != nil:
			return refuse(r, "login", err)
		case used.Authenticator.CloneWarning:
			return refuse(r, "login", errors.New("the passkey's count of uses didn't go up, so a copy of it may be in use"))
		}

		record, err := json.Marshal(used)
		if err != nil {
			return fmt.Errorf("passkey: the used credential doesn't encode as JSON: %w", err)
		}
		if err := model.Update(ctx, &stored, db.Values{"credential": string(record), "last_used_at": scope.Now(ctx)}); err != nil {
			return err
		}

		return auth.Login(r, account, remember)
	})
}

// All returns the authenticated user's passkeys, oldest first, such as for a
// settings page. It needs no session. It returns [auth.ErrUnauthenticated]
// for a guest, and panics if r has no authentication guard.
func All(r *web.Request) ([]Passkey, error) {
	owner, err := ownerOf(r)
	if err != nil {
		return nil, err
	}

	return owner.passkeys().Get(r.Context())
}

// Rename changes what the authenticated user calls their passkey with the
// given ID, as a route parameter holds it. It returns a [*db.NotFoundError],
// an HTTP 404, when the user has no such passkey, and
// [auth.ErrUnauthenticated] for a guest. It needs no session and no confirmed
// password, and panics if r has no authentication guard.
func Rename(r *web.Request, id, name string) error {
	owner, err := ownerOf(r)
	if err != nil {
		return err
	}
	stored, err := owner.passkeys().Find(r.Context(), id)
	if err != nil {
		return err
	}

	return model.Update(r.Context(), &stored, db.Values{"name": named(name)})
}

// Delete removes the authenticated user's passkey with the given ID, as a
// route parameter holds it, so it no longer logs them in. It returns a
// [*db.NotFoundError], an HTTP 404, when the user has no such passkey.
//
// Like [RegistrationOptions], Delete needs a recently confirmed password, and
// returns [auth.ErrPasswordConfirmationRequired] without one.
//
// The user's device keeps offering the passkey until they remove it there
// too.
func Delete(r *web.Request, id string) error {
	owner, err := confirmedOwner(r, "Delete")
	if err != nil {
		return err
	}
	stored, err := owner.passkeys().Find(r.Context(), id)
	if err != nil {
		return err
	}

	return model.Delete(r.Context(), &stored)
}

// owner is the logged-in user, as passkeys name them.
type owner struct {
	userType, id string
}

// passkeys returns a query for the owner's passkeys, oldest first.
func (o owner) passkeys() *model.Builder[Passkey] {
	return model.Query[Passkey]().Where("user_type", "=", o.userType).Where("user_id", "=", o.id).OrderBy("id")
}

func ownerOf(r *web.Request) (owner, error) {
	if !auth.Check(r.Context()) {
		return owner{}, auth.ErrUnauthenticated
	}
	user := reflect.TypeOf(authguard.Find(r.Context()).User())
	for user.Kind() == reflect.Pointer {
		user = user.Elem()
	}

	return owner{userType: morphName(user), id: auth.ID(r.Context())}, nil
}

// confirmedOwner returns the logged-in user once they confirmed their
// password recently, for changes that decide who can log in.
func confirmedOwner(r *web.Request, operation string) (owner, error) {
	owner, err := ownerOf(r)
	if err != nil {
		return owner, err
	}
	if err := requireSession(r, operation); err != nil {
		return owner, err
	}
	if !auth.PasswordConfirmed(r) {
		return owner, auth.ErrPasswordConfirmationRequired
	}

	return owner, nil
}

func requireSession(r *web.Request, operation string) error {
	if r.HasSession() {
		return nil
	}

	return fmt.Errorf("passkey: %s needs a session: use it on routes of the web middleware group, after StartSession", operation)
}

// morphName returns the name that polymorphic columns store for a model
// type, like model.MorphName.
func morphName(t reflect.Type) string {
	if named, ok := reflect.New(t).Interface().(interface{ MorphName() string }); ok {
		return named.MorphName()
	}

	return db.ColumnName(t.Name())
}

// usersOf returns the application's Users for U, or else ModelUsers, like
// auth.Session does.
func usersOf[U auth.Authenticatable](ctx context.Context) auth.Users[U] {
	if app, ok := scope.Find[interface {
		Users(user reflect.Type) (any, bool)
	}](ctx); ok {
		if users, ok := app.Users(reflect.TypeFor[U]()); ok {
			return users.(auth.Users[U])
		}
	}

	return auth.ModelUsers[U]{}
}

// user is one user and their passkeys, as the WebAuthn library reads them.
type user struct {
	handle      []byte
	account     Account
	credentials []webauthn.Credential
}

// newUser returns the user that the passkeys belong to. A user without
// passkeys gets a new random handle.
func newUser(passkeys []Passkey, account Account) (*user, error) {
	u := &user{account: account}
	for _, stored := range passkeys {
		var credential webauthn.Credential
		if err := json.Unmarshal([]byte(stored.Credential), &credential); err != nil {
			return nil, fmt.Errorf("passkey: the stored credential of passkey %d isn't the JSON that Register wrote: %w", stored.ID, err)
		}
		u.credentials = append(u.credentials, credential)
		if u.handle == nil {
			handle, err := base64.RawURLEncoding.DecodeString(stored.UserHandle)
			if err != nil {
				return nil, fmt.Errorf("passkey: the stored user handle of passkey %d isn't base64url: %w", stored.ID, err)
			}
			u.handle = handle
		}
	}
	if u.handle == nil {
		u.handle = make([]byte, 32)
		rand.Read(u.handle)
	}

	return u, nil
}

func (u *user) WebAuthnID() []byte                         { return u.handle }
func (u *user) WebAuthnName() string                       { return u.account.Name }
func (u *user) WebAuthnDisplayName() string                { return cmp.Or(u.account.DisplayName, u.account.Name) }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// ceremony is what the session keeps of a registration or login that waits
// for the browser's answer.
type ceremony struct {
	UserType string `json:"user_type,omitempty"`
	UserID   string `json:"user_id,omitempty"`
	// Data is the WebAuthn library's own record, with the challenge, as
	// JSON.
	Data      string `json:"data"`
	StartedAt int64  `json:"started_at"`
}

func remember(r *web.Request, key string, o owner, data *webauthn.SessionData) error {
	encoded, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("passkey: the started ceremony doesn't encode as JSON: %w", err)
	}
	r.Session().Put(key, ceremony{UserType: o.userType, UserID: o.id, Data: string(encoded), StartedAt: scope.Now(r.Context()).Unix()})

	return nil
}

// recall takes the started ceremony out of the session, so it gets one
// answer, and reports whether there was one that hasn't waited too long.
func recall(r *web.Request, key string) (ceremony, webauthn.SessionData, bool) {
	var data webauthn.SessionData
	started, ok := r.Session().Value[ceremony](key)
	r.Session().Forget(key)
	if !ok || scope.Now(r.Context()).Sub(time.Unix(started.StartedAt, 0)) >= ceremonyLifetime {
		return ceremony{}, data, false
	}
	if err := json.Unmarshal([]byte(started.Data), &data); err != nil {
		return ceremony{}, data, false
	}

	return started, data, true
}

// relyingPartyOf returns the site that passkeys belong to: the one that
// PASSKEY_RELYING_PARTY and PASSKEY_ORIGINS name, or else the one in APP_URL.
func relyingPartyOf(ctx context.Context) (*webauthn.WebAuthn, error) {
	app, ok := scope.Find[interface{ Config() *config.Config }](ctx)
	if !ok {
		return nil, errors.New("passkey: ctx has no application to read APP_URL from: pass the request, or its context")
	}
	cfg := app.Config()

	id, origins := cfg.Auth.Passkeys.RelyingParty, cfg.Auth.Passkeys.Origins
	if id == "" || len(origins) == 0 {
		site, err := url.Parse(cfg.App.URL)
		if err != nil || site.Hostname() == "" {
			return nil, fmt.Errorf("passkey: APP_URL is %q, which has no host to bind passkeys to: set it to your site's URL, or set PASSKEY_RELYING_PARTY and PASSKEY_ORIGINS", cfg.App.URL)
		}
		id = cmp.Or(id, site.Hostname())
		if len(origins) == 0 {
			origins = []string{site.Scheme + "://" + site.Host}
		}
	}

	required := protocol.VerificationRequired
	relyingParty, err := webauthn.New(&webauthn.Config{
		RPID:                  id,
		RPDisplayName:         cmp.Or(cfg.App.Name, id),
		RPOrigins:             origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyRequired(),
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   required,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: the relying party %q with the origins %s isn't valid (APP_URL, PASSKEY_RELYING_PARTY, PASSKEY_ORIGINS): %w", id, strings.Join(origins, ", "), err)
	}

	return relyingParty, nil
}

// refuse returns the error for an answer that didn't pass, and logs why,
// since the user is told the same thing whatever the reason.
func refuse(r *web.Request, ceremony string, reason error) error {
	attrs := []any{"reason", reason.Error()}
	if detailed, ok := errors.AsType[*protocol.Error](reason); ok && detailed.DevInfo != "" {
		attrs = append(attrs, "info", detailed.DevInfo)
	}
	slog.InfoContext(r.Context(), "passkey: a "+ceremony+" was refused", attrs...)

	return invalid(unverified)
}

func invalid(message string) error {
	return &web.InputError{Fields: validation.Errors{{Field: "credential", Messages: []string{message}}}}
}

// named returns the name to store for a passkey.
func named(name string) string {
	return cmp.Or(strings.TrimSpace(name), defaultName)
}

// hashOf returns the SHA-256 hash of a credential ID, in hex.
func hashOf(id []byte) string {
	hashed := sha256.Sum256(id)

	return hex.EncodeToString(hashed[:])
}

func encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}
