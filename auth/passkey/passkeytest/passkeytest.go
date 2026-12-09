// Package passkeytest provides a software authenticator that creates and uses
// passkeys in tests, in place of a browser and a fingerprint reader.
//
// An [Authenticator] answers the options that the passkey package returns the
// way navigator.credentials.create and navigator.credentials.get do in a
// browser, so a test can register a passkey and log in with it:
//
//	authenticator := passkeytest.New("http://localhost")
//
//	options := client.PostJSON("/settings/passkeys/options", nil).AssertOK().Body
//	credential, err := authenticator.Create([]byte(options))
//	if err != nil {
//		t.Fatal(err)
//	}
//	client.PostJSON("/settings/passkeys", map[string]any{
//		"name":       "MacBook",
//		"credential": jsontext.Value(credential),
//	}).AssertOK()
package passkeytest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
)

// Authenticator flag bits, from the WebAuthn specification's authenticator
// data.
const (
	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackedUp       = 0x10
	flagAttestedData   = 0x40
)

// Authenticator is a software passkey provider for one browser, such as a
// laptop's fingerprint reader or a password manager. The zero value is not
// usable: create one with [New].
type Authenticator struct {
	// Origin is the origin of the page the browser has open, such as
	// "https://example.com". The browser reports it with every passkey it
	// creates or uses, so an authenticator with another origin stands for a
	// phishing site.
	Origin string
	// SkipUserVerification leaves out the fingerprint, face, or PIN check, as
	// a security key without a PIN does.
	SkipUserVerification bool
	// Synced makes new passkeys behave like ones a password manager syncs
	// between devices: they report that they are backed up, and never count
	// their uses.
	Synced bool

	credentials []*credential
}

// credential is one passkey the authenticator holds.
type credential struct {
	id      []byte
	key     *ecdsa.PrivateKey
	rpID    string
	user    []byte
	counter uint32
	synced  bool
}

// New returns an [Authenticator] for a browser that has a page of origin
// open.
func New(origin string) *Authenticator {
	return &Authenticator{Origin: origin}
}

// Clone returns a copy of the [Authenticator] with the same passkeys, each
// with its own count of uses from here on, as when someone copies a security
// key.
// Using both copies makes their counts fall behind each other.
func (a *Authenticator) Clone() *Authenticator {
	clone := *a
	clone.credentials = nil
	for _, c := range a.credentials {
		copied := *c
		clone.credentials = append(clone.credentials, &copied)
	}

	return &clone
}

// creationOptions is what Create reads of the options for
// navigator.credentials.create.
type creationOptions struct {
	Challenge string `json:"challenge"`
	RP        struct {
		ID string `json:"id"`
	} `json:"rp"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	PubKeyCredParams   []parameter  `json:"pubKeyCredParams"`
	ExcludeCredentials []descriptor `json:"excludeCredentials"`
}

// parameter is a kind of key that the site accepts.
type parameter struct {
	Alg int `json:"alg"`
}

// requestOptions is what Get reads of the options for
// navigator.credentials.get.
type requestOptions struct {
	Challenge        string       `json:"challenge"`
	RPID             string       `json:"rpId"`
	AllowCredentials []descriptor `json:"allowCredentials"`
}

type descriptor struct {
	ID string `json:"id"`
}

// Create makes a new passkey for the registration options that
// [go.laravel.com/auth/passkey.RegistrationOptions] returned, and returns the
// JSON that a browser's navigator.credentials.create resolves to, for
// [go.laravel.com/auth/passkey.Register].
//
// Like a real authenticator, it returns an error when the options exclude a
// passkey it already holds, which is how a site keeps one device from
// registering twice.
func (a *Authenticator) Create(options []byte) ([]byte, error) {
	var opts creationOptions
	if err := json.Unmarshal(options, &opts); err != nil {
		return nil, fmt.Errorf("passkeytest: the registration options aren't the JSON that passkey.RegistrationOptions returns: %w", err)
	}
	rpID, err := a.relyingParty(opts.RP.ID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(opts.PubKeyCredParams, parameter{Alg: -7}) {
		return nil, errors.New("passkeytest: the registration options don't accept ES256 keys, the only kind this authenticator creates")
	}
	for _, excluded := range opts.ExcludeCredentials {
		if a.find(rpID, excluded.ID) != nil {
			return nil, errors.New("passkeytest: the authenticator already holds a passkey that the registration options exclude")
		}
	}
	user, err := base64.RawURLEncoding.DecodeString(opts.User.ID)
	if err != nil {
		return nil, fmt.Errorf("passkeytest: the registration options' user.id isn't base64url: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	created := &credential{id: make([]byte, 16), key: key, rpID: rpID, user: user, synced: a.Synced}
	rand.Read(created.id)
	// One passkey for each account: a new one replaces the old.
	a.credentials = slices.DeleteFunc(a.credentials, func(c *credential) bool {
		return c.rpID == rpID && bytes.Equal(c.user, user)
	})
	a.credentials = append(a.credentials, created)

	authData := a.authenticatorData(created, flagAttestedData)
	authData = append(authData, make([]byte, 16)...) // The AAGUID of an authenticator without a model.
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(created.id)))
	authData = append(authData, created.id...)
	authData = append(authData, coseKey(&key.PublicKey)...)

	// The attestation object is a CBOR map of fmt, attStmt, and authData,
	// with the "none" format: the authenticator doesn't say who made it.
	attestation := []byte{0xa3}
	attestation = append(attestation, cborText("fmt")...)
	attestation = append(attestation, cborText("none")...)
	attestation = append(attestation, cborText("attStmt")...)
	attestation = append(attestation, 0xa0)
	attestation = append(attestation, cborText("authData")...)
	attestation = append(attestation, cborBytes(authData)...)

	return json.Marshal(map[string]any{
		"id":                      encode(created.id),
		"rawId":                   encode(created.id),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    encode(a.clientData("webauthn.create", opts.Challenge)),
			"attestationObject": encode(attestation),
			"transports":        []string{"internal"},
		},
	})
}

// Get signs the login options that
// [go.laravel.com/auth/passkey.LoginOptions] returned with one of the
// authenticator's passkeys, and returns the JSON that a browser's
// navigator.credentials.get resolves to, for
// [go.laravel.com/auth/passkey.Login]. It uses the newest passkey that the
// options allow, and returns an error when it holds none for the site.
func (a *Authenticator) Get(options []byte) ([]byte, error) {
	var opts requestOptions
	if err := json.Unmarshal(options, &opts); err != nil {
		return nil, fmt.Errorf("passkeytest: the login options aren't the JSON that passkey.LoginOptions returns: %w", err)
	}
	rpID, err := a.relyingParty(opts.RPID)
	if err != nil {
		return nil, err
	}

	var used *credential
	for _, c := range slices.Backward(a.credentials) {
		allowed := len(opts.AllowCredentials) == 0 || slices.ContainsFunc(opts.AllowCredentials, func(d descriptor) bool { return d.ID == encode(c.id) })
		if c.rpID == rpID && allowed {
			used = c

			break
		}
	}
	if used == nil {
		return nil, fmt.Errorf("passkeytest: the authenticator holds no passkey for %s that the login options allow", rpID)
	}
	if !used.synced {
		used.counter++
	}

	authData := a.authenticatorData(used, 0)
	clientData := a.clientData("webauthn.get", opts.Challenge)
	hashed := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(slices.Clone(authData), hashed[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, used.key, digest[:])
	if err != nil {
		return nil, err
	}

	return json.Marshal(map[string]any{
		"id":                      encode(used.id),
		"rawId":                   encode(used.id),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    encode(clientData),
			"authenticatorData": encode(authData),
			"signature":         encode(signature),
			"userHandle":        encode(used.user),
		},
	})
}

// relyingParty returns the domain the passkey is for, which defaults to the
// page's own, and refuses one the page's origin doesn't belong to, as a
// browser does.
func (a *Authenticator) relyingParty(id string) (string, error) {
	origin, err := url.Parse(a.Origin)
	if err != nil || origin.Hostname() == "" {
		return "", fmt.Errorf("passkeytest: the authenticator's origin %q isn't a URL such as https://example.com", a.Origin)
	}
	host := origin.Hostname()
	if id == "" {
		return host, nil
	}
	if host != id && !(len(host) > len(id) && host[len(host)-len(id)-1:] == "."+id) {
		return "", fmt.Errorf("passkeytest: a page of %s can't use passkeys of %s", a.Origin, id)
	}

	return id, nil
}

func (a *Authenticator) find(rpID, id string) *credential {
	for _, c := range a.credentials {
		if c.rpID == rpID && encode(c.id) == id {
			return c
		}
	}

	return nil
}

// authenticatorData returns the hash of the site's domain, the flags, and the
// count of uses, which every response starts with.
func (a *Authenticator) authenticatorData(c *credential, flags byte) []byte {
	flags |= flagUserPresent
	if !a.SkipUserVerification {
		flags |= flagUserVerified
	}
	if c.synced {
		flags |= flagBackupEligible | flagBackedUp
	}
	hashed := sha256.Sum256([]byte(c.rpID))

	return binary.BigEndian.AppendUint32(append(hashed[:], flags), c.counter)
}

// clientData returns the browser's own account of the ceremony: its kind,
// the site's challenge, and the origin of the page.
func (a *Authenticator) clientData(kind, challenge string) []byte {
	data, _ := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{kind, challenge, a.Origin, false})

	return data
}

// coseKey encodes an ES256 public key as a COSE_Key, in CBOR.
func coseKey(key *ecdsa.PublicKey) []byte {
	point, _ := key.Bytes() // 0x04, then X and Y of 32 bytes each.
	encoded := []byte{
		0xa5,       // A map of five pairs.
		0x01, 0x02, // kty: EC2
		0x03, 0x26, // alg: ES256 (-7)
		0x20, 0x01, // crv: P-256
		0x21, // x
	}
	encoded = append(encoded, cborBytes(point[1:33])...)
	encoded = append(encoded, 0x22) // y

	return append(encoded, cborBytes(point[33:])...)
}

func cborText(text string) []byte {
	return append([]byte{0x60 | byte(len(text))}, text...)
}

func cborBytes(data []byte) []byte {
	switch {
	case len(data) < 24:
		return append([]byte{0x40 | byte(len(data))}, data...)
	case len(data) < 256:
		return append([]byte{0x58, byte(len(data))}, data...)
	}

	return append(binary.BigEndian.AppendUint16([]byte{0x59}, uint16(len(data))), data...)
}

func encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}
