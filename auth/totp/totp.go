// Package totp generates and verifies time-based one-time passwords (RFC
// 6238), the six-digit codes that authenticator apps such as Google
// Authenticator, 1Password, and Authy show.
//
// The auth package builds two-factor authentication on it, so most
// applications never call it directly. Use it in tests to compute the code a
// user's app would show:
//
//	code, err := totp.Code(secret, client.Now())
//
// The package-level functions use the settings every authenticator app
// supports: six digits of HMAC-SHA-1 that change every thirty seconds. Set
// other values on [Params] for clients you know accept them.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Algorithm is the hash function a code's HMAC uses.
type Algorithm int

const (
	// SHA1 is the default, and the only algorithm every authenticator app
	// supports.
	SHA1 Algorithm = iota
	// SHA256 is HMAC-SHA-256.
	SHA256
	// SHA512 is HMAC-SHA-512.
	SHA512
)

// String returns the algorithm's name as an otpauth URL spells it, such as
// SHA1.
func (a Algorithm) String() string {
	switch a {
	case SHA256:
		return "SHA256"
	case SHA512:
		return "SHA512"
	}

	return "SHA1"
}

func (a Algorithm) hash() func() hash.Hash {
	switch a {
	case SHA256:
		return sha256.New
	case SHA512:
		return sha512.New
	}

	return sha1.New
}

// Params are the settings a secret's codes are computed with. The zero value
// is what authenticator apps assume: six digits of [SHA1] every thirty
// seconds.
type Params struct {
	// Algorithm is the HMAC's hash function. It defaults to [SHA1].
	Algorithm Algorithm
	// Digits is the length of a code, from 6 to 8. Zero defaults to 6. Any
	// other value panics when the Params are used.
	Digits int
	// Period is how long one code lasts. Zero defaults to thirty seconds. A
	// period under a second panics when the Params are used.
	Period time.Duration
}

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random 160-bit secret as 32 base32 characters, the form
// authenticator apps read from a QR code or let users type.
func NewSecret() string {
	var secret [20]byte
	_, _ = rand.Read(secret[:])

	return encoding.EncodeToString(secret[:])
}

// Code returns the code for secret at time at with the default [Params].
func Code(secret string, at time.Time) (string, error) {
	return Params{}.Code(secret, at)
}

// Verify checks code against secret at time at with the default [Params]. See
// [Params.Verify].
func Verify(secret, code string, at time.Time, skew int) (step int64, ok bool) {
	return Params{}.Verify(secret, code, at, skew)
}

// URL returns the otpauth URL for secret with the default [Params]. See
// [Params.URL].
func URL(issuer, account, secret string) string {
	return Params{}.URL(issuer, account, secret)
}

// Code returns the code for the base32 secret at time at, zero-padded to
// [Params.Digits]. It returns an error when secret is empty or isn't base32,
// and panics if [Params.Digits] or [Params.Period] is out of range.
func (p Params) Code(secret string, at time.Time) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}

	return p.code(key, p.step(at)), nil
}

// Verify reports whether code is the code for secret at time at, or at one of
// the skew time steps before or after it, which allows for clocks that
// disagree and for the time it takes to type a code. A skew of 1 accepts the
// previous, current, and next code.
//
// On a match, step is the time step the code belongs to. A code can be
// replayed for as long as its step is accepted, so remember the step and
// refuse a code whose step was already used. Spaces in code are ignored.
// Verify returns false for a secret that is empty or isn't base32, and
// panics if [Params.Digits] or [Params.Period] is out of range.
func (p Params) Verify(secret, code string, at time.Time, skew int) (step int64, ok bool) {
	key, err := decodeSecret(secret)
	if err != nil {
		return 0, false
	}
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != p.digits() {
		return 0, false
	}

	// Every candidate is compared, so timing doesn't tell which step came
	// close.
	current := p.step(at)
	for candidate := current - int64(skew); candidate <= current+int64(skew); candidate++ {
		if subtle.ConstantTimeCompare([]byte(p.code(key, candidate)), []byte(code)) == 1 {
			step, ok = candidate, true
		}
	}

	return step, ok
}

// URL returns the otpauth:// URL that an authenticator app reads from a QR
// code to add the account: issuer is the application's name, account
// identifies the user in the app (such as their email address), and secret is
// the base32 secret. Colons are removed from issuer and account because the
// label separates them with one.
//
// The URL contains the secret, so show it only to the user it belongs to and
// keep it out of logs. URL panics if [Params.Digits] or [Params.Period] is
// out of range.
func (p Params) URL(issuer, account, secret string) string {
	issuer, account = strings.ReplaceAll(issuer, ":", ""), strings.ReplaceAll(account, ":", "")
	query := url.Values{
		"secret":    {secret},
		"issuer":    {issuer},
		"algorithm": {p.Algorithm.String()},
		"digits":    {strconv.Itoa(p.digits())},
		"period":    {strconv.FormatInt(int64(p.period()/time.Second), 10)},
	}
	link := url.URL{
		Scheme: "otpauth",
		Host:   "totp",
		Path:   "/" + issuer + ":" + account,
		// Some apps read a plus sign literally instead of as a space.
		RawQuery: strings.ReplaceAll(query.Encode(), "+", "%20"),
	}

	return link.String()
}

func (p Params) digits() int {
	if p.Digits == 0 {
		return 6
	}
	if p.Digits < 6 || p.Digits > 8 {
		panic(fmt.Sprintf("totp: Digits is %d, but a code has 6 to 8 digits", p.Digits))
	}

	return p.Digits
}

func (p Params) period() time.Duration {
	if p.Period == 0 {
		return 30 * time.Second
	}
	if p.Period < time.Second {
		panic(fmt.Sprintf("totp: Period is %s, but a code lasts at least a second", p.Period))
	}

	return p.Period
}

// step returns the number of periods between the Unix epoch and at.
func (p Params) step(at time.Time) int64 {
	return at.Unix() / int64(p.period()/time.Second)
}

// code computes the HOTP value (RFC 4226) of the time step.
func (p Params) code(key []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(p.Algorithm.hash(), key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	digits := p.digits()
	modulo := uint32(1)
	for range digits {
		modulo *= 10
	}

	return fmt.Sprintf("%0*d", digits, value%modulo)
}

func decodeSecret(secret string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""), "="))
	if cleaned == "" {
		return nil, errors.New("totp: the secret is empty")
	}
	key, err := encoding.DecodeString(cleaned)
	if err != nil {
		return nil, errors.New("totp: the secret isn't base32")
	}

	return key, nil
}
