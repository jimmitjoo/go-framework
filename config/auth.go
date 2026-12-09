package config

import (
	"strings"
	"time"
)

// Auth holds the authentication configuration.
type Auth struct {
	// PasswordTimeout is how long a confirmed password lasts before
	// auth.RequirePassword asks for it again, read from AUTH_PASSWORD_TIMEOUT
	// in seconds. It defaults to three hours.
	PasswordTimeout time.Duration
	// Passkeys names the site that users' passkeys belong to. See [Passkeys].
	Passkeys Passkeys
}

// Passkeys holds the WebAuthn relying party that the passkey package registers
// and checks passkeys for. Both fields are empty unless set, and then follow
// APP_URL.
type Passkeys struct {
	// RelyingParty is the domain that passkeys are bound to, read from
	// PASSKEY_RELYING_PARTY, such as "example.com". A passkey works on this
	// domain and its subdomains, and stops working when the value changes.
	// Empty means the host of APP_URL.
	RelyingParty string
	// Origins lists the origins whose pages may register and use passkeys,
	// read from the comma-separated PASSKEY_ORIGINS, such as
	// "https://example.com,https://app.example.com". Empty means the origin
	// of APP_URL.
	Origins []string
}

func authFromEnv(env *Env) Auth {
	origins := env.List("PASSKEY_ORIGINS")
	for i, origin := range origins {
		origins[i] = strings.TrimRight(origin, "/")
	}

	return Auth{
		PasswordTimeout: time.Duration(env.Value("AUTH_PASSWORD_TIMEOUT", 10800, parseSeconds)) * time.Second,
		Passkeys:        Passkeys{RelyingParty: env.String("PASSKEY_RELYING_PARTY", ""), Origins: origins},
	}
}
