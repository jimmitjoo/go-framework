package config

import "time"

// Auth holds the authentication configuration.
type Auth struct {
	// PasswordTimeout is how long a confirmed password lasts before
	// auth.RequirePassword asks for it again, read from AUTH_PASSWORD_TIMEOUT
	// in seconds. It defaults to three hours.
	PasswordTimeout time.Duration
}

func authFromEnv(env *Env) Auth {
	return Auth{PasswordTimeout: time.Duration(env.Value("AUTH_PASSWORD_TIMEOUT", 10800, parseSeconds)) * time.Second}
}
