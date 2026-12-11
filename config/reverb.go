package config

import (
	"errors"
	"time"
)

// Reverb holds the settings for the Reverb server that the reverb:start
// command runs: the address it listens on and the applications it serves.
//
// [FromEnv] reads one application from the same REVERB_APP_ID,
// REVERB_APP_KEY, and REVERB_APP_SECRET variables that the reverb broadcast
// connection publishes with, so the two agree without more configuration.
// The server listens on REVERB_SERVER_HOST and REVERB_SERVER_PORT, which are
// separate from REVERB_HOST and REVERB_PORT, the address the application and
// browsers connect to.
type Reverb struct {
	// Host is the address the server listens on, read from
	// REVERB_SERVER_HOST. It defaults to 0.0.0.0.
	Host string
	// Port is the TCP port the server listens on, read from
	// REVERB_SERVER_PORT. It defaults to 8080.
	Port int
	// Path prefixes every route, such as /reverb, read from
	// REVERB_SERVER_PATH. The default is no prefix.
	Path string
	// MaxRequestSize limits the body of each HTTP API request in bytes, read
	// from REVERB_MAX_REQUEST_SIZE. A larger request fails with a 413
	// response. It defaults to 10,000.
	MaxRequestSize int64
	// TLSCertificate names the PEM file holding the certificate to serve
	// wss:// and https:// with, followed by any intermediate certificates,
	// read from REVERB_SERVER_TLS_CERT. When empty, the server speaks plain
	// ws:// and http://. A relative path resolves against [App.BasePath].
	TLSCertificate string
	// TLSKey names the PEM file holding the certificate's private key, read
	// from REVERB_SERVER_TLS_KEY. When empty, the server reads the key from
	// [Reverb.TLSCertificate]'s file.
	TLSKey string
	// Apps lists the applications the server accepts connections and events
	// for. [FromEnv] reads one application when REVERB_APP_ID is set, and
	// none otherwise.
	Apps []ReverbApp
}

// ReverbApp holds one application's credentials and the limits on its
// connections.
type ReverbApp struct {
	// ID is the ID the application publishes events with, read from
	// REVERB_APP_ID.
	ID string
	// Key is the key browsers connect with, read from REVERB_APP_KEY.
	Key string
	// Secret signs published events and channel authorizations, read from
	// REVERB_APP_SECRET. Keep this value on the server.
	Secret string
	// AllowedOrigins lists the hosts browsers may connect from, read from the
	// comma-separated REVERB_APP_ALLOWED_ORIGINS. The server matches each
	// against the host of a connection's Origin header. A * matches any part
	// of a host, as in *.example.com, and a lone *, the default, allows every
	// origin.
	AllowedOrigins []string
	// PingInterval is how long a connection may stay silent before the
	// server pings it, read from REVERB_APP_PING_INTERVAL in seconds. The
	// server closes a connection that stays silent for as long again. It
	// defaults to 60 seconds.
	PingInterval time.Duration
	// ActivityTimeout is how long browsers wait without hearing from the
	// server before they ping it, read from REVERB_APP_ACTIVITY_TIMEOUT in
	// seconds. It defaults to 30 seconds.
	ActivityTimeout time.Duration
	// MaxMessageSize limits each message a browser sends in bytes, read from
	// REVERB_APP_MAX_MESSAGE_SIZE. It defaults to 10,000.
	MaxMessageSize int
	// MaxConnections limits how many connections the application may hold
	// open at once, read from REVERB_APP_MAX_CONNECTIONS. Zero, the default,
	// sets no limit.
	MaxConnections int
	// MaxChannelsPerConnection limits how many channels one connection may
	// subscribe to, read from REVERB_APP_MAX_CHANNELS_PER_CONNECTION. It
	// defaults to 1,000.
	MaxChannelsPerConnection int
	// ClientEvents decides which browsers may send client events, such as
	// whispers, read from REVERB_APP_ACCEPT_CLIENT_EVENTS_FROM: all,
	// members, or none.
	ClientEvents ClientEvents
	// RateLimit limits how many messages each connection may send. Nil, the
	// default, sets no limit. [FromEnv] sets it when
	// REVERB_APP_RATE_LIMITING_ENABLED is true.
	RateLimit *ReverbRateLimit
}

// NewReverbApp returns an application with the given credentials and the
// default limits:
//
//	app := config.NewReverbApp("my-app", "my-key", "my-secret")
//	app.ClientEvents = config.ClientEventsFromNone
func NewReverbApp(id, key, secret string) ReverbApp {
	return ReverbApp{
		ID:                       id,
		Key:                      key,
		Secret:                   secret,
		AllowedOrigins:           []string{"*"},
		PingInterval:             60 * time.Second,
		ActivityTimeout:          30 * time.Second,
		MaxMessageSize:           10_000,
		MaxChannelsPerConnection: 1000,
	}
}

// ClientEvents decides which browsers may send client events, the client-
// events that Echo's whisper sends to the other subscribers of a channel.
type ClientEvents int

const (
	// ClientEventsFromMembers accepts client events from connections
	// subscribed to the channel, and adds the sender's presence user_id to
	// each event.
	ClientEventsFromMembers ClientEvents = iota
	// ClientEventsFromAll accepts client events from any connection, even
	// one that isn't subscribed to the channel.
	ClientEventsFromAll
	// ClientEventsFromNone accepts no client events, and answers each one
	// with an error.
	ClientEventsFromNone
)

// ReverbRateLimit holds how many messages a connection may send in each
// window.
type ReverbRateLimit struct {
	// MaxAttempts is how many messages a connection may send in one window,
	// read from REVERB_APP_RATE_LIMIT_MAX_ATTEMPTS. It defaults to 60.
	MaxAttempts int
	// Decay is how long each window lasts from its first message, read from
	// REVERB_APP_RATE_LIMIT_DECAY_SECONDS. It defaults to 60 seconds.
	Decay time.Duration
	// Terminate closes a connection that goes over the limit, instead of
	// answering each extra message with an error, read from
	// REVERB_APP_RATE_LIMIT_TERMINATE.
	Terminate bool
}

func reverbFromEnv(env *Env) Reverb {
	reverb := Reverb{
		Host:           env.String("REVERB_SERVER_HOST", "0.0.0.0"),
		Port:           env.Value("REVERB_SERVER_PORT", 8080, parsePort),
		Path:           env.String("REVERB_SERVER_PATH", ""),
		MaxRequestSize: int64(env.Value("REVERB_MAX_REQUEST_SIZE", 10_000, parseCount)),
		TLSCertificate: env.String("REVERB_SERVER_TLS_CERT", ""),
		TLSKey:         env.String("REVERB_SERVER_TLS_KEY", ""),
	}
	if _, ok := env.Lookup("REVERB_APP_ID"); ok {
		reverb.Apps = []ReverbApp{reverbAppFromEnv(env)}
	}

	return reverb
}

func reverbAppFromEnv(env *Env) ReverbApp {
	app := NewReverbApp(env.String("REVERB_APP_ID", ""), env.String("REVERB_APP_KEY", ""), env.String("REVERB_APP_SECRET", ""))
	seconds := func(name string, fallback time.Duration) time.Duration {
		return time.Duration(env.Value(name, int(fallback/time.Second), parseSeconds)) * time.Second
	}

	if origins := env.List("REVERB_APP_ALLOWED_ORIGINS"); len(origins) > 0 {
		app.AllowedOrigins = origins
	}
	app.PingInterval = seconds("REVERB_APP_PING_INTERVAL", app.PingInterval)
	app.ActivityTimeout = seconds("REVERB_APP_ACTIVITY_TIMEOUT", app.ActivityTimeout)
	app.MaxMessageSize = env.Value("REVERB_APP_MAX_MESSAGE_SIZE", app.MaxMessageSize, parseCount)
	app.MaxConnections = env.Value("REVERB_APP_MAX_CONNECTIONS", 0, parseCount)
	app.MaxChannelsPerConnection = env.Value("REVERB_APP_MAX_CHANNELS_PER_CONNECTION", app.MaxChannelsPerConnection, parseCount)
	app.ClientEvents = env.Value("REVERB_APP_ACCEPT_CLIENT_EVENTS_FROM", ClientEventsFromMembers, parseClientEvents)
	if env.Bool("REVERB_APP_RATE_LIMITING_ENABLED", false) {
		app.RateLimit = &ReverbRateLimit{
			MaxAttempts: env.Value("REVERB_APP_RATE_LIMIT_MAX_ATTEMPTS", 60, parseCount),
			Decay:       seconds("REVERB_APP_RATE_LIMIT_DECAY_SECONDS", 60*time.Second),
			Terminate:   env.Bool("REVERB_APP_RATE_LIMIT_TERMINATE", false),
		}
	}

	return app
}

func parseClientEvents(value string) (ClientEvents, error) {
	switch value {
	case "all":
		return ClientEventsFromAll, nil
	case "members":
		return ClientEventsFromMembers, nil
	case "none":
		return ClientEventsFromNone, nil
	}

	return 0, errors.New("isn't all, members, or none")
}
