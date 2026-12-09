package notification

import (
	"fmt"
	"strings"

	"go.laravel.com/mail"
)

// Recorder captures notifications in place of real delivery channels during
// tests, such as notificationtest.Fake. Even with a recorder installed,
// [Notifier] still builds, renders, and validates every message, and encodes
// every queued message, so template, validation, and encoding errors fail
// during tests. Notifications queued inside a database
// transaction reach the recorder after the transaction commits.
type Recorder interface {
	// Record stores one recipient's prepared notification. Implementations
	// must be safe for concurrent calls.
	Record(sent Sent)
}

// Sent records a notification prepared for a single recipient, along with the
// messages built for each channel.
type Sent struct {
	// Notification is the notification value that was sent, such as
	// InvoicePaid.
	Notification any
	// Notifiable is the recipient that received the notification.
	Notifiable any
	// Mail is the rendered email, or nil if no email was sent to this
	// recipient.
	Mail *mail.Email
	// Database is the message stored for this recipient, or nil if nothing
	// was stored.
	Database *DatabaseMessage
	// Broadcast is the message broadcast to this recipient, or nil if nothing
	// was broadcast.
	Broadcast *BroadcastMessage
	// Messages holds the package-channel messages sent to this recipient, in
	// order.
	Messages []any
	// Queued reports whether the notification was enqueued with
	// [Notifier.Queue] rather than delivered immediately with [Notifier.Send].
	Queued bool

	deliveries []delivery
}

// To reports whether notifiable matches the recipient of s by comparing its
// routes across every channel used by the notification.
func (s Sent) To(notifiable any) bool {
	for _, delivery := range s.deliveries {
		route, ok := delivery.channel.route(notifiable)
		if !ok || route != delivery.route {
			return false
		}
	}

	return len(s.deliveries) > 0
}

// String returns a human-readable summary of the notification and its channel
// destinations for test failure output.
func (s Sent) String() string {
	var channels []string
	for _, delivery := range s.deliveries {
		if email, ok := delivery.message.(*mail.Email); ok {
			channels = append(channels, fmt.Sprintf("mail to %s: %q", delivery.route, email.Subject))
			continue
		}
		channels = append(channels, fmt.Sprintf("%s to %v: %+v", delivery.channel.name, delivery.route, delivery.message))
	}

	queued := ""
	if s.Queued {
		queued = " (queued)"
	}

	return fmt.Sprintf("%T%s by %s", s.Notification, queued, strings.Join(channels, " and "))
}
