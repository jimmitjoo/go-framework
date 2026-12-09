package notification

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"

	"go.laravel.com/broadcast"
)

const broadcastChannel = "broadcast"

// BroadcastEvent is the event name that subscribers hear a broadcast
// notification under. It is the name Laravel Echo's notification helpers
// listen for.
const BroadcastEvent = `Illuminate\Notifications\Events\BroadcastNotificationCreated`

// BroadcastNotifiable receives broadcast notifications on a WebSocket channel,
// usually a private one of its own:
//
//	func (u User) BroadcastChannel() broadcast.Channel {
//		return broadcast.Private(fmt.Sprintf("users.%d", u.ID))
//	}
//
// Returning the zero [broadcast.Channel] skips the broadcast channel for that
// recipient.
type BroadcastNotifiable interface {
	BroadcastChannel() broadcast.Channel
}

// BroadcastMessage is what the broadcast channel publishes to one notifiable,
// built from [Messages.Broadcast]. Subscribers receive Data's fields together
// with "id" and "type", which replace fields of Data with those names.
type BroadcastMessage struct {
	// ID is the notification's UUID, which is also its ID in a
	// [DatabaseMessage] built for the same notifiable.
	ID string `json:"id"`
	// Type names the notification, such as "InvoicePaid".
	Type string `json:"type"`
	// Data holds the encoded JSON object from [Messages.Broadcast].
	Data jsontext.Value `json:"data"`
}

// JSON decodes the message's data into a value of type T:
//
//	data, err := message.JSON[InvoicePaidData]()
func (m BroadcastMessage) JSON[T any]() (T, error) {
	return decode[T](m.Data)
}

// newBroadcastChannel returns the channel that publishes notifications
// through the broadcaster of the application that ctx carries. It publishes
// without the broadcaster's queue: [Notifier.Send] delivers at once, and
// [Notifier.Queue] has already queued the delivery.
func newBroadcastChannel() Channel {
	return NewChannel(broadcastChannel, BroadcastNotifiable.BroadcastChannel, func(ctx context.Context, channel broadcast.Channel, message BroadcastMessage) error {
		payload := map[string]jsontext.Value{}
		if err := json.Unmarshal(message.Data, &payload); err != nil {
			return fmt.Errorf("notification: the broadcast message's data: %w", err)
		}
		for field, value := range map[string]string{"id": message.ID, "type": message.Type} {
			encoded, err := json.Marshal(value)
			if err != nil {
				return err
			}
			payload[field] = encoded
		}

		return broadcast.SendNow(ctx, channel, BroadcastEvent, payload)
	})
}

// encodeData returns the JSON object that data, the value of a notification's
// Database or Broadcast field, encodes as.
func encodeData(channel string, data any) (jsontext.Value, error) {
	// Sorted keys keep a map's encoding the same on every run.
	encoded, err := json.Marshal(data, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("the %s message doesn't encode as JSON: %w", channel, err)
	}
	if len(encoded) == 0 || encoded[0] != '{' {
		return nil, fmt.Errorf("the %s message must encode as a JSON object, not %s", channel, encoded)
	}

	return encoded, nil
}
