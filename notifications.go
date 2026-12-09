package laravel

import (
	"context"

	"go.laravel.com/internal/scope"
	"go.laravel.com/notification"
	"go.laravel.com/queue"
)

// queueNotification dispatches a job that sends a message on the database
// channel, the broadcast channel, or a package channel, encrypted with the
// application key.
func (a *App) queueNotification(ctx context.Context, message notification.QueuedMessage) error {
	sealed, err := a.seal(message.Data)
	if err != nil {
		return err
	}

	return a.dispatchDelivery(ctx, message.Connection, message.Queue, message.Delay, deliverNotification{Channel: message.Channel, Message: sealed})
}

// deliverNotification is the job that sends one notifiable's message on the
// database channel, the broadcast channel, or a package channel. Channel
// names the channel in the clear, so a failed job shows where it was going,
// while the route and message stay encrypted.
type deliverNotification struct {
	Channel string `json:"channel"`
	Message string `json:"message"`
}

func (deliverNotification) JobName() string { return "laravel.notification.deliver" }

func (deliverNotification) JobOptions() queue.Options { return deliveryOptions }

func (j deliverNotification) Handle(ctx context.Context) error {
	data, err := openDelivery(ctx, j.Message)
	if err != nil {
		return err
	}
	notifier := scope.Get[interface{ Notifier() *notification.Notifier }](ctx, "laravel.deliverNotification").Notifier()

	return settle(notifier.Deliver(ctx, j.Channel, data))
}
