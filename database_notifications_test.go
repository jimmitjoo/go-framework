package laravel_test

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"uuid"

	"go.laravel.com/broadcast"
	"go.laravel.com/broadcasttest"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/notification"
	"go.laravel.com/notificationtest"
)

// subscriber is a row of apptest_users that keeps its notifications in the
// database and hears them on a private channel.
type subscriber struct {
	ID    int64
	Email string
}

func (subscriber) TableName() string { return "apptest_users" }

func (s subscriber) BroadcastChannel() broadcast.Channel {
	return broadcast.Private(fmt.Sprintf("users.%d", s.ID))
}

type settlement struct {
	InvoiceID int64 `json:"invoice_id"`
	Amount    int   `json:"amount"`
}

// invoiceSettled is stored and broadcast.
type invoiceSettled struct{ Invoice int64 }

func (n invoiceSettled) Messages(*subscriber) (notification.Messages, error) {
	data := settlement{InvoiceID: n.Invoice, Amount: 4200}

	return notification.Messages{Database: data, Broadcast: data}, nil
}

// trialEnding is only stored, under a type name of its own.
type trialEnding struct{ Days int }

func (trialEnding) NotificationType() string { return "trial.ending" }

func (n trialEnding) Messages(*subscriber) (notification.Messages, error) {
	return notification.Messages{Database: map[string]int{"days": n.Days}}, nil
}

// storedNotificationClient returns an application on cfg's database with an
// empty notifications table and its two subscribers.
func storedNotificationClient(t *testing.T, cfg *config.Config, conn *db.DB) (*laraveltest.Client, []subscriber) {
	t.Helper()
	if err := conn.Schema().DropIfExists(t.Context(), "notifications"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Schema().DropIfExists(t.Context(), "notifications") })
	client := laraveltest.New(t, queueOptions(cfg))
	if err := notification.CreateTable(client.Context()); err != nil {
		t.Fatal(err)
	}
	subscribers, err := model.Query[subscriber]().OrderBy("id").Get(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(subscribers) != 2 {
		t.Fatalf("there are %d subscribers, want 2", len(subscribers))
	}

	return client, subscribers
}

func TestSendStoresADatabaseNotificationForEachNotifiable(t *testing.T) {
	eachDatabase(t, func(t *testing.T, cfg *config.Config, conn *db.DB) {
		client, subscribers := storedNotificationClient(t, cfg, conn)
		taylor, abigail := &subscribers[0], &subscribers[1]
		ctx := client.Context()

		client.FreezeSecond()
		if err := notification.Send(ctx, invoiceSettled{Invoice: 7}, taylor, abigail); err != nil {
			t.Fatal(err)
		}
		client.Travel(time.Minute)
		if err := notification.Send(ctx, trialEnding{Days: 3}, taylor); err != nil {
			t.Fatal(err)
		}

		client.AssertDatabaseCount("notifications", 3)
		client.AssertDatabaseHas("notifications", db.Values{
			"type":            "invoiceSettled",
			"notifiable_type": model.MorphName[subscriber](),
			"notifiable_id":   abigail.ID,
			"read_at":         nil,
		})

		stored, err := notification.For(taylor).Latest("created_at").Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(stored) != 2 || stored[0].Type != "trial.ending" || stored[1].Type != "invoiceSettled" {
			t.Fatalf("Taylor's notifications are %+v, want the trial's and then the invoice's", stored)
		}
		paid := stored[1]
		if len(paid.ID) != 36 || paid.Read() || paid.ReadAt != nil {
			t.Errorf("the stored notification is %+v, want an unread one with a UUID", paid)
		}
		if got := stored[0].CreatedAt.Sub(paid.CreatedAt); got != time.Minute {
			t.Errorf("the notifications were created %s apart, want 1m", got)
		}
		data, err := paid.JSON[settlement]()
		if err != nil || data != (settlement{InvoiceID: 7, Amount: 4200}) {
			t.Errorf("the stored data is %+v, %v", data, err)
		}
		if about, err := notification.For(taylor).WhereEq("data->invoice_id", 7).Count(ctx); err != nil || about != 1 {
			t.Errorf("Taylor has %d notifications about invoice 7, %v, want 1", about, err)
		}
	})
}

func TestStoredNotificationsAreMarkedReadAndDeleted(t *testing.T) {
	eachDatabase(t, func(t *testing.T, cfg *config.Config, conn *db.DB) {
		client, subscribers := storedNotificationClient(t, cfg, conn)
		taylor, abigail := &subscribers[0], &subscribers[1]
		ctx := client.Context()
		for invoice := range int64(3) {
			client.Travel(time.Minute)
			if err := notification.Send(ctx, invoiceSettled{Invoice: invoice}, taylor, abigail); err != nil {
				t.Fatal(err)
			}
		}
		unread := func(of *subscriber) int {
			t.Helper()
			count, err := notification.For(of).Scope(notification.Unread).Count(ctx)
			if err != nil {
				t.Fatal(err)
			}

			return count
		}

		newest, err := notification.For(taylor).Latest("created_at").First(ctx)
		if err != nil {
			t.Fatal(err)
		}
		client.FreezeSecond()
		if err := notification.MarkAsRead(ctx, &newest); err != nil {
			t.Fatal(err)
		}
		if !newest.Read() || !newest.ReadAt.Equal(client.Now()) {
			t.Errorf("the notification was read at %v, want now", newest.ReadAt)
		}
		if got := unread(taylor); got != 2 {
			t.Errorf("Taylor has %d unread notifications, want 2", got)
		}
		read, err := notification.For(taylor).Scope(notification.Read).Get(ctx)
		if err != nil || len(read) != 1 || read[0].ID != newest.ID {
			t.Errorf("Taylor's read notifications are %+v, %v", read, err)
		}

		if err := notification.MarkAsUnread(ctx, &newest); err != nil {
			t.Fatal(err)
		}
		if newest.Read() || unread(taylor) != 3 {
			t.Errorf("the notification is still read after MarkAsUnread")
		}

		marked, err := notification.MarkAllAsRead(ctx, taylor)
		if err != nil || marked != 3 {
			t.Fatalf("MarkAllAsRead marked %d, %v, want 3", marked, err)
		}
		if unread(taylor) != 0 || unread(abigail) != 3 {
			t.Errorf("Taylor has %d unread and Abigail %d, want 0 and 3", unread(taylor), unread(abigail))
		}

		if _, err := notification.For(taylor).Find(ctx, newest.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := notification.For(abigail).Find(ctx, newest.ID); !db.IsNotFound(err) {
			t.Errorf("Abigail found Taylor's notification: %v", err)
		}

		if err := model.Delete(ctx, &newest); err != nil {
			t.Fatal(err)
		}
		if deleted, err := notification.For(taylor).Delete(ctx); err != nil || deleted != 2 {
			t.Errorf("deleting Taylor's notifications removed %d, %v, want 2", deleted, err)
		}
		client.AssertDatabaseCount("notifications", 3)
	})
}

func TestAQueuedDatabaseNotificationIsStoredOnceByTheWorker(t *testing.T) {
	eachDatabase(t, func(t *testing.T, cfg *config.Config, conn *db.DB) {
		useQueueTables(t, cfg, conn)
		client, subscribers := storedNotificationClient(t, cfg, conn)
		ctx := client.Context()

		if err := notification.Queue(ctx, trialEnding{Days: 3}, &subscribers[0]); err != nil {
			t.Fatal(err)
		}
		client.AssertDatabaseCount("notifications", 0)

		type jobRow struct {
			Queue       string
			Payload     string
			AvailableAt time.Time
			CreatedAt   time.Time
		}
		jobs, err := db.Table("apptest_jobs").On(conn).Get[jobRow](ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(jobs) != 1 || !strings.Contains(jobs[0].Payload, `"channel":"database"`) || strings.Contains(jobs[0].Payload, "days") {
			t.Fatalf("the queued jobs are %+v, want one encrypted job for the database channel", jobs)
		}
		// A job that runs twice, as a retried one does, stores one row.
		err = db.Table("apptest_jobs").On(conn).Insert(ctx, db.Values{
			"queue": jobs[0].Queue, "payload": jobs[0].Payload, "attempts": 0, "available_at": jobs[0].AvailableAt, "created_at": jobs[0].CreatedAt,
		})
		if err != nil {
			t.Fatal(err)
		}

		client.Command("queue:work --stop-when-empty").AssertSuccessful()
		client.AssertDatabaseCount("apptest_jobs", 0)
		client.AssertDatabaseCount("apptest_failed_jobs", 0)
		client.AssertDatabaseCount("notifications", 1)
		client.AssertDatabaseHas("notifications", db.Values{"type": "trial.ending", "notifiable_id": subscribers[0].ID})
	})
}

func TestANotificationBroadcastsOnTheNotifiablesChannel(t *testing.T) {
	eachDatabase(t, func(t *testing.T, cfg *config.Config, conn *db.DB) {
		useQueueTables(t, cfg, conn)
		client, subscribers := storedNotificationClient(t, cfg, conn)
		broadcasts := broadcasttest.New(client)
		ctx := client.Context()

		if err := notification.Send(ctx, invoiceSettled{Invoice: 7}, &subscribers[0]); err != nil {
			t.Fatal(err)
		}
		if err := notification.Queue(ctx, invoiceSettled{Invoice: 8}, &subscribers[1]); err != nil {
			t.Fatal(err)
		}
		sent := broadcasts.Named(notification.BroadcastEvent)
		if len(sent) != 1 {
			t.Fatalf("Send broadcast %d notifications before the worker ran, want 1", len(sent))
		}
		stored, err := notification.For(&subscribers[0]).Sole(ctx)
		if err != nil {
			t.Fatal(err)
		}
		type payload struct {
			settlement
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		got, err := sent[0].JSON[payload]()
		want := payload{settlement: settlement{InvoiceID: 7, Amount: 4200}, ID: stored.ID, Type: "invoiceSettled"}
		if err != nil || got != want {
			t.Errorf("the broadcast's payload is %+v, %v, want %+v", got, err, want)
		}
		if len(sent[0].Channels) != 1 || sent[0].Channels[0].String() != "private-users.1" || sent[0].Queued {
			t.Errorf("the broadcast went to %v (queued: %t), want private-users.1 at once", sent[0].Channels, sent[0].Queued)
		}

		client.AssertDatabaseCount("apptest_jobs", 2)
		client.Command("queue:work --stop-when-empty").AssertSuccessful()
		client.AssertDatabaseCount("apptest_failed_jobs", 0)
		sent = broadcasts.Named(notification.BroadcastEvent)
		if len(sent) != 2 || sent[1].Channels[0].String() != "private-users.2" || sent[1].Payload()["invoice_id"] != float64(8) {
			t.Errorf("the worker's broadcasts are %+v, want Abigail's", sent)
		}
		client.AssertDatabaseCount("notifications", 2)
	})
}

func TestTheNotificationFakeRecordsDatabaseAndBroadcastMessages(t *testing.T) {
	eachDatabase(t, func(t *testing.T, cfg *config.Config, conn *db.DB) {
		client, subscribers := storedNotificationClient(t, cfg, conn)
		broadcasts := broadcasttest.New(client)
		fake := notificationtest.New(client)
		ctx := client.Context()

		if err := notification.Send(ctx, invoiceSettled{Invoice: 7}, &subscribers[0]); err != nil {
			t.Fatal(err)
		}
		if err := notification.Queue(ctx, trialEnding{Days: 3}, &subscribers[1]); err != nil {
			t.Fatal(err)
		}

		client.AssertDatabaseCount("notifications", 0)
		broadcasts.AssertNothingBroadcasted()
		fake.AssertSentTo(&subscriber{ID: subscribers[0].ID}, func(sent notificationtest.Sent[invoiceSettled]) bool {
			if sent.Database == nil || sent.Broadcast == nil {
				return false
			}
			stored, storedErr := sent.Database.JSON[settlement]()
			pushed, pushedErr := sent.Broadcast.JSON[settlement]()

			return storedErr == nil && pushedErr == nil && stored.InvoiceID == 7 && pushed == stored &&
				sent.Database.Type == "invoiceSettled" && sent.Database.ID != "" && sent.Database.ID == sent.Broadcast.ID
		})
		fake.AssertNotSentTo[invoiceSettled](&subscribers[1])
		fake.AssertSentTo(&subscribers[1], func(sent notificationtest.Sent[trialEnding]) bool {
			return sent.Queued && sent.Broadcast == nil && sent.Database != nil && sent.Database.Type == "trial.ending"
		})
	})
}

// workspace is a model with a UUID key.
type workspace struct {
	ID   uuid.UUID
	Name string
}

type workspaceArchived struct{}

func (workspaceArchived) Messages(*workspace) (notification.Messages, error) {
	return notification.Messages{Database: map[string]bool{"archived": true}}, nil
}

func TestDatabaseNotificationsBelongToModelsWithUUIDKeys(t *testing.T) {
	eachDatabase(t, func(t *testing.T, cfg *config.Config, conn *db.DB) {
		if err := conn.Schema().DropIfExists(t.Context(), "notifications"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Schema().DropIfExists(t.Context(), "notifications") })
		err := conn.Schema().Create(t.Context(), "notifications", func(table *db.Blueprint) {
			table.UUID("id").Primary()
			table.String("type")
			table.UUIDMorphs("notifiable")
			table.JSON("data")
			table.Timestamp("read_at").Nullable()
			table.Timestamps()
		})
		if err != nil {
			t.Fatal(err)
		}
		client := laraveltest.New(t, queueOptions(cfg))
		ctx := client.Context()
		laravel, forge := &workspace{ID: uuid.NewV7(), Name: "Laravel"}, &workspace{ID: uuid.NewV7(), Name: "Forge"}

		if err := notification.Send(ctx, workspaceArchived{}, laravel, forge); err != nil {
			t.Fatal(err)
		}
		stored, err := notification.For(forge).Sole(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stored.NotifiableID != forge.ID.String() || stored.NotifiableType != "workspace" || stored.Type != "workspaceArchived" {
			t.Errorf("Forge's notification is %+v", stored)
		}
		if marked, err := notification.MarkAllAsRead(ctx, forge); err != nil || marked != 1 {
			t.Errorf("MarkAllAsRead marked %d, %v, want 1", marked, err)
		}
	})
}

// guest is no model, so it has nowhere to keep notifications.
type guest struct{ Name string }

type welcome struct{ Data any }

func (n welcome) Messages(guest) (notification.Messages, error) {
	return notification.Messages{Database: n.Data}, nil
}

type listed struct{}

func (listed) Messages(*subscriber) (notification.Messages, error) {
	return notification.Messages{Broadcast: []string{"not", "an", "object"}}, nil
}

func TestDatabaseAndBroadcastMessagesAreCheckedBeforeAnythingIsSent(t *testing.T) {
	client := laraveltest.New(t, queueOptions(laraveltest.Config()))
	ctx := client.Context()

	func() {
		defer func() {
			if got := fmt.Sprint(recover()); !strings.Contains(got, "guest") || !strings.Contains(got, "model") {
				t.Errorf("storing a notification for a guest panicked with %q, want the reason", got)
			}
		}()
		_ = notification.Send(ctx, welcome{Data: map[string]string{"hello": "there"}}, guest{Name: "Taylor"})
	}()

	err := notification.Send(ctx, listed{}, &subscriber{ID: 1})
	if err == nil || !strings.Contains(err.Error(), "JSON object") {
		t.Errorf("a broadcast message that's a list returned %v, want an error that asks for a JSON object", err)
	}
}
