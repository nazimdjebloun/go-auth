package service

import (
	"context"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
)

func TestNextRecoveryPollBacksOffWhileIdle(t *testing.T) {
	const minimum, maximum = 250 * time.Millisecond, 5 * time.Second
	for _, test := range []struct {
		current time.Duration
		worked  bool
		want    time.Duration
	}{
		{minimum, false, 500 * time.Millisecond},
		{2 * time.Second, false, 4 * time.Second},
		{4 * time.Second, false, maximum},
		{maximum, false, maximum},
		{maximum, true, minimum},
		{0, false, minimum},
	} {
		if got := nextRecoveryPoll(test.current, minimum, maximum, test.worked); got != test.want {
			t.Errorf("nextRecoveryPoll(%v, worked=%v) = %v, want %v", test.current, test.worked, got, test.want)
		}
	}
}

// With polling effectively disabled, only the enqueue's wake-up can deliver.
// Requests queued before Start leave one pending wake-up, and the worker
// drains all of them from it.
func TestRecoveryWorkerWakesOnEnqueueAndDrainsQueue(t *testing.T) {
	f, password, _, mailer, worker := recoveryFixture(t)
	worker.pollMin, worker.pollMax = time.Hour, time.Hour
	ctx := context.Background()
	for _, email := range []string{"missing-1@example.com", "missing-2@example.com", "missing-3@example.com"} {
		if err := password.ForgotPassword(ctx, api.ForgotPasswordInput{Email: email}); err != nil {
			t.Fatal(err)
		}
	}
	worker.Start(ctx)
	t.Cleanup(worker.Stop)
	waitForRecoveryQueue(t, f, 0)

	if err := password.ForgotPassword(ctx, api.ForgotPasswordInput{Email: "password-transaction@example.com"}); err != nil {
		t.Fatal(err)
	}
	waitForRecoveryQueue(t, f, 0)
	if mailer.SentCount() != 1 {
		t.Fatalf("reset emails sent = %d, want 1 for the existing account", mailer.SentCount())
	}
}

func waitForRecoveryQueue(t *testing.T, f *passwordTransactionFixture, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var count int
		if err := f.db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM recovery_requests").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("recovery requests = %d, want %d: the worker was not woken", count, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
