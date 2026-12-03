package goauth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/port"
)

// gateMailer records every message. Once armed, Send blocks without honoring
// its context until release is closed, like a mail client stuck on a network
// call.
type gateMailer struct {
	mu       sync.Mutex
	armed    bool
	subjects []string
	entered  chan struct{}
	release  chan struct{}
	once     sync.Once
}

func newGateMailer() *gateMailer {
	return &gateMailer{entered: make(chan struct{}), release: make(chan struct{})}
}

func (m *gateMailer) Send(_ context.Context, msg port.Message) error {
	subject := msg.Subject
	m.mu.Lock()
	m.subjects = append(m.subjects, subject)
	armed := m.armed
	m.mu.Unlock()
	if armed {
		m.once.Do(func() { close(m.entered) })
		<-m.release
	}
	return nil
}

func (m *gateMailer) arm() {
	m.mu.Lock()
	m.armed = true
	m.mu.Unlock()
}

func (m *gateMailer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.subjects)
}

func registerLifecycleUser(t *testing.T, a *Auth) string {
	t.Helper()
	const email = "lifecycle@example.com"
	if _, err := a.Register(context.Background(), api.RegisterInput{Email: email, Name: "Lifecycle", Password: "Passw0rd!"}); err != nil {
		t.Fatal(err)
	}
	return email
}

func TestNewStopsWithTheCallersContext(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := openTestAuth(canceled, t, minimalOpts(WithMailer(noopMailer{}))...); !errors.Is(err, context.Canceled) {
		t.Fatalf("New with a canceled context: err = %v, want context.Canceled", err)
	}

	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	_, err := openTestAuth(expired, t, minimalOpts(WithMailer(noopMailer{}))...)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("New with an expired context: err = %v, want context.DeadlineExceeded", err)
	}
	// The caller's own deadline is not blamed on WithStartupTimeout.
	if strings.Contains(err.Error(), "startup exceeded") {
		t.Fatalf("caller deadline reported as the startup timeout: %v", err)
	}
}

// Workers belong to the Auth, not to New's context: canceling that context
// after New returns leaves background delivery running.
func TestBackgroundWorkersOutliveTheStartupContext(t *testing.T) {
	mailer := newGateMailer()
	ctx, cancel := context.WithCancel(context.Background())
	a, err := openTestAuth(ctx, t, minimalOpts(WithMailer(mailer))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAuth(t, a) })
	cancel()

	email := registerLifecycleUser(t, a)
	before := mailer.count()
	if err := a.Services().Password.ForgotPassword(context.Background(), api.ForgotPasswordInput{Email: email}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for mailer.count() == before {
		if time.Now().After(deadline) {
			t.Fatal("the recovery worker sent no reset email after the startup context was canceled")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestShutdownIsIdempotentAndCloseSharesItsResult(t *testing.T) {
	a, err := openTestAuth(t.Context(), t, minimalOpts(WithMailer(noopMailer{}))...)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Shutdown(t.Context()); err != nil {
		t.Fatalf("first Shutdown: %v", err)
	}
	if err := a.Shutdown(t.Context()); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("Close after Shutdown: %v", err)
	}
}

// A worker stuck in a call that ignores cancellation cannot hold Shutdown past
// the caller's deadline, and the returned error names it.
func TestShutdownReturnsAtTheDeadlineAndNamesTheStuckWorker(t *testing.T) {
	mailer := newGateMailer()
	a, err := openTestAuth(t.Context(), t, minimalOpts(WithMailer(mailer))...)
	if err != nil {
		t.Fatal(err)
	}
	defer close(mailer.release)

	email := registerLifecycleUser(t, a)
	mailer.arm()
	if err := a.Services().Password.ForgotPassword(context.Background(), api.ForgotPasswordInput{Email: email}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-mailer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the recovery worker never started delivering")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	err = a.Shutdown(ctx)
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("Shutdown took %s, past its 200ms deadline", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "recovery worker") {
		t.Fatalf("Shutdown err = %v, want a deadline error naming the recovery worker", err)
	}
	if again := a.Close(); again == nil || again.Error() != err.Error() {
		t.Fatalf("Close after Shutdown = %v, want the first result %v", again, err)
	}
}
