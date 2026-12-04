package goauthtest

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/port"
)

// MailWait is how long Mailbox.Last waits for a message that has not arrived
// yet. Some mail, such as a password reset, is sent in the background.
const MailWait = 5 * time.Second

// Mailbox is a port.Mailer that keeps every message. Pass it with
// goauth.WithMailer; New does so for you. Each message carries its template
// data, so a test reads a code or link from fields rather than from HTML:
//
//	code := mail.Last(t, "ana@example.com").Data.(port.VerificationData).Code
type Mailbox struct {
	mu       sync.Mutex
	messages []port.Message
	arrived  chan struct{}
}

// NewMailbox returns an empty Mailbox.
func NewMailbox() *Mailbox {
	return &Mailbox{arrived: make(chan struct{})}
}

// Send keeps msg.
func (m *Mailbox) Send(_ context.Context, msg port.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = append(m.messages, msg)
	close(m.arrived)
	m.arrived = make(chan struct{})
	return nil
}

// Messages returns every message so far, oldest first.
func (m *Mailbox) Messages() []port.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]port.Message(nil), m.messages...)
}

// To returns the messages sent to address so far, oldest first. Addresses
// compare without regard to case.
func (m *Mailbox) To(address string) []port.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.to(address)
}

func (m *Mailbox) to(address string) []port.Message {
	var found []port.Message
	for _, msg := range m.messages {
		if strings.EqualFold(msg.To, address) {
			found = append(found, msg)
		}
	}
	return found
}

// Last returns the newest message sent to address. When there is none yet,
// it waits up to MailWait for one, then fails the test.
func (m *Mailbox) Last(t testing.TB, address string) port.Message {
	t.Helper()
	deadline := time.NewTimer(MailWait)
	defer deadline.Stop()
	for {
		m.mu.Lock()
		found, arrived := m.to(address), m.arrived
		m.mu.Unlock()
		if len(found) > 0 {
			return found[len(found)-1]
		}
		select {
		case <-arrived:
		case <-deadline.C:
			t.Fatalf("goauthtest.Mailbox: no message to %s within %s", address, MailWait)
		}
	}
}

// Reset forgets every message.
func (m *Mailbox) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = nil
}
