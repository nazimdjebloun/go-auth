package testutil

import (
	"context"
	"errors"
	"sync"

	"github.com/nazimdjebloun/go-auth/port"
)

// MockMailer records email sends and can override delivery behavior.
type MockMailer struct {
	// mu guards Calls: the bulk invite send fans out across a worker pool, so
	// Send is called concurrently.
	mu     sync.Mutex
	SendFn func(ctx context.Context, msg port.Message) error
	Calls  []port.Message
}

// ErrMessageWithoutData is returned for a message that does not carry the
// template data it was rendered from, so every test that sends mail also
// checks that go-auth hands mailers typed data.
var ErrMessageWithoutData = errors.New("testutil: go-auth sent a message without template data")

// Send records the message before calling SendFn, when set.
func (m *MockMailer) Send(ctx context.Context, msg port.Message) error {
	if msg.Data == nil {
		return ErrMessageWithoutData
	}
	m.mu.Lock()
	m.Calls = append(m.Calls, msg)
	m.mu.Unlock()
	if m.SendFn != nil {
		return m.SendFn(ctx, msg)
	}
	return nil
}

// SentCount returns how many sends were recorded, safe to call while workers
// are still running.
func (m *MockMailer) SentCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Calls)
}
