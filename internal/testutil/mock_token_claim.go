package testutil

import (
	"context"

	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// ConsumeIfValidUnderCap mirrors the single guarded SQL update.
func (m *MockTokenRepo) ConsumeIfValidUnderCap(ctx context.Context, input storage.ConsumeTokenInput, maxAttempts int) (bool, error) {
	recordMockTx(ctx, m)
	m.mu.Lock()
	defer m.mu.Unlock()
	token := m.tokens[input.ID]
	if token == nil || token.TokenHash != input.TokenHash ||
		((token.UserID == nil && input.UserID != "") || (token.UserID != nil && *token.UserID != input.UserID)) || token.Type != input.Type ||
		token.UsedAt != nil || !token.ExpiresAt.After(input.UsedAt) || token.Attempts >= maxAttempts {
		return false, nil
	}
	token.UsedAt = &input.UsedAt
	return true, nil
}
