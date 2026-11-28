package handler

import (
	"context"

	"github.com/nazimdjebloun/go-auth/internal/storage"
)

func (m *mockTokenRepo) ConsumeIfValidUnderCap(_ context.Context, input storage.ConsumeTokenInput, maxAttempts int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	token := m.tokens[input.ID]
	if token == nil || token.TokenHash != input.TokenHash ||
		token.UserID == nil || *token.UserID != input.UserID || token.Type != input.Type ||
		token.UsedAt != nil || !token.ExpiresAt.After(input.UsedAt) || token.Attempts >= maxAttempts {
		return false, nil
	}
	token.UsedAt = &input.UsedAt
	return true, nil
}
