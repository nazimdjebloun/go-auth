package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

func registerForRefresh(t *testing.T, th *testHarness) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(`{"email":"race@example.com","password":"Passw0rd!","name":"Race"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.Register(w, req)
	for _, c := range w.Result().Cookies() {
		if c.Name == "goauth_refresh" {
			return c.Value
		}
	}
	t.Fatal("no refresh cookie received")
	return ""
}

func refreshWith(th *testHarness, token string) *http.Response {
	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.AddCookie(secureRequestCookie("goauth_refresh", token))
	w := httptest.NewRecorder()
	th.handler.RefreshToken(w, req)
	return w.Result()
}

func TestRefreshLostRaceAnswersWithSessionAndKeepsCookies(t *testing.T) {
	th := newTestHarness()
	token := registerForRefresh(t, th)
	winner := refreshWith(th, token)
	if winner.StatusCode != http.StatusOK || len(winner.Cookies()) != 2 {
		t.Fatalf("winner: %d cookies=%v", winner.StatusCode, winner.Cookies())
	}
	var won map[string]any
	if err := json.NewDecoder(winner.Body).Decode(&won); err != nil {
		t.Fatal(err)
	}

	// The same token again, inside the grace window: a concurrent refresh.
	loser := refreshWith(th, token)
	if loser.StatusCode != http.StatusOK {
		t.Fatalf("lost race: %d", loser.StatusCode)
	}
	if got := loser.Cookies(); len(got) != 0 {
		t.Fatalf("lost race wrote cookies %v; it must leave the winner's in place", got)
	}
	var lost map[string]any
	if err := json.NewDecoder(loser.Body).Decode(&lost); err != nil {
		t.Fatal(err)
	}
	wonSession, _ := won["session"].(map[string]any)
	lostSession, _ := lost["session"].(map[string]any)
	if lost["step"] != "authenticated" || wonSession["id"] == nil || lostSession["id"] != wonSession["id"] {
		t.Fatalf("lost race answered %v, want the winner's session %v", lost, won)
	}
}

type failingRefreshRepo struct {
	*mockSessionRepo
}

func (failingRefreshRepo) UpdateRefreshToken(context.Context, storage.UpdateRefreshInput) (*domain.Session, error) {
	return nil, errors.New("database unavailable")
}

func TestRefreshBackendFailureKeepsCookies(t *testing.T) {
	repo := failingRefreshRepo{newMockSessionRepo()}
	h := New(Deps{Session: service.NewSessionService(&inlineTxManager{}, repo, &mockTokenGen{}, service.DefaultSessionConfig())})
	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.AddCookie(secureRequestCookie("goauth_refresh", "valid-looking-refresh-token"))
	w := httptest.NewRecorder()
	h.RefreshToken(w, req)
	res := w.Result()
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status=%d, want 500", res.StatusCode)
	}
	if got := res.Cookies(); len(got) != 0 {
		t.Fatalf("a backend failure cleared cookies: %v", got)
	}
}
