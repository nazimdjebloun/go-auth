package audit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

type capturedDelivery struct {
	header http.Header
	body   []byte
}

func captureWebhook(t *testing.T, status func(attempt int) int) (*httptest.Server, func() []capturedDelivery) {
	t.Helper()
	var mu sync.Mutex
	var got []capturedDelivery
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, capturedDelivery{header: r.Header.Clone(), body: body})
		attempt := len(got)
		mu.Unlock()
		w.WriteHeader(status(attempt))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []capturedDelivery {
		mu.Lock()
		defer mu.Unlock()
		return append([]capturedDelivery(nil), got...)
	}
}

func TestWebhookTimestampedSignatureVerifies(t *testing.T) {
	srv, deliveries := captureWebhook(t, func(int) int { return http.StatusOK })
	sink, err := NewWebhookSink(WebhookConfig{Endpoint: srv.URL, Secret: "shared-secret"})
	if err != nil {
		t.Fatal(err)
	}
	signedAt := time.Unix(1_800_000_000, 0)
	sink.now = func() time.Time { return signedAt }
	if err := sink.Handle(context.Background(), NewEvent(EventLoginSuccess, WithActor("user-1"))); err != nil {
		t.Fatal(err)
	}

	d := deliveries()[0]
	if d.header.Get(SignatureHeader) == "" {
		t.Fatal("body-only signature dropped; existing receivers rely on it")
	}
	if got := d.header.Get(SignatureTimestampHeader); got != strconv.FormatInt(signedAt.Unix(), 10) {
		t.Fatalf("%s = %q", SignatureTimestampHeader, got)
	}
	if err := VerifyWebhookSignature("shared-secret", d.header, d.body, 5*time.Minute, signedAt.Add(time.Minute)); err != nil {
		t.Fatalf("fresh delivery rejected: %v", err)
	}

	rejected := map[string]func() error{
		"replayed after tolerance": func() error {
			return VerifyWebhookSignature("shared-secret", d.header, d.body, 5*time.Minute, signedAt.Add(6*time.Minute))
		},
		"timestamp from the future": func() error {
			return VerifyWebhookSignature("shared-secret", d.header, d.body, 5*time.Minute, signedAt.Add(-6*time.Minute))
		},
		"wrong secret": func() error {
			return VerifyWebhookSignature("other-secret", d.header, d.body, 5*time.Minute, signedAt)
		},
		"body changed": func() error {
			return VerifyWebhookSignature("shared-secret", d.header, append([]byte(" "), d.body...), 5*time.Minute, signedAt)
		},
		"timestamp moved forward to pass the window": func() error {
			h := d.header.Clone()
			h.Set(SignatureTimestampHeader, strconv.FormatInt(signedAt.Add(time.Hour).Unix(), 10))
			return VerifyWebhookSignature("shared-secret", h, d.body, 5*time.Minute, signedAt.Add(time.Hour))
		},
		"signature missing": func() error {
			h := d.header.Clone()
			h.Del(TimestampedSignatureHeader)
			return VerifyWebhookSignature("shared-secret", h, d.body, 5*time.Minute, signedAt)
		},
		"no secret": func() error {
			return VerifyWebhookSignature("", d.header, d.body, 5*time.Minute, signedAt)
		},
	}
	for name, verify := range rejected {
		if err := verify(); !errors.Is(err, ErrWebhookSignature) {
			t.Errorf("%s: VerifyWebhookSignature = %v, want ErrWebhookSignature", name, err)
		}
	}
}

// Each retry is signed when it is sent, so a receiver's freshness window
// does not reject a legitimate retry that follows a long backoff.
func TestWebhookRetrySignsEachAttemptAtSendTime(t *testing.T) {
	srv, deliveries := captureWebhook(t, func(attempt int) int {
		if attempt == 1 {
			return http.StatusServiceUnavailable
		}
		return http.StatusOK
	})
	sink, err := NewWebhookSink(WebhookConfig{Endpoint: srv.URL, Secret: "shared-secret", Retries: 1, RetryWait: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_800_000_000, 0)
	sink.now = func() time.Time {
		clock = clock.Add(10 * time.Minute)
		return clock
	}
	if err := sink.Handle(context.Background(), NewEvent(EventLoginSuccess)); err != nil {
		t.Fatal(err)
	}

	got := deliveries()
	if len(got) != 2 {
		t.Fatalf("deliveries = %d, want 2", len(got))
	}
	if got[0].header.Get(SignatureTimestampHeader) == got[1].header.Get(SignatureTimestampHeader) {
		t.Fatal("retry reused the first attempt's timestamp")
	}
	if err := VerifyWebhookSignature("shared-secret", got[1].header, got[1].body, time.Minute, clock); err != nil {
		t.Fatalf("retry rejected at its own send time: %v", err)
	}
}

func TestWebhookWithoutSecretSendsNoSignatures(t *testing.T) {
	srv, deliveries := captureWebhook(t, func(int) int { return http.StatusOK })
	sink, err := NewWebhookSink(WebhookConfig{Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Handle(context.Background(), NewEvent(EventLoginSuccess)); err != nil {
		t.Fatal(err)
	}
	h := deliveries()[0].header
	for _, name := range []string{SignatureHeader, SignatureTimestampHeader, TimestampedSignatureHeader} {
		if h.Get(name) != "" {
			t.Errorf("unsigned sink sent %s", name)
		}
	}
}
