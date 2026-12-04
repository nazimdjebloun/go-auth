package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultWebhookTimeout bounds a single webhook POST when WebhookConfig does
// not set one (and no custom client is supplied).
const DefaultWebhookTimeout = 10 * time.Second

// WebhookConfig configures a WebhookSink.
//
// Secret is optional but strongly recommended: when set, every request
// carries an X-Signature header of the form "sha256=<hex>" whose value is
// HMAC-SHA256(secret, body). The receiving service recomputes it with the
// shared secret and rejects mismatches, so a discovered URL alone cannot
// inject forged events. Keep the secret per-environment, like any other
// credential — it is not derived from the app root secret.
type WebhookConfig struct {
	// Endpoint receives one POST per event with the JSON-serialized
	// audit.Event body. Required.
	Endpoint string
	// Secret signs each request body with HMAC-SHA256 in the X-Signature
	// header ("sha256=<hex>"). Optional; empty means unsigned.
	Secret string
	// Timeout bounds each POST when Client is nil. Zero means the
	// DefaultWebhookTimeout (10s).
	Timeout time.Duration
	// Retries is how many times a failed POST is retried. Only
	// transport errors and 5xx responses are retried — a 4xx is a
	// permanent rejection. 0 means one POST per dispatcher attempt; the
	// durable outbox may redeliver the event until it is acknowledged.
	Retries int
	// RetryWait is the base delay before the first retry; it doubles on
	// each subsequent attempt. 0 means 1s. Only used when Retries > 0.
	RetryWait time.Duration
	// Client replaces the default *http.Client entirely (its Timeout
	// wins; WebhookConfig.Timeout is ignored). Optional.
	Client *http.Client
}

// WebhookSink delivers audit events to an HTTP endpoint — one POST per
// event, JSON body, optionally HMAC-signed. It plugs into the existing
// EventSink seam via AuditConfig.Sinks. External delivery is backed by
// the durable audit outbox and is at-least-once: a receiver must deduplicate
// by event ID. Transport errors and 5xx responses are retried up to Retries
// times within one dispatcher attempt; 4xx responses are permanent for that
// attempt and enter the outbox retry/dead-letter policy.
type WebhookSink struct {
	cfg    WebhookConfig
	client *http.Client
	now    func() time.Time
}

// DefaultWebhookRetryWait is the delay before the first retry when
// WebhookConfig leaves RetryWait unset.
const DefaultWebhookRetryWait = time.Second

// NewWebhookSink validates the config and returns a ready sink.
func NewWebhookSink(cfg WebhookConfig) (*WebhookSink, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("webhook sink: endpoint is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultWebhookTimeout
	}
	if cfg.Retries < 0 {
		return nil, fmt.Errorf("webhook sink: retries must not be negative")
	}
	if cfg.RetryWait < 0 {
		return nil, fmt.Errorf("webhook sink: retry wait must not be negative")
	}
	if cfg.Retries > 0 && cfg.RetryWait == 0 {
		cfg.RetryWait = DefaultWebhookRetryWait
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	return &WebhookSink{cfg: cfg, client: client, now: time.Now}, nil
}

// SignatureHeader is the header carrying the HMAC-SHA256 body signature.
// It is the same on every delivery of an event, so it proves who sent a body
// but not when: a recorded request replays with a valid signature. Verify
// TimestampedSignatureHeader instead (see VerifyWebhookSignature).
const SignatureHeader = "X-Signature"

// SignatureTimestampHeader carries the Unix time, in seconds, at which this
// delivery attempt was signed.
const SignatureTimestampHeader = "X-Signature-Timestamp"

// TimestampedSignatureHeader carries "sha256=<hex>", the HMAC-SHA256 of the
// SignatureTimestampHeader value, a ".", and the raw body. Each attempt is
// signed afresh, so a receiver can refuse a request whose timestamp is too
// old even though the outbox may redeliver an event hours after it occurred.
const TimestampedSignatureHeader = "X-Signature-V2"

// ErrWebhookSignature is returned by VerifyWebhookSignature for a missing,
// malformed, wrong or stale signature.
var ErrWebhookSignature = errors.New("audit webhook: invalid signature")

// VerifyWebhookSignature checks a request from a WebhookSink in a receiver:
// header and body are the request's headers and raw body, secret is the
// WebhookConfig.Secret, and tolerance is how far the signing time may be
// from now in either direction (five minutes is typical). It returns nil or
// an error wrapping ErrWebhookSignature.
//
// A valid signature proves the body came from go-auth and was signed within
// tolerance. It does not make a delivery unique: deduplicate by event ID.
func VerifyWebhookSignature(secret string, header http.Header, body []byte, tolerance time.Duration, now time.Time) error {
	if secret == "" {
		return fmt.Errorf("%w: no secret configured", ErrWebhookSignature)
	}
	rawTimestamp := header.Get(SignatureTimestampHeader)
	timestamp, err := strconv.ParseInt(rawTimestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: missing or malformed %s", ErrWebhookSignature, SignatureTimestampHeader)
	}
	hexSig, ok := strings.CutPrefix(header.Get(TimestampedSignatureHeader), "sha256=")
	if !ok {
		return fmt.Errorf("%w: missing or malformed %s", ErrWebhookSignature, TimestampedSignatureHeader)
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil {
		return fmt.Errorf("%w: malformed %s", ErrWebhookSignature, TimestampedSignatureHeader)
	}
	if !hmac.Equal(got, timestampedMAC(secret, rawTimestamp, body)) {
		return fmt.Errorf("%w: signature mismatch", ErrWebhookSignature)
	}
	if age := now.Sub(time.Unix(timestamp, 0)); age > tolerance || age < -tolerance {
		return fmt.Errorf("%w: signed %s from now, outside %s", ErrWebhookSignature, age.Round(time.Second), tolerance)
	}
	return nil
}

func timestampedMAC(secret, timestamp string, body []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return mac.Sum(nil)
}

// Handle sends one audit event to the webhook.
func (s *WebhookSink) Handle(ctx context.Context, event Event) error {
	return s.HandleBatch(ctx, []Event{event})
}

// HandleBatch posts each event individually. It stops at the first failure
// so fail-closed deployments don't hammer a broken endpoint with the rest of
// the batch; fail-open deployments log the error and continue with later
// batches. Individual events within one batch that already succeeded are not
// re-sent.
func (s *WebhookSink) HandleBatch(ctx context.Context, events []Event) error {
	for _, event := range events {
		if err := s.post(ctx, event); err != nil {
			return err
		}
	}
	return nil
}

// MaxBatchDeliveryTime reports the worst-case time HandleBatch can spend when
// every POST exhausts its transport timeout and configured retries. A custom
// client with Timeout == 0 is deliberately reported as unbounded.
func (s *WebhookSink) MaxBatchDeliveryTime(batchSize int) (time.Duration, bool) {
	if batchSize <= 0 || s.client.Timeout <= 0 {
		return 0, false
	}
	perEvent := saturatingDurationMul(s.client.Timeout, s.cfg.Retries+1)
	wait := s.cfg.RetryWait
	for retry := 0; retry < s.cfg.Retries && perEvent < time.Duration(1<<63-1); retry++ {
		perEvent = saturatingDurationAdd(perEvent, wait)
		wait = saturatingDurationMul(wait, 2)
	}
	return saturatingDurationMul(perEvent, batchSize), true
}

func saturatingDurationAdd(a, b time.Duration) time.Duration {
	const maxDuration = time.Duration(1<<63 - 1)
	if b > 0 && a > maxDuration-b {
		return maxDuration
	}
	return a + b
}

func saturatingDurationMul(d time.Duration, n int) time.Duration {
	const maxDuration = time.Duration(1<<63 - 1)
	if d <= 0 || n <= 0 {
		return 0
	}
	if d > maxDuration/time.Duration(n) {
		return maxDuration
	}
	return d * time.Duration(n)
}

func (s *WebhookSink) post(ctx context.Context, event Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("webhook sink: marshal event: %w", err)
	}

	var signature string
	if s.cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(s.cfg.Secret))
		mac.Write(body)
		signature = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	// The body signature is reused across attempts — a retry must never
	// degrade the HMAC contract. The timestamped one is made per attempt.
	wait := s.cfg.RetryWait
	var lastErr error
	for attempt := 0; attempt <= s.cfg.Retries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return lastErr
			case <-time.After(wait):
				wait *= 2
			}
		}
		retryable, err := s.postOnce(ctx, body, signature, s.now())
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable {
			return err
		}
	}
	return lastErr
}

// postOnce sends one attempt. The second return value reports whether the
// failure is transient (transport error or 5xx) and worth retrying — a 4xx
// is a permanent rejection.
func (s *WebhookSink) postOnce(ctx context.Context, body []byte, signature string, signedAt time.Time) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("webhook sink: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "go-auth-audit-webhook")
	if signature != "" {
		req.Header.Set(SignatureHeader, signature)
		timestamp := strconv.FormatInt(signedAt.Unix(), 10)
		req.Header.Set(SignatureTimestampHeader, timestamp)
		req.Header.Set(TimestampedSignatureHeader, "sha256="+hex.EncodeToString(timestampedMAC(s.cfg.Secret, timestamp, body)))
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return true, fmt.Errorf("webhook sink: post: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	// Drain a bounded amount so the connection is reusable; an unbounded
	// copy is unnecessary — we only care about the status code.
	_, _ = io.CopyN(io.Discard, resp.Body, 1<<16)

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, nil
	case resp.StatusCode >= 500:
		return true, fmt.Errorf("webhook sink: unexpected status %d", resp.StatusCode)
	default:
		return false, fmt.Errorf("webhook sink: unexpected status %d", resp.StatusCode)
	}
}
