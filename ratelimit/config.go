// Package ratelimit defines request-rate policies and counter stores.
package ratelimit

import (
	"context"
	"time"
)

// Result is one rate-limit decision.
//
// The store decides, rather than handing back a raw count for the caller to
// compare: a distributed backend has to make the decision atomically with the
// increment anyway (a Redis round-trip that returns a count, then a local
// comparison, is a race), and the in-memory store needs the limit at write
// time regardless — its eviction policy ranks entries by how much of their
// budget is left, which is unknowable from a count alone.
type Result struct {
	Allowed   bool
	Remaining int // requests left in this window, never negative
	ResetAt   time.Time
}

// Store holds rate-limit counters. The default implementation is in-process
// (NewMemoryStore); implement this against Redis or similar to share limits
// across instances — see
// https://go-auth.nimirixlabs.com/docs/guides/rate-limiting.
//
// Allow must be safe for concurrent use and must count the current request:
// it returns the decision *including* this call.
//
// # One key, one Rate
//
// A given key must always be passed the same Rate. A store is free to keep
// per-key state derived from the first Rate it sees — the in-memory store
// keeps both the window end (so a key's window doesn't slide forward on every
// call) and the limit (so eviction can rank a counter by how much budget it
// has left). Passing two different Rates for one key doesn't corrupt the
// decision, which always uses the Rate handed to the call, but it does make
// that derived state depend on call order. The middleware upholds this by
// putting the route pattern in the key; a caller using a Store directly, or
// sharing one Store across two Configs with different tables, has to uphold
// it itself.
//
// # Context
//
// ctx carries the deadline and cancellation of the request being limited —
// go-auth's rate-limit middleware passes r.Context(). An implementation that performs
// I/O should honour it, with one caveat worth designing for up front: that
// context is cancelled when the *client* disconnects, and the middleware
// fails closed, so returning ctx.Err() unconditionally turns every abandoned
// request into a 429 plus a logged store error. Prefer a bounded timeout
// derived from ctx over propagating raw cancellation, and distinguish
// context.Canceled from a genuine backend failure.
type Store interface {
	Allow(ctx context.Context, key string, rate Rate) (Result, error)
}

// Rate sets a request count for a fixed time window.
type Rate struct {
	Requests int
	Window   time.Duration
}
