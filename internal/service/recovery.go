package service

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// Recovery polling backs off while the queue is idle: 250ms after work or a
// local enqueue, doubling to 5s. An idle instance polls 0.2 times a second
// instead of 4, and a request enqueued on another instance waits at most the
// current delay.
const (
	recoveryPollFloor   = 250 * time.Millisecond
	recoveryPollCeiling = 5 * time.Second
)

// RecoveryWorker owns delivery after the account-independent public enqueue.
// Requests survive shutdown; unfinished claims become eligible after the lease.
type RecoveryWorker struct {
	store    storage.RecoveryStore
	password *PasswordService
	verify   *VerificationService
	log      *slog.Logger
	cancel   context.CancelFunc
	done     chan struct{}
	stop     sync.Once
	// wake is signaled after a local enqueue. Buffered so a signal sent
	// while the worker is busy, or before Start, is not lost.
	wake    chan struct{}
	pollMin time.Duration
	pollMax time.Duration
}

// NewRecoveryWorker attaches durable enqueueing to both public recovery
// operations. Start it only after application construction succeeds.
func NewRecoveryWorker(store storage.RecoveryStore, password *PasswordService, verify *VerificationService, log *slog.Logger) *RecoveryWorker {
	if log == nil {
		log = slog.Default()
	}
	w := &RecoveryWorker{
		store: store, password: password, verify: verify, log: log,
		wake: make(chan struct{}, 1), pollMin: recoveryPollFloor, pollMax: recoveryPollCeiling,
	}
	password.recovery = w.Queue()
	verify.recovery = w.Queue()
	return w
}

// Queue returns store's enqueuer, waking this worker after each successful
// enqueue. Other services that enqueue recovery requests should use it too.
func (w *RecoveryWorker) Queue() storage.RecoveryEnqueuer {
	return wakingRecoveryQueue{next: w.store, worker: w}
}

type wakingRecoveryQueue struct {
	next   storage.RecoveryEnqueuer
	worker *RecoveryWorker
}

func (q wakingRecoveryQueue) Enqueue(ctx context.Context, kind storage.RecoveryKind, email string) error {
	if err := q.next.Enqueue(ctx, kind, email); err != nil {
		return err
	}
	q.worker.notify()
	return nil
}

// notify wakes the worker without blocking. The enqueue may still be inside
// an uncommitted transaction; the woken worker then finds nothing, but its
// delay is back at the minimum, so the next polls pick the request up soon.
func (w *RecoveryWorker) notify() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// nextRecoveryPoll returns the delay after a poll: the minimum after work,
// otherwise double the current delay, capped at the maximum.
func nextRecoveryPoll(current, minimum, maximum time.Duration, worked bool) time.Duration {
	if worked || current < minimum {
		return minimum
	}
	return min(current*2, maximum)
}

func enqueueRecovery(ctx context.Context, queue storage.RecoveryEnqueuer, kind storage.RecoveryKind, email string, log *slog.Logger) error {
	// Invalid input is rejected without consulting account state. Bound both the
	// persistent payload and the work caused by unauthenticated callers.
	email, err := normalizeEmail(email)
	if err != nil {
		return nil
	}
	if err := queue.Enqueue(ctx, kind, email); err != nil {
		log.Error("failed to enqueue recovery request", "err", err)
		return domain.ErrInternal
	}
	return nil
}

// Start begins delivery and retention cleanup. Call it once before Stop.
func (w *RecoveryWorker) Start(ctx context.Context) {
	workerCtx, cancel := context.WithCancel(ctx)
	w.cancel = cancel
	w.done = make(chan struct{})
	go func() {
		defer close(w.done)
		delay := w.pollMin
		poll := time.NewTimer(delay)
		defer poll.Stop()
		pruneTicker := time.NewTicker(time.Minute)
		defer pruneTicker.Stop()
		var nextErrorLog time.Time
		drain := func() bool {
			worked := false
			for workerCtx.Err() == nil {
				processed, err := w.ProcessOne(workerCtx)
				worked = worked || processed
				if err != nil {
					if workerCtx.Err() == nil && time.Now().After(nextErrorLog) {
						w.log.Error("recovery request processing failed", "err", err)
						nextErrorLog = time.Now().Add(5 * time.Second)
					}
					// A failed request is rescheduled by Complete; wait for
					// the next poll rather than retrying in a tight loop.
					return worked
				}
				if !processed {
					return worked
				}
			}
			return worked
		}
		for {
			select {
			case <-workerCtx.Done():
				return
			case <-pruneTicker.C:
				pruneCtx, cancel := context.WithTimeout(workerCtx, 5*time.Second)
				err := w.store.Prune(pruneCtx, time.Now())
				cancel()
				if err != nil && workerCtx.Err() == nil {
					w.log.Error("recovery request pruning failed", "err", err)
				}
			case <-w.wake:
				drain()
				delay = w.pollMin
				poll.Reset(delay)
			case <-poll.C:
				delay = nextRecoveryPoll(delay, w.pollMin, w.pollMax, drain())
				poll.Reset(delay)
			}
		}
	}()
}

// Stop cancels processing and waits for delivery to exit. Unfinished claims
// remain durable and can be reclaimed after their lease expires.
func (w *RecoveryWorker) Stop() {
	w.stop.Do(func() {
		if w.cancel != nil {
			w.cancel()
			<-w.done
		}
	})
}

// ProcessOne claims and processes one request, with no database transaction
// held during rendering or delivery. It is also useful for deterministic tests.
func (w *RecoveryWorker) ProcessOne(ctx context.Context) (bool, error) {
	claimCtx, cancelClaim := context.WithTimeout(ctx, 5*time.Second)
	request, err := w.store.Claim(claimCtx, time.Now(), 2*time.Minute)
	cancelClaim()
	if err != nil || request == nil {
		return false, err
	}
	if request.Attempts > 5 {
		err = errors.New("recovery request attempt budget exhausted")
	} else {
		deliveryCtx, cancelDelivery := context.WithTimeout(ctx, 30*time.Second)
		switch request.Kind {
		case storage.RecoveryPasswordReset:
			err = w.password.sendPasswordReset(deliveryCtx, api.ForgotPasswordInput{Email: request.Email})
		case storage.RecoveryEmailChanged:
			err = sendEmailChangedNotice(deliveryCtx, w.password.mailer, w.password.templates, w.password.config.AppName, request.Email)
		case storage.RecoveryVerification:
			err = w.verify.sendVerificationByEmail(deliveryCtx, request.Email, request.Attempts > 1)
		default:
			err = errors.New("unsupported recovery request kind")
		}
		cancelDelivery()
	}
	completeCtx, cancelComplete := context.WithTimeout(ctx, 5*time.Second)
	completeErr := w.store.Complete(completeCtx, *request, err == nil, time.Now())
	cancelComplete()
	return true, errors.Join(err, completeErr)
}
