package integration_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/testdb"
)

// logBuffer collects log output written from request and dispatcher
// goroutines alike.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *logBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func (b *logBuffer) waitFor(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(b.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("log never contained %q:\n%s", want, b.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func infoLogger(w *logBuffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// Turning audit on stores events in audit_log; it does not change what the
// application logger receives. Each event is logged once, by the service,
// after its transaction commits.
func TestAuditEventsAreNotLoggedByDefault(t *testing.T) {
	db, _ := newTestDB(t)
	var logs logBuffer
	a := openAuth(t, db, &testMailer{}, goauth.WithLogger(infoLogger(&logs)), goauth.WithAudit(goauth.AuditConfig{Enabled: true}))
	defer closeAuth(t, a)
	ctx := t.Context()

	logs.Reset()
	if _, err := a.Register(ctx, api.RegisterInput{Email: "logs@example.com", Password: validTestPassword(), Name: "Logs"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Services().Auth.Login(ctx, api.LoginInput{Email: "logs@example.com", Password: validTestPassword()}); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if strings.Contains(out, "audit_event") {
		t.Fatalf("audit events reached the application logger:\n%s", out)
	}
	for msg, want := range map[string]int{`msg="user registered"`: 1, `msg="session created"`: 2, `msg="user logged in"`: 1} {
		if got := strings.Count(out, msg); got != want {
			t.Errorf("%s logged %d times, want %d:\n%s", msg, got, want, out)
		}
	}
	if n := dbCount(t, db, "SELECT COUNT(*) FROM audit_log"); n == 0 {
		t.Fatal("audit is on but recorded nothing")
	}
}

// LoggerSink is the opt-in way to put audit events in the logs: a delivery
// sink, accepted at startup and fed from the outbox.
func TestAuditLoggerSinkLogsEventsWhenConfigured(t *testing.T) {
	db, _ := newTestDB(t)
	var logs logBuffer
	logger := infoLogger(&logs)
	a := openAuth(t, db, &testMailer{}, goauth.WithLogger(logger), goauth.WithAudit(goauth.AuditConfig{
		Enabled: true,
		Sinks:   []audit.EventSink{audit.NewLoggerSink(logger)},
	}))
	defer closeAuth(t, a)

	if _, err := a.Register(t.Context(), api.RegisterInput{Email: "sink@example.com", Password: validTestPassword(), Name: "Sink"}); err != nil {
		t.Fatal(err)
	}
	logs.waitFor(t, "event_type=user.registered")
}

// A sink only sees committed events: an event whose transaction rolls back
// never reaches the log. The in-transaction logger this replaced logged it
// with success=true before the rollback.
func TestAuditLoggerSinkNeverLogsRolledBackEvent(t *testing.T) {
	sqlDB := testdb.OpenSelected(t)
	driver := testdb.Driver(sqlDB)
	migrateDB(t, sqlDB, driver)
	db := sqlstore.NewDB(sqlDB, driver)

	var logs logBuffer
	logger := infoLogger(&logs)
	svc := audit.NewService(audit.ServiceConfig{FlushInterval: 10 * time.Millisecond}, db,
		sqlstore.NewRecordRepository(db), sqlstore.NewOutboxRepository(db), logger)
	svc.AddSink(audit.NewLoggerSink(logger))
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := svc.Stop(context.Background()); err != nil {
			t.Error(err)
		}
	}()

	const rolledBackID = "00000000-0000-4000-8000-0000000000a1"
	const committedID = "00000000-0000-4000-8000-0000000000a2"
	event := func(id string) audit.Event {
		return audit.Event{ID: id, Type: audit.EventRoleChanged, Severity: audit.SeverityWarning, Success: true, CreatedAt: utcNow()}
	}
	rollback := testOnlyError()
	if err := db.WithTx(t.Context(), func(ctx context.Context) error {
		if err := svc.Record(ctx, event(rolledBackID)); err != nil {
			return err
		}
		return rollback
	}); err != rollback {
		t.Fatalf("expected the forced rollback, got %v", err)
	}
	if strings.Contains(logs.String(), rolledBackID) {
		t.Fatalf("a rolled-back event was logged:\n%s", logs.String())
	}
	if err := db.WithTx(t.Context(), func(ctx context.Context) error {
		return svc.Record(ctx, event(committedID))
	}); err != nil {
		t.Fatal(err)
	}
	// The rolled-back event left no outbox row, so nothing can deliver it;
	// the committed one being logged proves the dispatcher ran.
	logs.waitFor(t, committedID)
	if strings.Contains(logs.String(), rolledBackID) {
		t.Fatalf("a rolled-back event was logged:\n%s", logs.String())
	}
}

// A refused login is logged once, with audit on or off, naming the reason
// and IP but never the submitted email.
func TestFailedLoginIsLoggedOnceWithoutEmail(t *testing.T) {
	for _, auditOn := range []bool{false, true} {
		t.Run(map[bool]string{false: "audit off", true: "audit on"}[auditOn], func(t *testing.T) {
			db, _ := newTestDB(t)
			var logs logBuffer
			a := openAuth(t, db, &testMailer{}, goauth.WithLogger(infoLogger(&logs)), goauth.WithAudit(goauth.AuditConfig{Enabled: auditOn}))
			defer closeAuth(t, a)
			ctx := t.Context()
			if _, err := a.Register(ctx, api.RegisterInput{Email: "member@example.com", Password: validTestPassword(), Name: "Member"}); err != nil {
				t.Fatal(err)
			}

			logs.Reset()
			for _, email := range []string{"member@example.com", "nobody@example.com"} {
				if _, err := a.Services().Auth.Login(ctx, api.LoginInput{Email: email, Password: "wrong-password-1", IP: "192.0.2.7"}); err == nil {
					t.Fatalf("login as %s with a wrong password succeeded", email)
				}
			}
			if _, err := a.Services().Auth.AdminLogin(ctx, api.LoginInput{Email: "member@example.com", Password: validTestPassword(), IP: "192.0.2.7"}); err == nil {
				t.Fatal("a non-admin passed admin login")
			}
			out := logs.String()
			for line, want := range map[string]int{
				`msg="login failed" reason=credentials_invalid ip=192.0.2.7`: 2,
				`msg="admin login failed" reason=not_admin user_id=`:         1,
			} {
				if got := strings.Count(out, line); got != want {
					t.Errorf("%s logged %d times, want %d:\n%s", line, got, want, out)
				}
			}
			if strings.Contains(out, "@example.com") || strings.Contains(out, "audit_event") {
				t.Fatalf("a failed login logged an email or an audit event:\n%s", out)
			}
		})
	}
}
