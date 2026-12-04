// Package goauthtest helps you test an application built on go-auth.
//
// Most of it works on any *goauth.Auth, including the one your application
// builds from its own configuration:
//
//   - CreateUser stores a user directly, verified or not and admin or not,
//     without going through registration, admin routes or SQL.
//   - NewBrowser drives your http.Handler like the web app does: it keeps
//     cookies, sends Origin, fetches and sends the CSRF token, and picks up
//     the replacement token after sign-in. SignIn gives it a session.
//   - Mailbox is a port.Mailer that keeps every message, with its template
//     data, for assertions.
//
// Postgres, MySQL and SQLite each give a test a fresh database with the
// go-auth schema applied, dropped when the test ends. New builds a complete
// development Auth on one of them when your test does not need your own
// configuration.
package goauthtest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"testing"

	goauth "github.com/nazimdjebloun/go-auth"
	"golang.org/x/crypto/bcrypt"
)

// BaseURL is the App.BaseURL that New uses.
const BaseURL = "http://localhost:3000"

// App is a go-auth instance built by New.
type App struct {
	Auth *goauth.Auth
	DB   Database
	// Mail holds every message the instance sent, unless you passed your
	// own goauth.WithMailer.
	Mail *Mailbox
}

// New builds a development go-auth on db and closes it when the test ends.
// It sets a test application at BaseURL, a random secret, the cheapest bcrypt
// cost, a Mailbox as the mailer and a logger that discards output. Your
// options apply after these, so any of them can be replaced, for example
// goauth.WithLogger to see the log. If you pass goauth.WithApp, include
// Database: db.Config().
func New(t testing.TB, db Database, opts ...goauth.Option) *App {
	t.Helper()
	mail := NewMailbox()
	defaults := []goauth.Option{
		goauth.WithApp(goauth.AppConfig{
			Name:        "goauthtest",
			BaseURL:     BaseURL,
			Environment: goauth.EnvironmentDev,
			Database:    db.Config(),
		}),
		goauth.WithSecret(goauth.Secret{Current: randomSecret()}),
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: bcrypt.MinCost}),
		goauth.WithMailer(mail),
		goauth.WithLogger(slog.New(slog.DiscardHandler)),
	}
	cfg, err := goauth.NewConfig(append(defaults, opts...)...)
	if err != nil {
		t.Fatalf("goauthtest.New: %v%s", err, databaseHint(err))
	}
	auth, err := goauth.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("goauthtest.New: %v", err)
	}
	t.Cleanup(func() {
		if err := auth.Close(); err != nil {
			t.Errorf("goauthtest.New: close: %v", err)
		}
	})
	return &App{Auth: auth, DB: db, Mail: mail}
}

// databaseHint explains the usual cause of a missing database: a WithApp
// option replaced the one New set.
func databaseHint(err error) string {
	var failure *goauth.ConfigError
	if !errors.As(err, &failure) {
		return ""
	}
	for _, issue := range failure.Issues {
		if strings.HasPrefix(issue.Field, "App.Database") {
			return "\n\ngoauthtest.New sets the database through goauth.WithApp; if you pass your own WithApp, include Database: db.Config()"
		}
	}
	return ""
}

func randomSecret() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
