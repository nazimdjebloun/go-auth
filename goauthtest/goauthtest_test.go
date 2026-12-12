package goauthtest_test

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	_ "github.com/go-sql-driver/mysql"
	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/goauthtest"
	"github.com/nazimdjebloun/go-auth/middleware"
	"github.com/nazimdjebloun/go-auth/port"
	_ "modernc.org/sqlite"
)

// backends runs a test on SQLite and, when their DSNs are set as in
// TESTING.md, on Postgres and MySQL.
func backends(t *testing.T, run func(t *testing.T, db goauthtest.Database)) {
	t.Run("sqlite", func(t *testing.T) { run(t, goauthtest.SQLite(t)) })
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("GOAUTH_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("GOAUTH_POSTGRES_DSN not set")
		}
		run(t, goauthtest.Postgres(t, dsn))
	})
	t.Run("mysql", func(t *testing.T) {
		dsn := os.Getenv("GOAUTH_MYSQL_TEST_DSN")
		if dsn == "" {
			t.Skip("GOAUTH_MYSQL_TEST_DSN not set")
		}
		run(t, goauthtest.MySQL(t, dsn))
	})
}

// notesApp mounts go-auth and one signed-in application route that echoes the
// caller's email.
func notesApp(t *testing.T, auth *goauth.Auth) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	if err := auth.Mount(mux); err != nil {
		t.Fatal(err)
	}
	auth.HandleFunc(mux, "POST /notes", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(middleware.User(r.Context()).Email))
	})
	return mux
}

func TestBrowserSignsInAndSendsCSRF(t *testing.T) {
	backends(t, func(t *testing.T, db goauthtest.Database) {
		app := goauthtest.New(t, db)
		handler := notesApp(t, app.Auth)
		ana := goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "Ana@Example.com"})

		goauthtest.NewBrowser(t, app.Auth, handler).Expect("POST", "/notes", map[string]string{}, http.StatusUnauthorized)

		browser := goauthtest.NewBrowser(t, app.Auth, handler).SignIn(ana)
		res := browser.Expect("POST", "/notes", map[string]string{"text": "hi"}, http.StatusCreated)
		if string(res.Body) != "ana@example.com" {
			t.Fatalf("handler saw %q", res.Body)
		}
		var me struct {
			User struct {
				ID         string `json:"id"`
				Name       string `json:"name"`
				IsVerified bool   `json:"isVerified"`
			} `json:"user"`
		}
		browser.Expect("GET", "/auth/me", nil, http.StatusOK).JSON(&me)
		if me.User.ID != ana.ID || me.User.Name != "Ana" || !me.User.IsVerified {
			t.Fatalf("GET /auth/me = %+v", me)
		}

		// The browser's token is what lets the write through.
		r := browser.NewRequest("POST", "/notes", map[string]string{})
		r.Header.Del(middleware.CSRFHeaderName)
		if res := browser.Send(r); res.Status != http.StatusForbidden {
			t.Fatalf("write without CSRF token: status %d: %s", res.Status, res.Body)
		}
		browser.Expect("POST", "/notes", map[string]string{}, http.StatusCreated)
	})
}

func TestCreatedUserSignsInWithPassword(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t), goauth.WithRegistration(goauth.RegistrationConfig{EmailPassword: true}))
	handler := notesApp(t, app.Auth)
	goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "ana@example.com"})
	custom := goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "bo@example.com", Password: "another-password-2"})

	browser := goauthtest.NewBrowser(t, app.Auth, handler)
	browser.Expect("POST", "/auth/login", map[string]string{"email": "ana@example.com", "password": goauthtest.Password}, http.StatusOK)
	browser.Expect("POST", "/notes", map[string]string{}, http.StatusCreated) // the token adopted after sign-in
	goauthtest.NewBrowser(t, app.Auth, handler).Expect("POST", "/auth/login", map[string]string{"email": custom.Email, "password": goauthtest.Password}, http.StatusUnauthorized)
	goauthtest.NewBrowser(t, app.Auth, handler).Expect("POST", "/auth/login", map[string]string{"email": custom.Email, "password": "another-password-2"}, http.StatusOK)
}

func TestUnverifiedUser(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t))
	user := goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "new@example.com", Unverified: true})
	if user.IsVerified || user.VerifiedAt != nil {
		t.Fatalf("user is verified: %+v", user)
	}
	var me struct {
		User struct {
			ID         string `json:"id"`
			IsVerified bool   `json:"isVerified"`
		} `json:"user"`
	}
	goauthtest.NewBrowser(t, app.Auth, notesApp(t, app.Auth)).SignIn(user).Expect("GET", "/auth/me", nil, http.StatusOK).JSON(&me)
	if me.User.ID != user.ID || me.User.IsVerified {
		t.Fatal("stored user is verified")
	}
}

func TestAdminUsers(t *testing.T) {
	for _, mode := range []struct {
		name string
		opts []goauth.Option
	}{
		{"role", nil},
		{"app permissions", []goauth.Option{goauth.WithAppPermissions(goauth.AppPermissionsConfig{Enabled: true})}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			app := goauthtest.New(t, goauthtest.SQLite(t), mode.opts...)
			handler := notesApp(t, app.Auth)
			first := goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "root@example.com", Admin: true})
			second := goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "ops@example.com", Admin: true})
			member := goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "member@example.com"})
			goauthtest.NewBrowser(t, app.Auth, handler).SignIn(first).Expect("GET", "/admin/users", nil, http.StatusOK)
			goauthtest.NewBrowser(t, app.Auth, handler).SignIn(second).Expect("GET", "/admin/users", nil, http.StatusOK)
			goauthtest.NewBrowser(t, app.Auth, handler).SignIn(member).Expect("GET", "/admin/users", nil, http.StatusForbidden)
		})
	}
}

func TestMailboxKeepsTemplateData(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t), goauth.WithRegistration(goauth.RegistrationConfig{EmailPassword: true}))
	handler := notesApp(t, app.Auth)
	goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "ana@example.com"})

	goauthtest.NewBrowser(t, app.Auth, handler).Expect("POST", "/auth/forgot-password", map[string]string{"email": "ANA@example.com"}, http.StatusOK)
	reset, ok := app.Mail.Last(t, "ana@example.com").Data.(port.PasswordResetData)
	if !ok || !strings.HasPrefix(reset.ResetURL, goauthtest.BaseURL+"/reset-password?token=") {
		t.Fatalf("reset mail data = %#v", reset)
	}
	if got := len(app.Mail.To("nobody@example.com")); got != 0 {
		t.Fatalf("%d messages to an unknown address", got)
	}
	app.Mail.Reset()
	if got := len(app.Mail.Messages()); got != 0 {
		t.Fatalf("%d messages after Reset", got)
	}
}

// The helpers work on an Auth built from the application's own configuration,
// here over https with Secure cookies.
func TestHelpersWorkOnYourOwnAuth(t *testing.T) {
	db := goauthtest.SQLite(t)
	mail := goauthtest.NewMailbox()
	cfg, err := goauth.NewConfig(
		goauth.WithApp(goauth.AppConfig{Name: "Acme", BaseURL: "https://app.acme.test", Environment: goauth.EnvironmentDev, Database: db.Config()}),
		goauth.WithSecret(goauth.Secret{Current: strings.Repeat("s", 32)}),
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: 4}),
		goauth.WithMailer(mail),
	)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := goauth.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auth.Close() })
	cookies := auth.Describe().Browser.Cookies
	if !cookies.Secure {
		t.Fatal("an https BaseURL should give Secure cookies")
	}
	handler := notesApp(t, auth)
	ana := goauthtest.CreateUser(t, auth, goauthtest.User{Email: "ana@acme.test"})
	browser := goauthtest.NewBrowser(t, auth, handler).SignIn(ana)
	r := browser.NewRequest("POST", "/notes", map[string]string{})
	if r.URL.Scheme != "https" || r.URL.Host != "app.acme.test" || r.Header.Get("Origin") != "https://app.acme.test" {
		t.Fatalf("request to %s with Origin %q", r.URL, r.Header.Get("Origin"))
	}
	if _, err := r.Cookie(cookies.Name); err != nil {
		t.Fatalf("Secure session cookie %q not sent: %v", cookies.Name, err)
	}
	res := browser.Send(r)
	if res.Status != http.StatusCreated || string(res.Body) != "ana@acme.test" {
		t.Fatalf("status %d, handler saw %q", res.Status, res.Body)
	}
}

func TestCreateUserRejectsDuplicateEmail(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t))
	goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "ana@example.com"})
	inner := &recordingTB{TB: t}
	func() {
		defer func() { _ = recover() }()
		goauthtest.CreateUser(inner, app.Auth, goauthtest.User{Email: "ANA@example.com"})
	}()
	if !strings.Contains(inner.fatal, "email") {
		t.Fatalf("duplicate email: %q", inner.fatal)
	}
}

// recordingTB records a Fatal call instead of ending the test.
type recordingTB struct {
	testing.TB
	fatal string
}

func (r *recordingTB) Fatalf(format string, args ...any) {
	r.fatal = strings.ToLower(fmt.Sprintf(format, args...))
	panic("fatal")
}

func (r *recordingTB) Fatal(args ...any) {
	r.fatal = strings.ToLower(fmt.Sprint(args...))
	panic("fatal")
}

func TestDatabasesAreSeparateAndDropped(t *testing.T) {
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("GOAUTH_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("GOAUTH_POSTGRES_DSN not set")
		}
		checkSeparateAndDropped(t, "pgx", dsn, func(t *testing.T) goauthtest.Database { return goauthtest.Postgres(t, dsn) },
			"SELECT current_database()", "SELECT count(*) FROM pg_database WHERE datname = $1")
	})
	t.Run("mysql", func(t *testing.T) {
		dsn := os.Getenv("GOAUTH_MYSQL_TEST_DSN")
		if dsn == "" {
			t.Skip("GOAUTH_MYSQL_TEST_DSN not set")
		}
		checkSeparateAndDropped(t, "mysql", dsn, func(t *testing.T) goauthtest.Database { return goauthtest.MySQL(t, dsn) },
			"SELECT DATABASE()", "SELECT count(*) FROM information_schema.schemata WHERE schema_name = ?")
	})
}

func checkSeparateAndDropped(t *testing.T, driver, dsn string, open func(*testing.T) goauthtest.Database, current, exists string) {
	var names []string
	for i := range 2 {
		t.Run("db", func(t *testing.T) {
			db := open(t)
			var name string
			if err := db.DB.QueryRowContext(t.Context(), current).Scan(&name); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(name, "goauthtest_") {
				t.Fatalf("test %d used database %q", i, name)
			}
			names = append(names, name)
			goauthtest.CreateUser(t, goauthtest.New(t, db).Auth, goauthtest.User{Email: "same@example.com"})
		})
	}
	if len(names) != 2 || names[0] == names[1] {
		t.Fatalf("databases %v", names)
	}
	server, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	for _, name := range names {
		var n int
		if err := server.QueryRowContext(t.Context(), exists, name).Scan(&n); err != nil || n != 0 {
			t.Fatalf("database %s still exists (count %d, err %v)", name, n, err)
		}
	}
}

// With a separate API origin, requests go to the API and carry the web app's
// origin, and the session cookie set for the API host comes back.
func TestBrowserUsesTheAPIURL(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t), goauth.WithBrowser(goauth.BrowserConfig{APIURL: "http://localhost:8080"}))
	browser := goauthtest.NewBrowser(t, app.Auth, notesApp(t, app.Auth)).SignIn(goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "ana@example.com"}))
	r := browser.NewRequest("POST", "/notes?draft=1", map[string]string{})
	if r.URL.String() != "http://localhost:8080/notes?draft=1" || r.Header.Get("Origin") != goauthtest.BaseURL {
		t.Fatalf("request to %s with Origin %q", r.URL, r.Header.Get("Origin"))
	}
	if _, err := r.Cookie(app.Auth.Describe().Browser.Cookies.Name); err != nil {
		t.Fatalf("session cookie not sent to the API: %v", err)
	}
	if res := browser.Send(r); res.Status != http.StatusCreated {
		t.Fatalf("status %d: %s", res.Status, res.Body)
	}
}

func TestBrowserNeedsBrowserTransport(t *testing.T) {
	app := goauthtest.New(t, goauthtest.SQLite(t), goauth.WithTransport(goauth.TransportServices))
	inner := &recordingTB{TB: t}
	func() {
		defer func() { _ = recover() }()
		goauthtest.NewBrowser(inner, app.Auth, http.NewServeMux())
	}()
	if !strings.Contains(inner.fatal, "transportbrowser") {
		t.Fatalf("NewBrowser on a services instance: %q", inner.fatal)
	}
}

// CreateUser and SignIn skip every policy, so a production instance, perhaps
// pointed at a real database by mistake, is refused before anything is
// written. An unset Environment means production.
func TestFixturesRefuseProduction(t *testing.T) {
	for _, env := range []goauth.Environment{goauth.EnvironmentProd, ""} {
		t.Run("environment "+string(env), func(t *testing.T) {
			db := goauthtest.SQLite(t)
			app := goauthtest.New(t, db, goauth.WithApp(goauth.AppConfig{
				Name: "Acme", BaseURL: "https://app.acme.test", Environment: env, Database: db.Config(),
			}))
			for name, call := range map[string]func(testing.TB){
				"CreateUser": func(tb testing.TB) {
					goauthtest.CreateUser(tb, app.Auth, goauthtest.User{Email: "root@acme.test", Admin: true})
				},
				"Browser.SignIn": func(tb testing.TB) {
					goauthtest.NewBrowser(tb, app.Auth, http.NewServeMux()).SignIn(&domain.User{ID: "00000000-0000-0000-0000-000000000001"})
				},
			} {
				inner := &recordingTB{TB: t}
				func() {
					defer func() { _ = recover() }()
					call(inner)
				}()
				if !strings.Contains(inner.fatal, "goauthtest."+strings.ToLower(name)+": refused on a production instance") {
					t.Errorf("%s on production: %q", name, inner.fatal)
				}
			}
			var users int
			if err := db.DB.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM users").Scan(&users); err != nil || users != 0 {
				t.Fatalf("production instance gained %d users (err %v)", users, err)
			}
		})
	}
}

// Staging is a test environment too.
func TestFixturesAllowStaging(t *testing.T) {
	db := goauthtest.SQLite(t)
	app := goauthtest.New(t, db, goauth.WithApp(goauth.AppConfig{
		Name: "Acme", BaseURL: "https://staging.acme.test", Environment: goauth.EnvironmentStaging, Database: db.Config(),
	}))
	user := goauthtest.CreateUser(t, app.Auth, goauthtest.User{Email: "ana@acme.test"})
	goauthtest.NewBrowser(t, app.Auth, notesApp(t, app.Auth)).SignIn(user).Expect("POST", "/notes", map[string]string{}, http.StatusCreated)
}
