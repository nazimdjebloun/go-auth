package goauthtest

import (
	"strings"
	"testing"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/fixturehook"
	"github.com/nazimdjebloun/go-auth/internal/service"
)

// Password is the password CreateUser gives a user who has none.
const Password = "goauthtest-password-1"

// User describes an account for CreateUser. Only Email is required.
type User struct {
	Email string
	// Name defaults to the part of Email before the @.
	Name string
	// Password defaults to the Password constant.
	Password string
	// Unverified leaves the email address unconfirmed; users are verified
	// by default.
	Unverified bool
	// Admin makes the user an administrator. With app permissions, the
	// first administrator initializes them, and later ones get the admin
	// role.
	Admin bool
}

// CreateUser stores a user in auth's database and returns it. It skips the
// registration, password and verification policies and sends no mail, so it
// works whatever your configuration allows. The password is hashed with
// auth's own hasher, so signing in with it works. With app permissions, a
// non-admin user gets the default role once permissions are initialized.
//
// It refuses an instance whose App.Environment is production, or unset,
// which means production: an instance pointed at a real database by mistake
// would otherwise gain an account, perhaps an administrator, that no policy
// checked.
func CreateUser(t testing.TB, auth *goauth.Auth, u User) *domain.User {
	t.Helper()
	fixtures := fixturesFor(t, auth, "CreateUser")
	if u.Name == "" {
		u.Name, _, _ = strings.Cut(u.Email, "@")
	}
	if u.Password == "" {
		u.Password = Password
	}
	user, err := fixtures.CreateUser(t.Context(), service.FixtureUser{
		Email:    u.Email,
		Name:     u.Name,
		Password: u.Password,
		Verified: !u.Unverified,
		Admin:    u.Admin,
	})
	if err != nil {
		t.Fatalf("goauthtest.CreateUser(%q): %v", u.Email, err)
	}
	return user
}

// fixturesFor returns auth's fixtures, refusing a production instance.
// CreateUser and SignIn skip every policy, so they run only on an instance
// configured for development or staging.
func fixturesFor(t testing.TB, auth *goauth.Auth, helper string) fixturehook.Fixtures {
	t.Helper()
	fixtures, ok := fixturehook.For(auth)
	if !ok {
		t.Fatalf("goauthtest.%s: auth is not a started *goauth.Auth", helper)
	}
	if auth.Describe().Environment == goauth.EnvironmentProd {
		t.Fatalf("goauthtest.%s: refused on a production instance (App.Environment is prod, or unset, which means prod). "+
			"It creates accounts and sessions without any policy check, so it runs only against a test database: "+
			"build the instance under test with EnvironmentDev or EnvironmentStaging, on a goauthtest database (db.URL or db.Config())", helper)
	}
	return fixtures
}
