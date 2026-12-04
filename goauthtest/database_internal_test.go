package goauthtest

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestPostgresURLNamesTheTestDatabase(t *testing.T) {
	for _, tc := range []struct{ server, want string }{
		{"postgres://u:p@db:5432/app?sslmode=disable", "postgres://u:p@db:5432/goauthtest_x?sslmode=disable"},
		{"postgresql://u@db/", "postgresql://u@db/goauthtest_x"},
		{"postgres://u@db", "postgres://u@db/goauthtest_x"},
		{"host=db user=u dbname=app sslmode=disable", "host=db user=u dbname=app sslmode=disable dbname=goauthtest_x"},
	} {
		got, err := postgresURL(tc.server, "goauthtest_x")
		if err != nil || got != tc.want {
			t.Errorf("postgresURL(%q) = %q, %v; want %q", tc.server, got, err, tc.want)
		}
	}
}

func TestMySQLDSNNamesTheTestDatabase(t *testing.T) {
	for _, tc := range []struct{ server, name, want string }{
		{"root:pw@tcp(127.0.0.1:3306)/", "goauthtest_x", "root:pw@tcp(127.0.0.1:3306)/goauthtest_x?parseTime=true"},
		{"root:p/w@tcp(db)/app?timeout=10s&parseTime=false&loc=UTC", "goauthtest_x", "root:p/w@tcp(db)/goauthtest_x?parseTime=true&timeout=10s&loc=UTC"},
		{"u@unix(/run/mysqld/mysqld.sock)/app", "", "u@unix(/run/mysqld/mysqld.sock)/?parseTime=true"},
	} {
		got, err := mysqlDSN(tc.server, tc.name)
		if err != nil || got != tc.want {
			t.Errorf("mysqlDSN(%q) = %q, %v; want %q", tc.server, got, err, tc.want)
		}
	}
	if _, err := mysqlDSN("root@tcp(db)", "x"); err == nil {
		t.Error("a DSN without / was accepted")
	}
}

func TestMissingDriverNamesTheImport(t *testing.T) {
	got := missingDriver("MySQL", "github.com/go-sql-driver/mysql")
	if !strings.Contains(got, `_ "github.com/go-sql-driver/mysql"`) {
		t.Fatal(got)
	}
}

// A key=value server string reaches the created database too: a later
// dbname overrides the server's.
func TestPostgresAcceptsKeyValueForm(t *testing.T) {
	dsn := os.Getenv("GOAUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GOAUTH_POSTGRES_DSN not set")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	keyValue := []string{"host=" + u.Hostname(), "dbname=" + strings.TrimPrefix(u.Path, "/")}
	if port := u.Port(); port != "" {
		keyValue = append(keyValue, "port="+port)
	}
	if user := u.User.Username(); user != "" {
		keyValue = append(keyValue, "user="+user)
	}
	if password, ok := u.User.Password(); ok {
		keyValue = append(keyValue, "password="+password)
	}
	for key, values := range u.Query() {
		keyValue = append(keyValue, key+"="+values[0])
	}
	db := Postgres(t, strings.Join(keyValue, " "))
	var name string
	if err := db.DB.QueryRowContext(t.Context(), "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, "goauthtest_") || !strings.Contains(db.URL, "dbname="+name) {
		t.Fatalf("connected to %q through %q", name, db.URL)
	}
}
