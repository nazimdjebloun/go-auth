package migrations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/testdb"
	"github.com/nazimdjebloun/go-auth/permission"
)

var frozenDefaultPair = regexp.MustCompile(`INSERT INTO org_permission_defaults\(permission_id,system_key\) SELECT id,'([^']+)' FROM org_permissions WHERE permission_key='([^']+)'`)

func migrationDefaultPairs(step Step) []string {
	pairs := []string{}
	for _, match := range frozenDefaultPair.FindAllStringSubmatch(step.SQL, -1) {
		pairs = append(pairs, match[1]+":"+match[2])
	}
	slices.Sort(pairs)
	return pairs
}

func TestPermissionMigrationDefaultPolicyMatchesBuiltins(t *testing.T) {
	current := []string{}
	for _, p := range permissioncatalog.Builtins() {
		for _, role := range p.DefaultRoles {
			if p.Scope != permission.ScopeOrg {
				t.Fatalf("unexpected app preset: %s", p.Key)
			}
			_, slug, _ := strings.Cut(string(role), ":")
			current = append(current, slug+":"+p.Key)
		}
	}
	slices.Sort(current)
	for _, dialect := range []string{"postgres", "mysql", "sqlite"} {
		catalog, err := Load(dialect)
		if err != nil {
			t.Fatal(err)
		}
		step := catalog.Migrations[5]
		if got := migrationDefaultPairs(step); !slices.Equal(got, current) {
			// Future intentional default-policy changes require revisiting this
			// assertion, never changing an already-published migration's SQL.
			t.Fatalf("%s frozen migration defaults=%v; current defaults=%v", dialect, got, current)
		}
		if len(step.CompletionChecks) != 1+len(current) || len(step.Checks) == 0 {
			t.Fatalf("%s lacks seed completion or cleanup checks", dialect)
		}
	}
}

type permissionCopyFixture struct {
	db       *sql.DB
	dialect  string
	catalog  Catalog
	orgs     []string
	roles    map[string]string
	retained map[string]string
	grants   map[string]string
}

func permissionGrantSnapshot(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT g.org_id,g.role_id,p.permission_key,g.granted_by,g.created_at FROM org_role_permissions g JOIN org_permissions p ON p.id=g.permission_id ORDER BY g.org_id,g.role_id,p.permission_key`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Error(err)
		}
	}()
	out := map[string]string{}
	for rows.Next() {
		var org, role, key string
		var actor sql.NullString
		var created any
		if err := rows.Scan(&org, &role, &key, &actor, &created); err != nil {
			t.Fatal(err)
		}
		out[org+":"+role+":"+key] = fmt.Sprint(actor) + "/" + fmt.Sprint(created)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func newPermissionCopyFixture(t *testing.T) permissionCopyFixture {
	t.Helper()
	raw := testdb.OpenSelected(t)
	dialect := testdb.Driver(raw)
	catalog, err := Load(dialect)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runCatalog(t.Context(), raw, Options{Driver: dialect}, catalogPrefix(t, files, catalog, 5), "apply", 0); err != nil {
		t.Fatal(err)
	}
	seedUpgradeData(t, raw, dialect)
	f := permissionCopyFixture{db: raw, dialect: dialect, catalog: catalog, orgs: []string{uuid.NewString(), uuid.NewString()}, roles: map[string]string{}, retained: map[string]string{}}
	for i, orgID := range f.orgs {
		upgradeExec(t, raw, dialect, `INSERT INTO organizations(id,name,slug,owner_count,member_count,created_at,updated_at) VALUES (?,'Builtin copies',?,0,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, orgID, orgID)
		for _, slug := range []string{"owner", "admin", "member", "auditor"} {
			var system any = slug
			if slug == "auditor" {
				system = nil
			}
			roleID := uuid.NewString()
			f.roles[orgID+":"+slug] = roleID
			upgradeExec(t, raw, dialect, `INSERT INTO org_roles(id,org_id,slug,name,description,is_enabled,system_key,revision,created_at,updated_at) VALUES (?,?,?,?,'Preserved role',true,?,7,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, roleID, orgID, slug, slug, system)
		}
		definitions := []permissioncatalog.Definition{}
		for _, p := range permissioncatalog.Builtins() {
			if p.Scope == permission.ScopeOrg {
				definitions = append(definitions, p)
			}
		}
		definitions = append(definitions, permissioncatalog.Definition{Scope: permission.ScopeOrg, Key: "projects.read", Name: "Read projects"})
		for j, p := range definitions {
			id := fmt.Sprintf("%08x-0000-4000-8000-%012x", (i+1)*0x10000000, j+1)
			if i == 0 {
				f.retained[p.Key] = id
			}
			upgradeExec(t, raw, dialect, `INSERT INTO org_permissions(id,org_id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) VALUES (?,?,?,?,?,true,?,4,'2024-01-02 03:04:05','2024-02-02 03:04:05')`, id, orgID, p.Key, fmt.Sprintf("Org %d %s", i, p.Name), "Preserved metadata", strings.HasPrefix(p.Key, "goauth.org."))
			// Existing preset links retain their actor/time, while missing preset links
			// must be materialized; custom role links exercise non-preset builtins.
			for _, slug := range []string{"admin", "member", "auditor"} {
				grant := (slug == "admin" && (p.Key == "goauth.org.members.read" || p.Key == "projects.read")) || (slug == "member" && p.Key == "goauth.org.members.read") || (slug == "auditor" && (p.Key == "goauth.org.roles.create" || p.Key == "goauth.org.roles.update" || p.Key == "projects.read"))
				if grant {
					upgradeExec(t, raw, dialect, `INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) VALUES (?,?,?,?,'2024-03-02 03:04:05')`, orgID, f.roles[orgID+":"+slug], id, upgradeUser)
				}
			}
		}
	}
	f.grants = permissionGrantSnapshot(t, raw)
	return f
}

func (f permissionCopyFixture) assertPreserved(t *testing.T) {
	t.Helper()
	after := permissionGrantSnapshot(t, f.db)
	for key, metadata := range f.grants {
		if after[key] != metadata {
			t.Fatalf("grant actor/time lost for %s: before=%q after=%q", key, metadata, after[key])
		}
	}
	var count int
	if err := f.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM org_permissions`).Scan(&count); err != nil || count != len(f.retained) {
		t.Fatalf("definitions not deduped: %d %v", count, err)
	}
	for key, id := range f.retained {
		var got, name, description string
		var revision int
		if err := f.db.QueryRowContext(t.Context(), bind(f.dialect, `SELECT id,name,description,revision FROM org_permissions WHERE permission_key=?`), key).Scan(&got, &name, &description, &revision); err != nil || got != id || !strings.HasPrefix(name, "Org 0 ") || description != "Preserved metadata" || revision != 4 {
			t.Fatalf("retained definition changed for %s: %s/%s/%s/%d %v", key, got, name, description, revision, err)
		}
	}
	for roleIDKey, roleID := range f.roles {
		var revision int
		if err := f.db.QueryRowContext(t.Context(), bind(f.dialect, `SELECT revision FROM org_roles WHERE id=?`), roleID).Scan(&revision); err != nil || revision != 7 {
			t.Fatalf("role revision changed %s: %d %v", roleIDKey, revision, err)
		}
	}
}

func TestPermissionCatalogBuiltinCopiesUpgrade(t *testing.T) {
	f := newPermissionCopyFixture(t)
	options := Options{Driver: f.dialect}
	before := map[string][]string{}
	pairs := migrationDefaultPairs(f.catalog.Migrations[5])
	for roleKey, roleID := range f.roles {
		org, slug, _ := strings.Cut(roleKey, ":")
		keys := []string{}
		for _, pair := range pairs {
			baseline, key, _ := strings.Cut(pair, ":")
			if baseline == slug {
				keys = append(keys, key)
			}
		}
		for grant := range f.grants {
			if strings.HasPrefix(grant, org+":"+roleID+":") {
				keys = append(keys, strings.TrimPrefix(grant, org+":"+roleID+":"))
			}
		}
		slices.Sort(keys)
		before[roleID] = slices.Compact(keys)
	}
	if _, err := Apply(t.Context(), f.db, options); err != nil {
		t.Fatal(err)
	}
	f.assertPreserved(t)
	for roleKey, roleID := range f.roles {
		_, slug, _ := strings.Cut(roleKey, ":")
		if slug == "owner" {
			continue
		} // Full-access ownership never uses enumerated grants.
		rows, err := f.db.QueryContext(t.Context(), bind(f.dialect, `SELECT p.permission_key FROM org_role_permissions g JOIN org_permissions p ON p.id=g.permission_id WHERE g.role_id=? ORDER BY p.permission_key`), roleID)
		if err != nil {
			t.Fatal(err)
		}
		after := []string{}
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				t.Fatal(err)
			}
			after = append(after, key)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(before[roleID], after) {
			t.Fatalf("effective permission drift %s: before=%v after=%v", roleKey, before[roleID], after)
		}
	}
	// Once complete, preset-grant revocation is normal operational state.
	for _, slug := range []string{"admin", "member"} {
		upgradeExec(t, f.db, f.dialect, `DELETE FROM org_role_permissions WHERE role_id=? AND permission_id IN (SELECT id FROM org_permissions WHERE permission_key='goauth.org.members.read')`, f.roles[f.orgs[0]+":"+slug])
	}
	if err := Verify(t.Context(), f.db, options); err != nil {
		t.Fatal("revocation blocked verification", err)
	}
	if _, err := Apply(t.Context(), f.db, options); err != nil {
		t.Fatal("revocation blocked repeated apply", err)
	}
	var revoked int
	if err := f.db.QueryRowContext(t.Context(), bind(f.dialect, `SELECT COUNT(*) FROM org_role_permissions WHERE role_id=? AND permission_id IN (SELECT id FROM org_permissions WHERE permission_key='goauth.org.members.read')`), f.roles[f.orgs[0]+":member"]).Scan(&revoked); err != nil || revoked != 0 {
		t.Fatalf("repeat apply restored revocation: %d %v", revoked, err)
	}
}

func TestPermissionCatalogBackupCollision(t *testing.T) {
	for _, name := range []string{"goauth_org_permission_backup", "goauth_org_grant_backup"} {
		t.Run(name, func(t *testing.T) {
			raw := testdb.OpenSelected(t)
			dialect := testdb.Driver(raw)
			catalog, err := Load(dialect)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := runCatalog(t.Context(), raw, Options{Driver: dialect}, catalogPrefix(t, files, catalog, 5), "apply", 0); err != nil {
				t.Fatal(err)
			}
			upgradeExec(t, raw, dialect, "CREATE TABLE "+name+" (id INTEGER)") // Library-owned constant, not external input.
			upgradeExec(t, raw, dialect, "INSERT INTO "+name+" VALUES (42)")
			_, err = Apply(t.Context(), raw, Options{Driver: dialect})
			if !errors.Is(err, ErrPrecondition) {
				t.Fatalf("backup collision changed state: %v", err)
			}
			status, err := Inspect(t.Context(), raw, dialect)
			if err != nil || status.Dirty || status.Revision != 5 || len(status.History) != 5 {
				t.Fatalf("backup collision wrote journal: %+v %v", status, err)
			}
			var value int
			if err := raw.QueryRowContext(t.Context(), "SELECT id FROM "+name).Scan(&value); err != nil || value != 42 {
				t.Fatalf("colliding backup changed: %d %v", value, err)
			}
			if exists, err := objectExists(t.Context(), raw, dialect, "permission_catalog_lock"); err != nil || exists {
				t.Fatalf("backup collision applied DDL: %t %v", exists, err)
			}
		})
	}
}

func TestPermissionCatalogPartialUpgradeRecovery(t *testing.T) {
	modes := []string{"missing grant"}
	if testdb.Selected() == "mysql" {
		modes = append(modes, "missing receipt", "missing singleton", "leftover backups")
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			f := newPermissionCopyFixture(t)
			options, err := (Options{Driver: f.dialect}).defaults()
			if err != nil {
				t.Fatal(err)
			}
			l, err := acquire(t.Context(), f.db, f.catalog, options)
			if err != nil {
				t.Fatal(err)
			}
			closed := false
			t.Cleanup(func() {
				if !closed {
					_ = l.close(t.Context(), false)
				}
			})
			original := f.catalog.Migrations[5]
			broken := original
			broken.statements = slices.Clone(original.statements)
			var restore []string
			for i, statement := range broken.statements {
				target := ""
				switch mode {
				case "missing grant":
					target = "INSERT INTO org_role_permissions"
					if !strings.Contains(statement, "goauth.org.organization.update") {
						continue
					}
				case "missing receipt":
					target = "INSERT INTO org_permission_defaults"
					if !strings.Contains(statement, "goauth.org.organization.update") {
						continue
					}
				case "missing singleton":
					target = "INSERT INTO permission_catalog_lock"
				case "leftover backups":
					target = "DROP TABLE goauth_org_"
				}
				if strings.HasPrefix(statement, target) {
					restore = append(restore, statement)
					if mode == "leftover backups" {
						broken.statements[i] = "SELECT 1"
					} else {
						broken.statements[i] = "INSERT INTO goauth_permission_recovery_failure VALUES (1)"
						break
					}
				}
			}
			if len(restore) == 0 {
				t.Fatal("fault injection did not match migration")
			}
			if mode == "leftover backups" {
				broken.statements = append(broken.statements, "INSERT INTO goauth_permission_recovery_failure VALUES (1)")
			}
			err = applyStep(t.Context(), l, f.catalog, broken, options)
			if err == nil {
				t.Fatal("partial migration unexpectedly completed")
			}
			if err := l.close(t.Context(), false); err != nil {
				t.Fatal(err)
			}
			closed = true
			state, err := Inspect(t.Context(), f.db, f.dialect)
			if err != nil {
				t.Fatal(err)
			}
			if f.dialect != "mysql" {
				if state.Dirty || state.Revision != 5 || len(state.History) != 5 {
					t.Fatalf("transactional migration did not roll back: %+v", state)
				}
				if !reflect.DeepEqual(f.grants, permissionGrantSnapshot(t, f.db)) {
					t.Fatal("transactional failure changed grants")
				}
				if _, err := Apply(t.Context(), f.db, options); err != nil {
					t.Fatal(err)
				}
				f.assertPreserved(t)
				return
			}
			if !state.Dirty || state.Revision != 5 || len(state.History) != 6 {
				t.Fatalf("partial MySQL migration lost dirty state: %+v", state)
			}
			if _, err := RepairComplete(t.Context(), f.db, options, 6); err == nil {
				t.Fatal("incomplete one-time data/cleanup was marked complete")
			}
			after, err := Inspect(t.Context(), f.db, f.dialect)
			if err != nil || !reflect.DeepEqual(state.History, after.History) {
				t.Fatalf("failed repair altered journal: %+v %v", after, err)
			}
			// Complete the remaining reviewed statements manually, as the operator
			// recovery contract requires. Full replay remains unsupported for this DDL.
			for _, statement := range restore {
				upgradeExec(t, f.db, f.dialect, statement)
			}
			if mode != "leftover backups" {
				// The original failure stopped execution at this statement; finish all
				// subsequent statements without replaying earlier one-time writes.
				seen := false
				for _, statement := range original.statements {
					if seen {
						upgradeExec(t, f.db, f.dialect, statement)
					}
					if statement == restore[0] {
						seen = true
					}
				}
			}
			if _, err := RepairComplete(t.Context(), f.db, options, 6); err != nil {
				t.Fatal("reconciled migration could not complete", err)
			}
			f.assertPreserved(t)
			// Later revisions remain pending after the repaired step.
			if _, err := Apply(t.Context(), f.db, options); err != nil {
				t.Fatal("upgrade after repair", err)
			}
			f.assertPreserved(t)
			if err := Verify(t.Context(), f.db, options); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPermissionCompletionChecksShareDeadline(t *testing.T) {
	db := migrationDB(t)
	applyBootstrap(t, db, "sqlite")
	catalog := bootstrapCatalog(t, "sqlite")
	step := catalog.Migrations[0]
	step.CompletionChecks = []string{"SELECT 42=42"}
	caller, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	probe := &verificationProbe{queryer: db, block: "SELECT 42=42", cancel: cancel}
	if err := verifyStepCompletion(caller, probe, catalog, step, time.Hour); !errors.Is(err, context.Canceled) || !probe.reached {
		t.Fatalf("completion cancellation lost: %v", err)
	}
	deadline, _ := probe.contexts[0].Deadline()
	for _, ctx := range probe.contexts {
		got, ok := ctx.Deadline()
		if !ok || !got.Equal(deadline) {
			t.Fatal("completion verification reset phase deadline")
		}
	}
}
