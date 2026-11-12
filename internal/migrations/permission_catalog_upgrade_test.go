package migrations

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/testdb"
)

func TestPermissionCatalogPopulatedUpgrade(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(fmt.Sprintf("conflict=%t", conflict), func(t *testing.T) {
			db := testdb.OpenSelected(t)
			dialect := testdb.Driver(db)
			options := Options{Driver: dialect}
			catalog, err := Load(dialect)
			if err != nil {
				t.Fatal(err)
			}
			old := catalogPrefix(t, files, catalog, 5)
			if _, err := runCatalog(t.Context(), db, options, old, "apply", 0); err != nil {
				t.Fatal(err)
			}
			seedUpgradeData(t, db, dialect)
			orgs := []string{"99999999-9999-9999-9999-999999999991", "99999999-9999-9999-9999-999999999992"}
			ids := []string{"77777777-7777-7777-7777-777777777771", "77777777-7777-7777-7777-777777777772"}
			roleIDs := []string{"88888888-8888-8888-8888-888888888881", "88888888-8888-8888-8888-888888888882"}
			for i, org := range orgs {
				upgradeExec(t, db, dialect, `INSERT INTO organizations(id,name,slug,owner_count,member_count,created_at,updated_at) VALUES (?,'Catalog',?,0,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, org, org)
				upgradeExec(t, db, dialect, `INSERT INTO org_roles(id,org_id,slug,name,description,is_enabled,system_key,revision,created_at,updated_at) VALUES (?,?,'admin','Admin','',true,'admin',7,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, roleIDs[i], org)
				upgradeExec(t, db, dialect, `INSERT INTO org_permissions(id,org_id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) VALUES (?,?,'org.projects.read','Projects','Preserved',?,false,3,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, ids[i], org, !conflict || i == 0)
				upgradeExec(t, db, dialect, `INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) VALUES (?,?,?,?,CURRENT_TIMESTAMP)`, org, roleIDs[i], ids[i], upgradeUser)
			}
			for i, org := range orgs {
				extraID := []string{"77777777-7777-7777-7777-777777777773", "77777777-7777-7777-7777-777777777774"}[i]
				upgradeExec(t, db, dialect, `INSERT INTO org_permissions(id,org_id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) VALUES (?,?,'org.projects.edit','Edit','',?,false,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, extraID, org, !conflict || i == 0)
			}
			// App user had no implicit grants. Its metadata and empty grant set survive.
			userRole := "66666666-6666-4666-8666-666666666666"
			upgradeExec(t, db, dialect, `INSERT INTO app_roles(id,slug,name,description,is_enabled,system_key,revision,created_at,updated_at) VALUES (?,'user','User','',true,'user',9,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, userRole)
			memberRole := "55555555-5555-4555-8555-555555555555"
			upgradeExec(t, db, dialect, `INSERT INTO org_roles(id,org_id,slug,name,description,is_enabled,system_key,revision,created_at,updated_at) VALUES (?,?,'member','Member','',true,'member',8,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, memberRole, orgs[0])
			// These independent expectations are the old fixed org admin preset.
			before := []string{"goauth.org.invites.create", "goauth.org.invites.delete", "goauth.org.invites.read", "goauth.org.invites.resend", "goauth.org.members.create", "goauth.org.members.read", "goauth.org.members.remove", "goauth.org.organization.read", "goauth.org.organization.update", "goauth.org.permissions.read", "goauth.org.roles.assign", "goauth.org.roles.read", "org.projects.read"}
			slices.Sort(before)
			// Apply performs conflict validation automatically, without a separate precheck.
			_, err = Apply(t.Context(), db, options)
			if conflict {
				if err == nil {
					t.Fatal("conflict accepted")
				}
				for i, org := range orgs {
					if !strings.Contains(err.Error(), org) || !strings.Contains(err.Error(), fmt.Sprintf("is_enabled=%t", i == 0)) {
						t.Fatalf("incomplete conflict diagnostic: %v", err)
					}
				}
				if !strings.Contains(err.Error(), "UPDATE org_permissions SET is_enabled = false WHERE permission_key = 'org.projects.read';") || !strings.Contains(err.Error(), "UPDATE org_permissions SET is_enabled = false WHERE permission_key = 'org.projects.edit';") {
					t.Fatal(err)
				}
				var count int
				if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM org_permissions WHERE org_id IN ('"+strings.Join(orgs, "','")+"')").Scan(&count); err != nil || count != 4 {
					t.Fatalf("original rows changed: %d %v", count, err)
				}
				status, err := Inspect(t.Context(), db, dialect)
				if err != nil || status.Revision != 5 || status.Dirty || len(status.History) != 5 {
					t.Fatalf("journal changed: %+v %v", status, err)
				}
				exists, checkErr := objectExists(t.Context(), db, dialect, "permission_catalog_lock")
				if checkErr != nil || exists {
					t.Fatalf("DDL applied during conflict: %v %v", exists, checkErr)
				}
				var unchanged int
				if checkErr := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM org_role_permissions").Scan(&unchanged); checkErr != nil || unchanged != 2 {
					t.Fatalf("grants changed during conflict: %d %v", unchanged, checkErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, role := range roleIDs {
				rows, err := db.QueryContext(t.Context(), bind(dialect, `SELECT p.permission_key FROM org_role_permissions g JOIN org_permissions p ON p.id=g.permission_id WHERE g.role_id=? AND p.is_enabled=true ORDER BY p.permission_key`), role)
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
				if !reflect.DeepEqual(before, after) {
					t.Fatalf("effective permissions before=%v after=%v", before, after)
				}
				var revision int
				if err := db.QueryRowContext(t.Context(), bind(dialect, `SELECT revision FROM org_roles WHERE id=?`), role).Scan(&revision); err != nil || revision != 7 {
					t.Fatalf("role revision changed: %d %v", revision, err)
				}
			}
			var grants int
			if err := db.QueryRowContext(t.Context(), bind(dialect, `SELECT COUNT(*) FROM org_role_permissions WHERE permission_id=? AND granted_by=?`), ids[0], upgradeUser).Scan(&grants); err != nil || grants != 2 {
				t.Fatalf("grant/actor preservation: %d %v", grants, err)
			}
			var userGrants, userRevision, memberRevision int
			if err := db.QueryRowContext(t.Context(), bind(dialect, `SELECT COUNT(*) FROM app_role_permissions WHERE role_id=?`), userRole).Scan(&userGrants); err != nil || userGrants != 0 {
				t.Fatalf("app user before=[] after count=%d err=%v", userGrants, err)
			}
			if err := db.QueryRowContext(t.Context(), bind(dialect, `SELECT revision FROM app_roles WHERE id=?`), userRole).Scan(&userRevision); err != nil || userRevision != 9 {
				t.Fatalf("app user revision=%d err=%v", userRevision, err)
			}
			memberRows, err := db.QueryContext(t.Context(), bind(dialect, `SELECT p.permission_key FROM org_role_permissions g JOIN org_permissions p ON p.id=g.permission_id WHERE g.role_id=? ORDER BY p.permission_key`), memberRole)
			if err != nil {
				t.Fatal(err)
			}
			memberAfter := []string{}
			for memberRows.Next() {
				var key string
				if err := memberRows.Scan(&key); err != nil {
					t.Fatal(err)
				}
				memberAfter = append(memberAfter, key)
			}
			if err := memberRows.Err(); err != nil {
				t.Fatal(err)
			}
			if err := memberRows.Close(); err != nil {
				t.Fatal(err)
			}
			memberBefore := []string{"goauth.org.members.read", "goauth.org.organization.read"}
			if !reflect.DeepEqual(memberBefore, memberAfter) {
				t.Fatalf("member before=%v after=%v", memberBefore, memberAfter)
			}
			if err := db.QueryRowContext(t.Context(), bind(dialect, `SELECT revision FROM org_roles WHERE id=?`), memberRole).Scan(&memberRevision); err != nil || memberRevision != 8 {
				t.Fatalf("member revision=%d err=%v", memberRevision, err)
			}
			if err := Verify(t.Context(), db, options); err != nil {
				t.Fatal(err)
			}
		})
	}
}
