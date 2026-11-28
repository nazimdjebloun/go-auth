package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/permission"
)

// PermissionCatalogRepository owns shared catalog persistence across SQL dialects.
type PermissionCatalogRepository struct{ db *DB }

// NewPermissionCatalogRepository returns the catalog repository for db.
func NewPermissionCatalogRepository(db *DB) *PermissionCatalogRepository {
	return &PermissionCatalogRepository{db: db}
}

var _ storage.PermissionCatalogStore = (*PermissionCatalogRepository)(nil)
var _ storage.PermissionDefaults = (*PermissionCatalogRepository)(nil)

// LockPermissionCatalog takes the catalog row lock for the rest of the
// caller's transaction, which it requires.
func (r *PermissionCatalogRepository) LockPermissionCatalog(ctx context.Context) error {
	if _, ok := txFromContext(ctx); !ok {
		return errors.New("permission catalog lock requires transaction")
	}
	query := `SELECT id FROM permission_catalog_lock WHERE id=1`
	if r.db.Driver() == "mysql" || r.db.Driver() == "postgres" {
		query += ` FOR UPDATE`
	}
	var id int
	return r.db.QueryRowContext(ctx, query).Scan(&id)
}

func permissionTable(scope permission.Scope) (string, error) {
	switch scope {
	case permission.ScopeApp:
		return "app", nil
	case permission.ScopeOrg:
		return "org", nil
	}
	return "", errors.New("invalid permission scope")
}

// UpsertPermission inserts p, or updates the name and description of the
// existing row with its key, bumping its revision only when they changed. It
// returns the row's ID and whether this call inserted it. Enabled state is
// never changed. It requires a transaction.
func (r *PermissionCatalogRepository) UpsertPermission(ctx context.Context, p permissioncatalog.Definition) (string, bool, error) {
	if _, ok := txFromContext(ctx); !ok {
		return "", false, errors.New("permission upsert requires transaction")
	}
	scope, err := permissionTable(p.Scope)
	if err != nil {
		return "", false, err
	}
	id, now := uuid.NewString(), time.Now().UTC()
	query := `INSERT INTO ` + scope + `_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) VALUES ($1,$2,$3,$4,true,$5,1,$6,$7)`
	if r.db.Driver() == "mysql" {
		query += ` ON DUPLICATE KEY UPDATE revision=IF(BINARY name=BINARY VALUES(name) AND BINARY description=BINARY VALUES(description),revision,revision+1),updated_at=IF(BINARY name=BINARY VALUES(name) AND BINARY description=BINARY VALUES(description),updated_at,VALUES(updated_at)),name=VALUES(name),description=VALUES(description)`
	} else {
		query += ` ON CONFLICT(permission_key) DO UPDATE SET revision=CASE WHEN ` + scope + `_permissions.name=excluded.name AND ` + scope + `_permissions.description=excluded.description THEN ` + scope + `_permissions.revision ELSE ` + scope + `_permissions.revision+1 END,updated_at=CASE WHEN ` + scope + `_permissions.name=excluded.name AND ` + scope + `_permissions.description=excluded.description THEN ` + scope + `_permissions.updated_at ELSE excluded.updated_at END,name=excluded.name,description=excluded.description`
	}
	if _, err = r.db.ExecContext(ctx, query, id, p.Key, p.Name, p.Description, strings.HasPrefix(p.Key, "goauth."+scope+"."), now, now); err != nil {
		return "", false, err
	}
	var retained string
	err = r.db.QueryRowContext(ctx, `SELECT id FROM `+scope+`_permissions WHERE permission_key=$1`, p.Key).Scan(&retained)
	return retained, retained == id, err
}

// InsertPermissionDefaults records p's default roles for the newly inserted
// permission id and grants it to every existing built-in role with those
// system keys.
func (r *PermissionCatalogRepository) InsertPermissionDefaults(ctx context.Context, p permissioncatalog.Definition, id string) error {
	scope, err := permissionTable(p.Scope)
	if err != nil {
		return err
	}
	for _, role := range p.DefaultRoles {
		_, system, _ := strings.Cut(string(role), ":")
		if _, err := r.db.ExecContext(ctx, `INSERT INTO `+scope+`_permission_defaults(permission_id,system_key) VALUES ($1,$2)`, id, system); err != nil {
			return err
		}
		query := `INSERT INTO app_role_permissions(role_id,permission_id,created_at) SELECT id,$1,$2 FROM app_roles WHERE system_key=$3`
		if scope == "org" {
			query = `INSERT INTO org_role_permissions(org_id,role_id,permission_id,created_at) SELECT org_id,id,$1,$2 FROM org_roles WHERE system_key=$3`
		}
		if _, err := r.db.ExecContext(ctx, query, id, time.Now().UTC(), system); err != nil {
			return err
		}
	}
	return nil
}

// ApplyPermissionDefaults resolves only keys selected from the current catalog.
func (r *PermissionCatalogRepository) ApplyPermissionDefaults(ctx context.Context, scope permission.Scope, orgID, roleID string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	if err := r.LockPermissionCatalog(ctx); err != nil {
		return err
	}
	prefix, err := permissionTable(scope)
	if err != nil {
		return err
	}
	for start := 0; start < len(keys); start += 200 {
		end := min(start+200, len(keys))
		args := []any{roleID, time.Now().UTC()}
		query := `INSERT INTO app_role_permissions(role_id,permission_id,created_at) SELECT $1,id,$2 FROM app_permissions WHERE permission_key IN (`
		if prefix == "org" {
			args = []any{orgID, roleID, time.Now().UTC()}
			query = `INSERT INTO org_role_permissions(org_id,role_id,permission_id,created_at) SELECT $1,$2,id,$3 FROM org_permissions WHERE permission_key IN (`
		}
		for i, key := range keys[start:end] {
			if i > 0 {
				query += ","
			}
			args = append(args, key)
			query += fmt.Sprintf("$%d", len(args))
		}
		if _, err := r.db.ExecContext(ctx, query+")", args...); err != nil {
			return err
		}
	}
	return nil
}

// CatalogFingerprint returns the fingerprint of the last synchronized catalog.
func (r *PermissionCatalogRepository) CatalogFingerprint(ctx context.Context) (string, error) {
	var fingerprint string
	err := r.db.QueryRowContext(ctx, `SELECT fingerprint FROM permission_catalog_lock WHERE id=1`).Scan(&fingerprint)
	return fingerprint, err
}

// SetCatalogFingerprint records the synchronized catalog's fingerprint. It
// requires a transaction.
func (r *PermissionCatalogRepository) SetCatalogFingerprint(ctx context.Context, fingerprint string) error {
	if _, ok := txFromContext(ctx); !ok {
		return errors.New("catalog fingerprint requires transaction")
	}
	_, err := r.db.ExecContext(ctx, `UPDATE permission_catalog_lock SET fingerprint=$1 WHERE id=1`, fingerprint)
	return err
}

// PermissionCatalogStatus lists every stored app and org permission with its
// enabled state and the default roles recorded when it was first inserted.
func (r *PermissionCatalogRepository) PermissionCatalogStatus(ctx context.Context) ([]storage.PermissionCatalogStatus, error) {
	out := []storage.PermissionCatalogStatus{}
	for _, scope := range []permission.Scope{permission.ScopeApp, permission.ScopeOrg} {
		prefix, _ := permissionTable(scope)
		rows, err := r.db.QueryContext(ctx, `SELECT p.permission_key,p.is_enabled,d.system_key FROM `+prefix+`_permissions p LEFT JOIN `+prefix+`_permission_defaults d ON d.permission_id=p.id ORDER BY p.permission_key,d.system_key`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var key string
			var enabled bool
			var role sql.NullString
			if err := rows.Scan(&key, &enabled, &role); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if len(out) == 0 || out[len(out)-1].Scope != scope || out[len(out)-1].Key != key {
				out = append(out, storage.PermissionCatalogStatus{Scope: scope, Key: key, IsEnabled: enabled})
			}
			if role.Valid {
				out[len(out)-1].InitialDefaults = append(out[len(out)-1].InitialDefaults, permissioncatalog.Role(prefix+":"+role.String))
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}
