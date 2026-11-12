package migrations

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// Shared permission migration diagnostics include every tenant's conflicting
// value and executable SQL. This runs before the step journal or any DDL.
func checkPermissionConflicts(ctx context.Context, q queryer, step Step, dialect string) error {
	if step.File != "000006_v0.5.6_001.sql" {
		return nil
	}
	rows, err := q.QueryContext(ctx, `SELECT permission_key,org_id,is_enabled FROM org_permissions WHERE permission_key IN (SELECT permission_key FROM org_permissions GROUP BY permission_key HAVING MIN(CASE WHEN is_enabled THEN 1 ELSE 0 END)<>MAX(CASE WHEN is_enabled THEN 1 ELSE 0 END)) ORDER BY permission_key,org_id`)
	if err != nil {
		return err
	}
	var details strings.Builder
	keys := map[string]bool{}
	for rows.Next() {
		var key, org string
		var enabled bool
		if err := rows.Scan(&key, &org, &enabled); err != nil {
			_ = rows.Close()
			return err
		}
		fmt.Fprintf(&details, "\n(key=%q, org_id=%q, is_enabled=%t)", key, org, enabled)
		keys[key] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	// Identifiers and values never become SQL during execution. Repair literals
	// are dialect-safe; operators choose one value before running a repair.
	fmt.Fprint(&details, "\nReconcile each key to ONE value across organizations, then rerun migration. Choose one UPDATE per key:")
	// The SELECT was sorted, so diagnostics and reconciliation SQL are stable.
	var sorted []string
	for key := range keys {
		sorted = append(sorted, key)
	}
	slices.Sort(sorted)
	for _, key := range sorted {
		literal := permissionKeyLiteral(dialect, key)
		fmt.Fprintf(&details, "\nUPDATE org_permissions SET is_enabled = false WHERE permission_key = %s;\n-- OR: UPDATE org_permissions SET is_enabled = true WHERE permission_key = %s;", literal, literal)
	}
	return fmt.Errorf("%w: conflicting org permission enabled states:%s", ErrPrecondition, details.String())
}

// Hex expressions avoid dialect-dependent string/backslash modes for legacy
// keys that could have been imported directly, bypassing service validation.
func permissionKeyLiteral(dialect, key string) string {
	safe := true
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '.') {
			safe = false
			break
		}
	}
	if safe {
		return "'" + key + "'"
	}
	encoded := hex.EncodeToString([]byte(key))
	switch dialect {
	case "mysql":
		return "CONVERT(X'" + encoded + "' USING utf8mb4)"
	case "postgres", "pg":
		return "convert_from(decode('" + encoded + "','hex'),'UTF8')"
	default:
		return "CAST(X'" + encoded + "' AS TEXT)"
	}
}
