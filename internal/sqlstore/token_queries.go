package sqlstore

var (
	// tokenSelectColumns is the single source of truth for the verification
	// token column list and its order — scanToken depends on both.
	tokenSelectColumns = sqlText("id, user_id, email, token_hash, type, expires_at, used_at, created_at, code_verifier, attempts, resend_count, context_hash, encrypted_payload")

	tokenCreateQuery = sqlText(`INSERT INTO verification_tokens (id, user_id, email, token_hash, type, expires_at, used_at, code_verifier, attempts, resend_count, created_at, context_hash, encrypted_payload, cache_version) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`)

	tokenByHashQuery = sqlText(`SELECT ` + tokenSelectColumns + ` FROM verification_tokens WHERE token_hash = $1`)

	tokenByIDQuery = sqlText(`SELECT ` + tokenSelectColumns + ` FROM verification_tokens WHERE id = $1`)

	tokenHasValidByUserAndTypeQuery = sqlText(`SELECT EXISTS(SELECT 1 FROM verification_tokens WHERE user_id=$1 AND type=$2 AND used_at IS NULL AND expires_at > $3)`)

	tokenGetLastByUserAndTypeQuery = sqlText(`SELECT ` + tokenSelectColumns + ` FROM verification_tokens WHERE user_id=$1 AND type=$2 ORDER BY created_at DESC LIMIT 1`)

	tokenMarkUsedQuery         = sqlText(`UPDATE verification_tokens SET used_at = $1 WHERE id = $2 AND used_at IS NULL`)
	tokenMarkUsedIfUnusedQuery = sqlText(`UPDATE verification_tokens SET used_at = $1 WHERE id = $2 AND used_at IS NULL`)

	tokenConsumeIfValidQuery = sqlText(`UPDATE verification_tokens SET used_at = $1
		WHERE id = $2 AND token_hash = $3 AND user_id = $4 AND type = $5
			AND used_at IS NULL AND expires_at > $6`)

	tokenDeleteExpiredQuery = sqlText(`DELETE FROM verification_tokens WHERE expires_at < $1`)

	tokenConsumeIfValidUnderCapQuery = sqlText(tokenConsumeIfValidQuery + " AND attempts < $7")

	tokenExpiredIDQuery = sqlText(`SELECT id FROM verification_tokens WHERE expires_at < $1 ORDER BY expires_at, id LIMIT $2`)

	tokenDeleteUnusedByUserAndTypeQuery = sqlText(`DELETE FROM verification_tokens WHERE user_id=$1 AND type=$2 AND used_at IS NULL`)
	tokenDeleteUnusedByIDQuery          = sqlText(`DELETE FROM verification_tokens WHERE id=$1 AND used_at IS NULL`)

	// The three queries below apply their cap in the WHERE clause and are
	// gated on RowsAffected. See storage.TokenRepository for why they are not
	// read-then-write, and why they report a bool rather than a count.
	tokenIncrementAttemptsQuery = sqlText(`UPDATE verification_tokens SET attempts = attempts + 1 WHERE id = $1 AND attempts < $2`)

	tokenMarkUsedIfUnderCapQuery = sqlText(`UPDATE verification_tokens SET used_at = $1 WHERE id = $2 AND used_at IS NULL AND attempts < $3`)

	tokenUpdateForResendQuery = sqlText(`UPDATE verification_tokens SET token_hash = $1, expires_at = $2, created_at = $3, resend_count = resend_count + 1
		WHERE id = $4 AND used_at IS NULL AND resend_count < $5 AND attempts < $6`)
)

var tokenConsumeUnownedUnderCapQuery = sqlText(`UPDATE verification_tokens SET used_at = $1 WHERE id = $2 AND token_hash = $3 AND user_id IS NULL AND type = $4 AND used_at IS NULL AND expires_at > $5 AND attempts < $6`)
