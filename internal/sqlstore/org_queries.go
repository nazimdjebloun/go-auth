package sqlstore

const (
	orgCols = "id, name, slug, created_by, owner_count, member_count, metadata, created_at, updated_at"

	orgCreateQuery = `INSERT INTO organizations (` + orgCols + `) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`

	orgByIDQuery = `SELECT ` + orgCols + ` FROM organizations WHERE id = $1`

	orgBySlugQuery = `SELECT ` + orgCols + ` FROM organizations WHERE slug = $1`

	orgUpdateQuery = `UPDATE organizations SET name = $1, slug = $2, metadata = $3, updated_at = $4 WHERE id = $5`

	orgDeleteQuery = `DELETE FROM organizations WHERE id = $1`

	orgAddMemberQuery = `INSERT INTO organization_members (org_id, user_id, role, joined_at) VALUES ($1, $2, $3, $4)`

	orgRemoveMemberQuery = `DELETE FROM organization_members WHERE org_id = $1 AND user_id = $2 AND role = $3`

	orgUpdateMemberRoleQuery = `UPDATE organization_members SET role = $1 WHERE org_id = $2 AND user_id = $3 AND role = $4`

	orgGetMembershipQuery        = `SELECT org_id, user_id, role, joined_at FROM organization_members WHERE org_id = $1 AND user_id = $2`
	orgLockMembershipQuery       = orgGetMembershipQuery + ` FOR UPDATE`
	orgLockMembershipSQLiteQuery = `UPDATE organization_members SET role = role WHERE org_id = $1 AND user_id = $2`
	orgUserMembershipsQuery      = `SELECT org_id, role FROM organization_members WHERE user_id = $1 ORDER BY joined_at`

	// orgSelectColsAliased backs ListUserOrgs, which builds its WHERE/ORDER
	// BY/LIMIT dynamically in org_repo.go (filter/search/sort are
	// runtime-chosen), so only the fixed SELECT column list lives here.
	orgSelectColsAliased = `o.id, o.name, o.slug, o.created_by, o.owner_count, o.member_count,
		o.metadata, o.created_at, o.updated_at`

	orgIncrementOwnerCountQuery = `UPDATE users SET org_owner_count = org_owner_count + 1 WHERE id = $1 AND org_owner_count < $2`

	orgDecrementUserOwnerCountQuery = `UPDATE users SET org_owner_count = org_owner_count - 1 WHERE id = $1 AND org_owner_count > 0`

	orgIncrementOrgMemberCountQuery = `UPDATE organizations SET member_count = member_count + 1 WHERE id = $1 AND member_count < $2`

	orgDecrementOrgMemberCountQuery = `UPDATE organizations SET member_count = member_count - 1 WHERE id = $1 AND member_count > 0`

	orgTryDecrementOwnerCountQuery = `UPDATE organizations SET owner_count = owner_count - 1 WHERE id = $1 AND owner_count > 1`

	orgIncrementOrgOwnerCountQuery = `UPDATE organizations SET owner_count = owner_count + 1 WHERE id = $1`

	orgDecrementOwnerCountForOrgOwnersQuery = `UPDATE users SET org_owner_count = org_owner_count - 1
		WHERE id IN (SELECT user_id FROM organization_members WHERE org_id = $1 AND role = 'owner')`

	orgInviteCols              = "id, org_id, email, role, code_hash, invited_by, expires_at, created_at"
	orgInviteSelectColsAliased = "i.id, i.org_id, i.email, i.role, i.code_hash, i.invited_by, i.expires_at, i.created_at"

	orgInviteCreateQuery = `INSERT INTO organization_invites (` + orgInviteCols + `) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`

	orgInviteByIDQuery = `SELECT ` + orgInviteCols + ` FROM organization_invites WHERE id = $1`

	orgInviteByCodeHashQuery = `SELECT ` + orgInviteCols + ` FROM organization_invites WHERE code_hash = $1`

	orgInviteUpdateQuery = `UPDATE organization_invites SET code_hash = $1, expires_at = $2 WHERE id = $3`

	orgInviteDeleteQuery = `DELETE FROM organization_invites WHERE id = $1`

	orgInviteClaimQuery = `DELETE FROM organization_invites WHERE id = $1 AND code_hash = $2 AND expires_at > $3`
)

// orgMemberSelectCols backs ListMembers. The user half is the full
// userSelectColumns list, scanned with userScanDest, so every member's
// domain.User is as complete as one loaded by ID: a partial list left
// fields such as twoFactorEnabled and orgOwnerCount at their zero values.
var orgMemberSelectCols = "om.org_id, om.user_id, om.role, om.joined_at, " + userColsQualified
