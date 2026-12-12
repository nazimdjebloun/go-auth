package domain

// Enum methods list each string type's values, so callers such as HTTP query
// decoding and the OpenAPI document can validate and describe them without
// repeating the list.

// Enum returns the account roles.
func (Role) Enum() []string { return []string{string(RoleUser), string(RoleAdmin)} }

// Enum returns the organization roles.
func (OrgRole) Enum() []string {
	return []string{string(OrgRoleOwner), string(OrgRoleAdmin), string(OrgRoleMember)}
}

// Enum returns the invite statuses.
func (InviteStatus) Enum() []string {
	return []string{string(InvitePending), string(InviteAccepted), string(InviteRevoked), string(InviteExpired)}
}
