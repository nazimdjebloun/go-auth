package api

// Enum methods list each string type's values, so callers such as HTTP query
// decoding and the OpenAPI document can validate and describe them without
// repeating the list.

// Enum returns the sort directions.
func (SortDirection) Enum() []string { return []string{string(SortAscending), string(SortDescending)} }

// Enum returns the user sort fields.
func (UserSortField) Enum() []string {
	return []string{string(UserSortCreatedAt), string(UserSortUpdatedAt)}
}

// Enum returns the session sort fields.
func (SessionSortField) Enum() []string {
	return []string{string(SessionSortCreatedAt), string(SessionSortExpiresAt), string(SessionSortLastActiveAt)}
}

// Enum returns the platform invite sort fields.
func (InviteSortField) Enum() []string {
	return []string{string(InviteSortCreatedAt), string(InviteSortExpiresAt), string(InviteSortEmail), string(InviteSortStatus)}
}

// Enum returns the organization member sort fields.
func (OrgMemberSortField) Enum() []string {
	return []string{string(OrgMemberSortJoinedAt), string(OrgMemberSortRole), string(OrgMemberSortName), string(OrgMemberSortEmail)}
}

// Enum returns the user organization sort fields.
func (UserOrgSortField) Enum() []string {
	return []string{string(UserOrgSortName), string(UserOrgSortCreatedAt), string(UserOrgSortMemberCount)}
}

// Enum returns the organization sort fields.
func (OrgSortField) Enum() []string {
	return []string{string(OrgSortName), string(OrgSortCreatedAt), string(OrgSortMemberCount)}
}

// Enum returns the organization invite sort fields.
func (OrgInviteSortField) Enum() []string {
	return []string{string(OrgInviteSortCreatedAt), string(OrgInviteSortExpiresAt), string(OrgInviteSortEmail), string(OrgInviteSortRole)}
}

// Enum returns the authentication steps.
func (AuthStep) Enum() []string {
	return []string{string(StepAuthenticated), string(StepVerifyEmail), string(StepTwoFactor), string(StepVerifyInviteEmail), string(StepSignIn), string(StepLinked)}
}

// Enum returns the two-factor setting actions.
func (TwoFactorAction) Enum() []string {
	return []string{string(TwoFactorEnable), string(TwoFactorDisable)}
}

// Enum returns the verification email outcomes.
func (VerificationDelivery) Enum() []string {
	return []string{string(VerificationDeliverySent), string(VerificationDeliveryNotSent), string(VerificationDeliveryFailed)}
}
