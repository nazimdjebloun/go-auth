package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// With organizations disabled, every organization handler answers like the
// organization middleware: 503 organizations_disabled.
func TestOrganizationHandlersReportOrganizationsDisabled(t *testing.T) {
	h := New(Deps{})
	for name, handle := range map[string]http.HandlerFunc{
		"AcceptOrgInvite": h.AcceptOrgInvite, "AdminAddOrgMember": h.AdminAddOrgMember,
		"AdminDeleteOrg": h.AdminDeleteOrg, "AdminGetOrg": h.AdminGetOrg,
		"AdminListOrgMembers": h.AdminListOrgMembers, "AdminListOrgs": h.AdminListOrgs,
		"AdminListUserOrgs": h.AdminListUserOrgs, "AdminRemoveOrgMember": h.AdminRemoveOrgMember,
		"AdminUpdateOrgMemberRole": h.AdminUpdateOrgMemberRole, "ClearActiveOrg": h.ClearActiveOrg,
		"CountOrgInvites": h.CountOrgInvites, "CountOrgMembers": h.CountOrgMembers,
		"CountUserOrgs": h.CountUserOrgs, "CreateOrg": h.CreateOrg,
		"CreateOrgInvite": h.CreateOrgInvite, "DeleteOrg": h.DeleteOrg,
		"DeleteOrgInvite": h.DeleteOrgInvite, "GetOrg": h.GetOrg, "LeaveOrg": h.LeaveOrg,
		"ListOrgInvites": h.ListOrgInvites, "ListOrgMembers": h.ListOrgMembers,
		"ListUserOrgs": h.ListUserOrgs, "RemoveMember": h.RemoveMember,
		"ResendOrgInvite": h.ResendOrgInvite, "SetActiveOrg": h.SetActiveOrg,
		"UpdateMemberRole": h.UpdateMemberRole, "UpdateOrg": h.UpdateOrg,
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handle(w, httptest.NewRequest(http.MethodPost, "/", nil))
			var body map[string]string
			if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != "organizations_disabled" {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
		})
	}
}
