package api

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/enumtest"
)

func TestEnumsListEveryConstant(t *testing.T) {
	declared := enumtest.Declared(t, ".")
	enumtest.Check(t, declared, "SortDirection", SortDirection("").Enum())
	enumtest.Check(t, declared, "UserSortField", UserSortField("").Enum())
	enumtest.Check(t, declared, "SessionSortField", SessionSortField("").Enum())
	enumtest.Check(t, declared, "InviteSortField", InviteSortField("").Enum())
	enumtest.Check(t, declared, "OrgMemberSortField", OrgMemberSortField("").Enum())
	enumtest.Check(t, declared, "UserOrgSortField", UserOrgSortField("").Enum())
	enumtest.Check(t, declared, "OrgSortField", OrgSortField("").Enum())
	enumtest.Check(t, declared, "OrgInviteSortField", OrgInviteSortField("").Enum())
	enumtest.Check(t, declared, "AuthStep", AuthStep("").Enum())
	enumtest.Check(t, declared, "TwoFactorAction", TwoFactorAction("").Enum())
	enumtest.Check(t, declared, "VerificationDelivery", VerificationDelivery("").Enum())
}
