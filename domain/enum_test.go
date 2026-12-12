package domain

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/enumtest"
)

func TestEnumsListEveryConstant(t *testing.T) {
	declared := enumtest.Declared(t, ".")
	enumtest.Check(t, declared, "Role", Role("").Enum())
	enumtest.Check(t, declared, "OrgRole", OrgRole("").Enum())
	enumtest.Check(t, declared, "InviteStatus", InviteStatus("").Enum())
}
