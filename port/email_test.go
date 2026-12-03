package port

import "testing"

func TestMessageKindComesFromData(t *testing.T) {
	if got := (Message{}).Kind(); got != "" {
		t.Errorf("Kind of a message without data = %q, want empty", got)
	}
	for _, data := range []TemplateData{VerificationData{}, PasswordResetData{}, TwoFactorData{}, OrgInviteData{}, EmailChangedData{}} {
		if got := (Message{Data: data}).Kind(); got != data.Template() {
			t.Errorf("Kind with %T = %q, want %q", data, got, data.Template())
		}
	}
}
