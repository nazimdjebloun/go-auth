package api

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/domain"
)

func TestResultsExposeIssuedSessionCredentials(t *testing.T) {
	session := &domain.Session{ID: "session-id"}
	want := SessionCredentials{SessionID: "session-id", SessionToken: "token", RefreshToken: "refresh"}
	for name, test := range map[string]struct {
		result IssuedSession
		want   SessionCredentials
	}{
		"session":               {&SessionResult{Session: session, SessionToken: "token", RefreshToken: "refresh"}, want},
		"login":                 {&LoginResult{Session: session, SessionToken: "token", RefreshToken: "refresh"}, want},
		"register":              {&RegisterResult{Session: session, SessionToken: "token", RefreshToken: "refresh"}, want},
		"invite":                {&CompleteInviteRegistrationResult{Session: session, SessionToken: "token", RefreshToken: "refresh"}, want},
		"two-factor":            {&VerifyTwoFactorResult{Session: session, SessionToken: "token", RefreshToken: "refresh"}, want},
		"oauth":                 {&OAuthCallbackResult{SessionID: "session-id", SessionToken: "token", RefreshToken: "refresh"}, want},
		"credentials":           {want, want},
		"login needs 2FA":       {&LoginResult{RequiresTwoFactor: true, TwoFactorChallenge: "challenge"}, SessionCredentials{}},
		"register needs verify": {&RegisterResult{RequiresVerification: true}, SessionCredentials{}},
		"oauth link":            {&OAuthCallbackResult{IsLink: true}, SessionCredentials{}},
		"nil login":             {(*LoginResult)(nil), SessionCredentials{}},
		"nil session result":    {(*SessionResult)(nil), SessionCredentials{}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := test.result.Credentials(); got != test.want {
				t.Fatalf("Credentials() = %+v, want %+v", got, test.want)
			}
		})
	}
}
