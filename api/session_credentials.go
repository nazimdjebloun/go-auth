package api

import "github.com/nazimdjebloun/go-auth/domain"

// SessionCredentials are the raw credentials of a newly issued session, for
// Auth.SetSessionCookies or a custom token transport. They are never
// serialized.
type SessionCredentials struct {
	SessionID    string `json:"-"`
	SessionToken string `json:"-"`
	RefreshToken string `json:"-"`
}

// IssuedSession is a result that may carry a newly issued session:
// SessionResult, LoginResult, RegisterResult, CompleteInviteRegistrationResult,
// VerifyTwoFactorResult, OAuthCallbackResult, or SessionCredentials itself.
// Credentials returns the zero value when no session was issued, for example
// while email verification or a second factor is still required.
type IssuedSession interface {
	Credentials() SessionCredentials
}

// Credentials returns c, so a hand-built SessionCredentials is an IssuedSession.
func (c SessionCredentials) Credentials() SessionCredentials { return c }

func issued(session *domain.Session, token, refresh string) SessionCredentials {
	if session == nil || token == "" {
		return SessionCredentials{}
	}
	return SessionCredentials{SessionID: session.ID, SessionToken: token, RefreshToken: refresh}
}

// Credentials returns the issued session's credentials.
func (r *SessionResult) Credentials() SessionCredentials {
	if r == nil {
		return SessionCredentials{}
	}
	return issued(r.Session, r.SessionToken, r.RefreshToken)
}

// Credentials returns the issued session's credentials, or the zero value
// while verification or a second factor is still required.
func (r *LoginResult) Credentials() SessionCredentials {
	if r == nil {
		return SessionCredentials{}
	}
	return issued(r.Session, r.SessionToken, r.RefreshToken)
}

// Credentials returns the issued session's credentials, or the zero value
// while verification or a second factor is still required.
func (r *RegisterResult) Credentials() SessionCredentials {
	if r == nil {
		return SessionCredentials{}
	}
	return issued(r.Session, r.SessionToken, r.RefreshToken)
}

// Credentials returns the issued session's credentials, or the zero value
// while a second factor is still required.
func (r *CompleteInviteRegistrationResult) Credentials() SessionCredentials {
	if r == nil {
		return SessionCredentials{}
	}
	return issued(r.Session, r.SessionToken, r.RefreshToken)
}

// Credentials returns the session the verified second factor issued.
func (r *VerifyTwoFactorResult) Credentials() SessionCredentials {
	if r == nil {
		return SessionCredentials{}
	}
	return issued(r.Session, r.SessionToken, r.RefreshToken)
}

// Credentials returns the session a sign-in or sign-up callback issued, or the
// zero value for a link callback or one that still requires verification.
func (r *OAuthCallbackResult) Credentials() SessionCredentials {
	if r == nil || r.SessionID == "" || r.SessionToken == "" {
		return SessionCredentials{}
	}
	return SessionCredentials{SessionID: r.SessionID, SessionToken: r.SessionToken, RefreshToken: r.RefreshToken}
}
