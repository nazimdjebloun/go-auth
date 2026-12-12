package api

// AuthStep is the next frontend action after a successful authentication flow.
// It does not replace server-side authorization or an HTTP error response.
type AuthStep string

// Authentication steps have the same meaning in JSON and OAuth callbacks.
const (
	StepAuthenticated     AuthStep = "authenticated"
	StepVerifyEmail       AuthStep = "verify_email"
	StepTwoFactor         AuthStep = "two_factor"
	StepVerifyInviteEmail AuthStep = "verify_invite_email"
	StepSignIn            AuthStep = "sign_in"
	StepLinked            AuthStep = "linked"
)
