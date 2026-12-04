package ratelimitpolicy

import (
	"log/slog"
	"time"

	"github.com/nazimdjebloun/go-auth/ratelimit"
	"github.com/nazimdjebloun/go-auth/routes"
)

// Config is the resolved rate-limit policy the middleware runs on: goauth
// builds it from RateLimitConfig and ProxyConfig on every validation pass.
type Config struct {
	Enabled         bool
	Default         ratelimit.Rate
	Routes          map[string]ratelimit.Rate // ServeMux patterns, e.g. "POST /widgets/{id}"
	Store           ratelimit.Store           // optional; an in-memory store is created if nil
	DisabledRoutes  []string                  // ServeMux patterns exempt from counting and headers
	TrustedIPs      []string
	IPv6Subnet      int          // subnet prefix length for IPv6 rate limiting (default 64)
	IPAddressHeader string       // e.g. "CF-Connecting-IP", "X-Real-IP" (default: "" — RemoteAddr only)
	Logger          *slog.Logger // structured logger for rate limit store errors; defaults to slog.Default()
}

// Defaults returns the built-in policy: on, 60 requests a minute, /64 IPv6
// buckets and the per-route table. It leaves Store nil: a store starts a
// background goroutine, so goauth.New creates one only once startup succeeds.
func Defaults() *Config {
	return &Config{
		Enabled:    true,
		IPv6Subnet: 64,
		Default:    ratelimit.Rate{Requests: 60, Window: time.Minute},
		Routes: map[string]ratelimit.Rate{
			routes.RequestEmailChange: {Requests: 3, Window: time.Hour},
			routes.ConfirmEmailChange: {Requests: 10, Window: time.Minute},
			routes.ResendEmailChange:  {Requests: 6, Window: time.Minute},
			routes.CancelEmailChange:  {Requests: 10, Window: time.Minute},
			// Login / register
			routes.Login:      {Requests: 5, Window: time.Minute},
			routes.AdminLogin: {Requests: 3, Window: time.Minute},
			routes.Register:   {Requests: 3, Window: time.Minute},
			// Password / verification
			routes.ForgotPassword:          {Requests: 3, Window: time.Hour},
			routes.ResetPassword:           {Requests: 5, Window: time.Minute},
			routes.VerifyEmail:             {Requests: 10, Window: time.Minute},
			routes.ResendEmailVerification: {Requests: 3, Window: time.Minute},
			routes.RequestSetPassword:      {Requests: 3, Window: 15 * time.Minute},
			routes.ConfirmSetPassword:      {Requests: 5, Window: 10 * time.Minute},
			routes.RequestDeleteAccount:    {Requests: 3, Window: time.Hour},
			routes.ConfirmDeleteAccount:    {Requests: 3, Window: time.Hour},
			// Both check the current password, so with a stolen session
			// cookie they are a password-guessing oracle. Default (60/min)
			// is far too generous for that, and each guess runs a full KDF.
			routes.ChangePassword: {Requests: 5, Window: time.Minute},
			routes.DeleteAccount:  {Requests: 3, Window: time.Hour},
			// Invites / refresh
			routes.RegisterWithInvite: {Requests: 10, Window: time.Minute},
			routes.LookupInvite:       {Requests: 30, Window: time.Minute},
			routes.RefreshSession:     {Requests: 3, Window: time.Minute},
			// Two-factor
			routes.RequestTwoFactorSettingsChallenge: {Requests: 3, Window: time.Minute},
			routes.StartOAuthInvite:                  {Requests: 10, Window: time.Minute},
			routes.VerifyOAuthInvite:                 {Requests: 5, Window: time.Minute},
			routes.VerifyTwoFactor:                   {Requests: 5, Window: time.Minute},
			routes.ResendTwoFactor:                   {Requests: 3, Window: time.Minute},
			routes.EnableTwoFactor:                   {Requests: 5, Window: time.Minute},
			routes.DisableTwoFactor:                  {Requests: 5, Window: time.Minute},
			// OAuth initiation writes state; callbacks exchange codes with a provider.
			routes.StartOAuth:        {Requests: 10, Window: time.Minute},
			routes.LinkOAuth:         {Requests: 10, Window: time.Minute},
			routes.OAuthCallback:     {Requests: 10, Window: time.Minute},
			routes.OAuthCallbackPost: {Requests: 10, Window: time.Minute},
			// Organizations — one entry per actual route, not a subtree catch-all
			routes.CreateOrg:           {Requests: 5, Window: time.Hour},
			routes.GetOrg:              {Requests: 60, Window: time.Minute},
			routes.UpdateOrg:           {Requests: 10, Window: time.Minute},
			routes.DeleteOrg:           {Requests: 5, Window: time.Minute},
			routes.ListOrgMembers:      {Requests: 60, Window: time.Minute},
			routes.RemoveOrgMember:     {Requests: 5, Window: time.Minute},
			routes.UpdateOrgMemberRole: {Requests: 10, Window: time.Minute},
			routes.LeaveOrg:            {Requests: 30, Window: time.Minute},
			routes.SetActiveOrg:        {Requests: 10, Window: time.Minute},
			routes.ClearActiveOrg:      {Requests: 5, Window: time.Minute},
			routes.CreateOrgInvite:     {Requests: 20, Window: time.Hour},
			routes.AcceptOrgInvite:     {Requests: 30, Window: time.Minute},
			routes.ListOrgInvites:      {Requests: 30, Window: time.Minute},
			routes.CountOrgInvites:     {Requests: 30, Window: time.Minute},
			routes.ResendOrgInvite:     {Requests: 30, Window: time.Minute},
			routes.DeleteOrgInvite:     {Requests: 10, Window: time.Minute},
			// Admin endpoints
			routes.GetAppAccess:                   {Requests: 60, Window: time.Minute},
			routes.AdminListAppLibraryPermissions: {Requests: 60, Window: time.Minute},
			routes.AdminListAppPermissions:        {Requests: 60, Window: time.Minute},
			routes.AdminListAppRoles:              {Requests: 60, Window: time.Minute},
			routes.AdminCreateAppRole:             {Requests: 10, Window: time.Minute},
			routes.AdminUpdateAppRole:             {Requests: 20, Window: time.Minute},
			routes.AdminSetAppRolePermissions:     {Requests: 20, Window: time.Minute},
			routes.AdminDeleteAppRole:             {Requests: 10, Window: time.Minute},
			routes.AdminGetAppUserRole:            {Requests: 60, Window: time.Minute},
			routes.AdminSetAppUserRole:            {Requests: 20, Window: time.Minute},
			routes.AdminListUsers:                 {Requests: 60, Window: time.Minute},
			routes.AdminCreateUser:                {Requests: 10, Window: time.Minute},
			routes.AdminUpdateUserRole:            {Requests: 30, Window: time.Minute},
			routes.AdminBanUser:                   {Requests: 30, Window: time.Minute},
			routes.AdminUnbanUser:                 {Requests: 30, Window: time.Minute},
			routes.AdminDeleteUser:                {Requests: 10, Window: time.Minute},
			routes.AdminListUserSessions:          {Requests: 60, Window: time.Minute},
			routes.AdminRevokeAllUserSessions:     {Requests: 20, Window: time.Minute},
			routes.AdminRevokeUserSession:         {Requests: 20, Window: time.Minute},
			routes.AdminCreateInvite:              {Requests: 10, Window: time.Minute},
			routes.AdminListInvites:               {Requests: 60, Window: time.Minute},
			routes.AdminRevokeInvite:              {Requests: 10, Window: time.Minute},
			routes.AdminDeleteInvite:              {Requests: 10, Window: time.Minute},
			routes.AdminResendInvite:              {Requests: 5, Window: time.Minute},
		},
	}
}
