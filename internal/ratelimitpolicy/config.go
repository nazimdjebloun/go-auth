package ratelimitpolicy

import (
	"log/slog"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/routes"
	"github.com/nazimdjebloun/go-auth/ratelimit"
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
			routes.ForgotPassword:       {Requests: 3, Window: time.Hour},
			routes.ResetPassword:        {Requests: 5, Window: time.Minute},
			routes.VerifyEmail:          {Requests: 10, Window: time.Minute},
			routes.ResendVerification:   {Requests: 3, Window: time.Minute},
			routes.SetPasswordRequest:   {Requests: 3, Window: 15 * time.Minute},
			routes.SetPasswordConfirm:   {Requests: 5, Window: 10 * time.Minute},
			routes.RequestDeleteAccount: {Requests: 3, Window: time.Hour},
			routes.ConfirmDeleteAccount: {Requests: 3, Window: time.Hour},
			// Invites / refresh
			routes.InviteRegister: {Requests: 10, Window: time.Minute},
			routes.InviteInfo:     {Requests: 30, Window: time.Minute},
			routes.RefreshToken:   {Requests: 3, Window: time.Minute},
			// Two-factor
			routes.TwoFactorSettingsChallenge: {Requests: 3, Window: time.Minute},
			routes.OAuthInviteInitiate:        {Requests: 10, Window: time.Minute},
			routes.OAuthInviteVerify:          {Requests: 5, Window: time.Minute},
			routes.TwoFactorVerify:            {Requests: 5, Window: time.Minute},
			routes.TwoFactorResend:            {Requests: 3, Window: time.Minute},
			routes.TwoFactorEnable:            {Requests: 5, Window: time.Minute},
			routes.TwoFactorDisable:           {Requests: 5, Window: time.Minute},
			// OAuth initiation writes state; callbacks exchange codes with a provider.
			routes.OAuthInitiate:     {Requests: 10, Window: time.Minute},
			routes.OAuthLink:         {Requests: 10, Window: time.Minute},
			routes.OAuthCallbackGet:  {Requests: 10, Window: time.Minute},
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
			routes.AppAccess:              {Requests: 60, Window: time.Minute},
			routes.AppLibraryPermissions:  {Requests: 60, Window: time.Minute},
			routes.ListAppPermissions:     {Requests: 60, Window: time.Minute},
			routes.ListAppRoles:           {Requests: 60, Window: time.Minute},
			routes.CreateAppRole:          {Requests: 10, Window: time.Minute},
			routes.UpdateAppRole:          {Requests: 20, Window: time.Minute},
			routes.SetAppRolePermissions:  {Requests: 20, Window: time.Minute},
			routes.DeleteAppRole:          {Requests: 10, Window: time.Minute},
			routes.GetAppUserRole:         {Requests: 60, Window: time.Minute},
			routes.SetAppUserRole:         {Requests: 20, Window: time.Minute},
			routes.ListUsers:              {Requests: 60, Window: time.Minute},
			routes.AdminCreateUser:        {Requests: 10, Window: time.Minute},
			routes.UpdateUserRole:         {Requests: 30, Window: time.Minute},
			routes.BanUser:                {Requests: 30, Window: time.Minute},
			routes.UnbanUser:              {Requests: 30, Window: time.Minute},
			routes.DeleteUser:             {Requests: 10, Window: time.Minute},
			routes.AdminListUserSessions:  {Requests: 60, Window: time.Minute},
			routes.RevokeUserSessions:     {Requests: 20, Window: time.Minute},
			routes.AdminRevokeUserSession: {Requests: 20, Window: time.Minute},
			routes.CreateInvite:           {Requests: 10, Window: time.Minute},
			routes.ListInvites:            {Requests: 60, Window: time.Minute},
			routes.RevokeInvite:           {Requests: 10, Window: time.Minute},
			routes.HardDeleteInvite:       {Requests: 10, Window: time.Minute},
			routes.ResendInvite:           {Requests: 5, Window: time.Minute},
		},
	}
}
