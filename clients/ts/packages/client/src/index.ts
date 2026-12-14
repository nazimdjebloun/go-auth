/**
 * `@go-auth/client`: a framework-agnostic client for go-auth's browser HTTP
 * API. Sessions live in HttpOnly cookies; the client never sees a token.
 */
export { createGoAuthClient } from "./client.js";
export type {
  AdminNamespace,
  AnyGoAuthClient,
  ClientBase,
  EndpointMethods,
  FeaturesOf,
  GoAuthClient,
  GoAuthClientConfig,
  PermissionKeys,
  PermissionKeysOf,
  UserOf,
} from "./client.js";
export type {
  AppPermissionKeyOf,
  GoAuthConfig,
  GoAuthCookieNames,
  OrgPermissionKeyOf,
  PasswordPolicy,
  PermissionDeclaration,
  ProviderOf,
} from "./config.js";
export { orgSlug, safeRedirect, signOutMessage, validatePassword } from "./helpers.js";
export type { SignOutMessages } from "./helpers.js";
export type { AppLibraryPermissionKey, OrgLibraryPermissionKey } from "./generated/permissions.js";
export type { AppRequest, AuthEventsApi, ClientEventListeners, ClientEvents, ClientKey, CoreConfig, FetchFunction } from "./core.js";
export { endpointOf } from "./endpoints/endpoint.js";
export type { EndpointAuth, EndpointInfo, EndpointPermission } from "./endpoints/endpoint.js";
export type { Method } from "./endpoints/bind.js";
export type { EndpointName } from "./endpoints/types.js";
export { GO_AUTH_VERSION } from "./generated/version.js";

export {
  GoAuthError,
  GoAuthFeatureDisabledError,
  GoAuthNetworkError,
  errorMessage,
  isFeatureDisabled,
  isGoAuthError,
  isNetworkError,
  isNotInitialized,
  isRateLimited,
  isReauthenticationRequired,
  isRevisionMismatch,
  isSessionLost,
} from "./errors.js";
export type { ClientErrorCode, ErrorMessages, GoAuthErrorCode, GoAuthErrorInit } from "./errors.js";
export type { KnownErrorCode } from "./generated/error-codes.js";

export type { DisabledFeature, Feature, FeatureFlags } from "./features.js";

export { canCall, hasAllPermissions, hasAnyPermission, hasPermission, withPermissionChecks } from "./access.js";
export { isBuiltInRole, isFullAccessRole } from "./roles.js";
export type { AccessLike } from "./access.js";

export { authStateOf } from "./store/index.js";
export type {
  AuthEvents,
  AuthNotice,
  AuthState,
  AuthStatus,
  AuthStore,
  InitialAuthState,
  PendingVerification,
  SignOutReason,
  TwoFactorChallenge,
} from "./store/index.js";

export type {
  ChangedEvent,
  CookieAdapter,
  FetchLike,
  HttpMethod,
  QueryValue,
  RequestContext,
  RequestErrorEvent,
  RequestOptions,
  RequestSpec,
  ResponseContext,
  TransportConfig,
  TransportEvents,
} from "./transport/types.js";

export type * from "./types.js";
export type * from "./roles.js";
export type * from "./endpoints/signatures.js";
export type { OAuthCallbackOutcome, OAuthCallbackResult, OAuthHelpers, ReturnToParams } from "./oauth.js";
export type { PendingStepApi } from "./pending.js";

// Wire shapes generated from go-auth's OpenAPI document. Request bodies
// (`*Request`) are not exported: methods take their own input types, so a
// renamed request schema is not a breaking change here.
export type {
  AdminAuditLogEntry,
  AdminStats,
  AdminUserDetail,
  AuthStep,
  DailyCount,
  EmailChangeResult,
  Invite,
  InviteStatus,
  MemberProfile,
  OrgInvite,
  OrgMemberDetail,
  OrgMemberView,
  OrgRole,
  Organization,
  ProviderAccount,
  Role,
  Session,
  User,
  UserAgentInfo,
  VerificationDelivery,
  BulkActionFailure,
  BulkInviteFailure,
  ConnectedProvider,
  CountResponse,
  EmailChangeDestination,
  InviteLookupResponse,
  MessageResponse,
  OrgInviteStatus,
  SortDirection,
  TwoFactorAction,
  ConnectedProvidersResponse,
  InviteListResponse,
  LoginActivityResponse,
  RegistrationTrendResponse,
  ResendVerificationResponse,
  RevokeSessionsResponse,
  SessionListResponse,
  // Results and sort fields of the app client's methods.
  ListMembersResult,
  ListOrgInvitesResult,
  ListUserOrgsResult,
  OrgInviteSortField,
  OrgMemberSortField,
  OrgSortField,
  SessionSortField,
  UserOrgSortField,
  // Results and sort fields of `goAuth.admin`.
  AdminListAuditLogsResult,
  AdminListOrgMembersResult,
  AdminListOrgsResult,
  AdminListSessionsResult,
  AdminListUsersResult,
  BulkInviteResult,
  BulkUserActionResult,
  InviteSortField,
  UserSortField,
} from "./generated/types.js";
