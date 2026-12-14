import { FEATURES } from "./generated/endpoints.js";

/**
 * Optional go-auth capabilities, from the OpenAPI document. Each one maps to
 * a backend setting; when the backend has it turned off, the routes behind
 * it are not mounted.
 */
export type Feature = (typeof FEATURES)[number];

export { FEATURES };

/**
 * Everything a {@link GoAuthFeatureDisabledError} can name: the optional
 * features plus the two runtime-only switches the server reports itself.
 */
export type DisabledFeature = Feature | "signInMethod" | "http";

/**
 * Declares which optional features the backend has enabled. Every feature
 * defaults to enabled; set one to `false` to remove its methods from the
 * client's types. A call to a feature the server has turned off fails with
 * `GoAuthFeatureDisabledError` either way.
 */
export type FeatureFlags = { readonly [K in Feature]?: boolean };

/** The declared value of one flag, or `undefined` when it is not declared. */
export type Flag<F extends FeatureFlags, K extends Feature> = K extends keyof F ? F[K] : undefined;

/**
 * The feature each one needs: go-auth refuses a config that turns one on
 * without it, so turning off `organizations` also turns off org permissions.
 */
export const REQUIRES = {
  orgPermissions: "organizations",
  orgPermissionManagement: "orgPermissions",
  appPermissionManagement: "appPermissions",
} as const satisfies { readonly [K in Feature]?: Feature };

type Requires = typeof REQUIRES;

/** True unless the flags set the feature, or one it needs, to `false`. */
export type IsEnabled<F extends FeatureFlags, K extends Feature> =
  Flag<F, K> extends false ? false : K extends keyof Requires ? IsEnabled<F, Requires[K]> : true;

/** Every feature, `true` unless the flags turn it (or one it needs) off. */
export function enabledFeatures(flags: FeatureFlags): Readonly<Record<Feature, boolean>> {
  const on = (feature: Feature): boolean => {
    if (flags[feature] === false) return false;
    const needs = (REQUIRES as Readonly<Partial<Record<Feature, Feature>>>)[feature];
    return needs === undefined || on(needs);
  };
  return Object.freeze(Object.fromEntries(FEATURES.map((f) => [f, on(f)])) as Record<Feature, boolean>);
}

/** The backend error codes that mean "this capability is turned off". */
export const DISABLED_CODES: Readonly<Record<string, DisabledFeature>> = {
  organizations_disabled: "organizations",
  app_permissions_disabled: "appPermissions",
  org_permissions_disabled: "orgPermissions",
  email_change_disabled: "emailChange",
  oauth_disabled: "oauth",
  sign_in_method_disabled: "signInMethod",
  http_disabled: "http",
};

export const FEATURE_HINTS: Readonly<Record<DisabledFeature, string>> = {
  registration: "email/password registration (RegistrationConfig.EmailPassword)",
  invites: "invite signup (RegistrationConfig.InviteSignup)",
  oauth: "OAuth (AuthenticationConfig.OAuth and at least one provider)",
  organizations: "organizations (WithOrganizations)",
  emailChange: "email changes (SecurityConfig.AllowEmailChange)",
  appPermissions: "application permissions (WithAppPermissions)",
  appPermissionManagement: "application permission management (AppPermissionsConfig.EnabledManagementHTTP)",
  orgPermissions: "organization permissions (WithOrgPermissions)",
  orgPermissionManagement: "organization permission management (OrgPermissionsConfig.EnabledManagementHTTP)",
  signInMethod: "this sign-in method (AuthenticationConfig)",
  http: "the browser HTTP transport (WithTransport)",
};

export function disabledMessage(feature: DisabledFeature, source: "server" | "client"): string {
  const hint = FEATURE_HINTS[feature];
  return source === "server"
    ? `The go-auth server has ${hint} turned off. Enable it in the backend configuration, or stop calling it from this client.`
    : `${hint} is disabled in this client's \`features\` configuration.`;
}
