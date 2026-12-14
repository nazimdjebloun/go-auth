import type { Feature } from "./features.js";
import type { AppLibraryPermissionKey, OrgLibraryPermissionKey } from "./generated/permissions.js";

/** One permission the backend declares with `permission.App` or `permission.Org`. */
export interface PermissionDeclaration {
  readonly key: string;
  readonly name: string;
  readonly description: string;
  /** Built-in roles that receive it by default, such as `"org:admin"` or `"app:user"`. */
  readonly defaultFor: readonly string[];
}

/**
 * The checks go-auth runs on every new password (`SecurityConfig.PasswordPolicy`,
 * resolved). `validatePassword` runs the same checks in the browser.
 */
export interface PasswordPolicy {
  /** Fewest characters (Unicode code points). */
  readonly minLength: number;
  /** Most characters (Unicode code points). */
  readonly maxLength: number;
  readonly requireLetter: boolean;
  readonly requireUppercase: boolean;
  readonly requireDigit: boolean;
  readonly requireSpecial: boolean;
}

/**
 * go-auth's cookie names (`BrowserConfig.Cookies`, resolved). Names only: the
 * values stay HttpOnly. `@go-auth/ssr` reads them to find the session in an
 * incoming request, and a client with server-side `cookies` sends the CSRF
 * cookie's value as its token instead of requesting one first.
 */
export interface GoAuthCookieNames {
  readonly session: string;
  readonly refresh: string;
  readonly adminSession: string;
  readonly adminRefresh: string;
  /** The CSRF token cookie; absent in configs generated from a go-auth release before v0.5.8. */
  readonly csrf?: string | undefined;
  /** The admin client's CSRF token cookie; absent like `csrf`. */
  readonly adminCsrf?: string | undefined;
}

/**
 * The client-safe part of the backend's go-auth configuration. Generate it
 * from the Go config instead of writing it by hand:
 *
 * ```sh
 * go run ./cmd/describe | npx go-auth generate --out src/go-auth.config.ts
 * ```
 *
 * where `cmd/describe` prints `json.Marshal(cfg.Describe())`. Pass the
 * generated object to `createGoAuthClient({ config })`: it sets the client's
 * features and types every `can()` check with the declared permission keys.
 */
export interface GoAuthConfig {
  /** Which optional go-auth features the backend serves. */
  readonly features: { readonly [K in Feature]: boolean };
  /** Sign-in and sign-up policy. */
  readonly authentication: {
    readonly emailPassword: boolean;
    readonly oauth: boolean;
    /** Registered OAuth provider names, such as `"github"`. They type `oauth.start({ provider })`. */
    readonly oauthProviders: readonly string[];
    readonly publicRegistration: boolean;
    readonly inviteSignup: boolean;
    readonly requireEmailVerification: boolean;
    /** Every sign-in needs an emailed code. */
    readonly requireEmail2FA: boolean;
    /**
     * The password rules, for checking a form before it is sent. Absent in
     * configs generated from a go-auth release that does not report them.
     */
    readonly passwordPolicy?: PasswordPolicy | undefined;
  };
  /** go-auth's cookie names; absent in configs generated before they were included. */
  readonly cookies?: GoAuthCookieNames | undefined;
  /** App permissions the backend declares (go-auth's built-ins are not listed). */
  readonly appPermissions: readonly PermissionDeclaration[];
  /** Org permissions the backend declares (go-auth's built-ins are not listed). */
  readonly orgPermissions: readonly PermissionDeclaration[];
}

/** The OAuth provider names of a generated config (any string without one). */
export type ProviderOf<C> = C extends GoAuthConfig ? C["authentication"]["oauthProviders"][number] : string;

type DeclaredKey<L> = L extends readonly { readonly key: infer K extends string }[] ? K : never;

/** App permission keys of a generated config: the declared ones plus go-auth's built-ins. Any string without a config. */
export type AppPermissionKeyOf<C> = C extends GoAuthConfig ? DeclaredKey<C["appPermissions"]> | AppLibraryPermissionKey : string;

/** Org permission keys of a generated config: the declared ones plus go-auth's built-ins. Any string without a config. */
export type OrgPermissionKeyOf<C> = C extends GoAuthConfig ? DeclaredKey<C["orgPermissions"]> | OrgLibraryPermissionKey : string;
