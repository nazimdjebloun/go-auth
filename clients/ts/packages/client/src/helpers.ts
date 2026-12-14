import type { PasswordPolicy } from "./config.js";
import type { SignOutReason } from "./store/index.js";

/**
 * The message go-auth would answer `password_weak` with for `password`, or
 * `null` when the password passes. It runs the server's checks (length in
 * Unicode code points, then the required character classes), so a form can
 * show the error before sending. Pass the generated config's
 * `authentication.passwordPolicy`; without a policy it returns `null`, since
 * only the server knows its rules then.
 *
 * ```ts
 * const problem = validatePassword(password, goAuthConfig.authentication.passwordPolicy);
 * // or: goAuth.validatePassword(password)
 * ```
 *
 * The server checks again on every request.
 */
export function validatePassword(password: string, policy: PasswordPolicy | null | undefined): string | null {
  if (!policy) return null;
  const length = [...password].length;
  if (length < policy.minLength) return `Password must be at least ${policy.minLength} characters`;
  if (length > policy.maxLength) return `Password must be no more than ${policy.maxLength} characters`;

  // The same classes as Go's unicode.IsUpper/IsLower/IsLetter/IsDigit/IsPunct/IsSymbol.
  const hasUpper = /\p{Lu}/u.test(password);
  const hasLetter = /\p{L}/u.test(password);
  const hasDigit = /\p{Nd}/u.test(password);
  const hasSpecial = /[\p{P}\p{S}]/u.test(password);

  const missing: string[] = [];
  if (policy.requireUppercase && !hasUpper) missing.push("an uppercase letter");
  if (policy.requireLetter && !hasLetter) missing.push("a letter");
  if (policy.requireDigit && !hasDigit) missing.push("a digit");
  if (policy.requireSpecial && !hasSpecial) missing.push("a special character");
  if (missing.length === 0) return null;
  return `Password must be at least ${policy.minLength} characters with ${missing.join(", ")}`;
}

/**
 * A same-site path to navigate to after sign-in, or `fallback`. Use it on any
 * `?next=` or `returnTo` value that came through a URL: it accepts paths on
 * this site (`/teams?tab=1`) and absolute URLs on the current origin, and
 * rejects everything that could leave the site (`//evil.example`,
 * `https://evil.example`, `/\evil.example`, `javascript:`).
 *
 * ```ts
 * navigate(safeRedirect(searchParams.get("next"), "/dashboard"));
 * ```
 */
export function safeRedirect(target: string | null | undefined, fallback = "/"): string {
  if (typeof target !== "string" || target === "") return fallback;
  // Browsers treat a backslash like a slash and strip tabs and newlines.
  // eslint-disable-next-line no-control-regex -- matching control characters is the point
  if (/[\\\u0000-\u001f]/.test(target)) return fallback;
  if (target.startsWith("/")) return target.startsWith("//") ? fallback : target;
  const origin = (globalThis as { location?: { origin?: string } }).location?.origin;
  if (!origin || origin === "null") return fallback;
  try {
    const url = new URL(target);
    return url.origin === origin ? url.pathname + url.search + url.hash : fallback;
  } catch {
    return fallback;
  }
}

/** Message overrides for {@link signOutMessage}; `null` silences a reason. */
export type SignOutMessages = { readonly [R in SignOutReason]?: string | null };

const SIGN_OUT_MESSAGES: Readonly<Record<SignOutReason, string | null>> = {
  // The user asked for these in this tab: nothing to explain.
  logout: null,
  revoked: null,
  expired: "Your session ended. Sign in again.",
  banned: "This account is banned.",
  account_deleted: "Your account was deleted.",
  email_changed: "Your email address changed. Sign in with the new address.",
  remote: "You signed out in another tab.",
};

/**
 * A sentence telling the user why they were signed out, or `null` when there
 * is nothing to say (they signed out themselves). For the client's `signedOut`
 * event:
 *
 * ```ts
 * createGoAuthClient({
 *   baseUrl: "/api",
 *   on: { signedOut: ({ reason }) => { const m = signOutMessage(reason); if (m) toast(m); } },
 * });
 * ```
 */
export function signOutMessage(reason: SignOutReason, messages?: SignOutMessages): string | null {
  const custom = messages?.[reason];
  if (custom !== undefined) return custom;
  return SIGN_OUT_MESSAGES[reason] ?? null;
}

/**
 * An organization slug made from a name, following go-auth's rule: a DNS
 * label of 1 to 63 lowercase letters, digits and hyphens, not starting or
 * ending with a hyphen. Accents are dropped (`"Équipe Ünü"` → `"equipe-unu"`).
 * Returns `""` when the name has nothing usable (`orgs.create` then picks
 * one). `orgs.create` uses it when `slug` is left out.
 */
export function orgSlug(name: string): string {
  return name
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+/, "")
    .slice(0, 63)
    .replace(/-+$/, "");
}
