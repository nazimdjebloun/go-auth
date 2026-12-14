"use client";
// A client module, so a Server Component can render <Can> with plain props.
import { makeCan } from "./access.js";

/**
 * Shows `children` only when the signed-in user has the permission: an app
 * permission, an org permission when `orgId` is given, or what go-auth's
 * route for a client method requires (`action`).
 *
 * ```tsx
 * <Can permission="goauth.app.roles.create">
 *   <Button>New role</Button>
 * </Can>
 * <Can orgId={orgId} permission="projects.manage" fallback={<p>Read only</p>}>
 *   <NewProjectForm />
 * </Can>
 * <Can action={goAuth.admin.users.ban}>
 *   <BanButton />
 * </Can>
 * <Can action={goAuth.orgs.update} orgId={orgId}>
 *   <RenameOrg />
 * </Can>
 * ```
 *
 * The keys are plain strings here; `goAuth.Can` (and `goAuth.useCan(...)`)
 * checks them against the generated config. It hides UI; the server still
 * checks every request.
 */
export const Can = makeCan();
