import { createOpenAPI } from 'fumadocs-openapi/server';
import document from '../openapi/openapi.json';

// The reference document go-auth publishes at openapi/openapi.json in the
// repository root: every route with every feature on. scripts/openapi.mjs
// copies it here (gitignored) before every dev, build and types:check.
export const openapi = createOpenAPI({
  input: ['./openapi/openapi.json'],
});

// Where the generated pages live in the go-auth tab of the sidebar.
const baseDir = '(go-auth)/api-reference';

interface Folder {
  title: string;
  icon?: string;
  /** Operation IDs, in the order a reader meets them. Each becomes a page named after it. */
  operations?: string[];
  /** Sub-folders, for folders that only group others. */
  folders?: string[];
}

// The sidebar of the reference. Operation IDs match the TypeScript SDK's
// method names (`signIn.email` is `goAuth.signIn.email`), so they double as
// page names. An operation missing here fails the build, so a new route
// cannot slip out of the sidebar.
const folders: Record<string, Folder> = {
  'sign-in': {
    title: 'Signing in',
    icon: 'LogIn',
    operations: [
      'csrf.token',
      'signUp.email',
      'signIn.email',
      'getSession',
      'signOut',
      'invites.lookup',
      'invites.signUp',
      'admin.signIn.email',
    ],
  },
  'two-factor': {
    title: 'Two-factor',
    icon: 'ShieldEllipsis',
    operations: [
      'twoFactor.verify',
      'twoFactor.resend',
      'twoFactor.requestChallenge',
      'twoFactor.enable',
      'twoFactor.disable',
    ],
  },
  account: {
    title: 'Account',
    icon: 'UserRound',
    operations: [
      'access.get',
      'account.changeName',
      'account.delete',
      'account.requestDeletion',
      'account.confirmDeletion',
    ],
  },
  email: {
    title: 'Email',
    icon: 'Mail',
    operations: [
      'email.verify',
      'email.resendVerification',
      'email.change.request',
      'email.change.confirm',
      'email.change.resend',
      'email.change.cancel',
    ],
  },
  password: {
    title: 'Password',
    icon: 'KeySquare',
    operations: [
      'password.change',
      'password.forgot',
      'password.reset',
      'password.requestSet',
      'password.confirmSet',
    ],
  },
  sessions: {
    title: 'Sessions',
    icon: 'MonitorSmartphone',
    operations: [
      'sessions.list',
      'sessions.refresh',
      'sessions.revoke',
      'sessions.revokeMany',
      'sessions.revokeOthers',
    ],
  },
  oauth: {
    title: 'OAuth',
    icon: 'KeyRound',
    operations: [
      'oauth.authorizationUrl',
      'oauth.callback',
      'oauth.callbackPost',
      'oauth.connected',
      'oauth.linkUrl',
      'oauth.unlink',
      'oauth.inviteUrl',
      'oauth.verifyInvite',
    ],
  },
  organizations: {
    title: 'Organizations',
    icon: 'Building2',
    operations: [
      'orgs.list',
      'orgs.count',
      'orgs.create',
      'orgs.get',
      'orgs.update',
      'orgs.delete',
      'orgs.leave',
      'orgs.setActive',
      'orgs.clearActive',
      'orgs.getAccess',
    ],
    folders: ['members', 'invites', 'roles'],
  },
  'organizations/members': {
    title: 'Members',
    operations: [
      'orgs.members.list',
      'orgs.members.count',
      'orgs.members.remove',
      'orgs.members.setFixedRole',
      'orgs.members.getRole',
      'orgs.members.setRole',
      'orgs.members.getAccess',
    ],
  },
  'organizations/invites': {
    title: 'Invites',
    operations: [
      'orgs.invites.list',
      'orgs.invites.count',
      'orgs.invites.create',
      'orgs.invites.resend',
      'orgs.invites.delete',
      'orgs.invites.accept',
    ],
  },
  'organizations/roles': {
    title: 'Roles and permissions',
    operations: [
      'orgs.roles.list',
      'orgs.roles.create',
      'orgs.roles.update',
      'orgs.roles.setPermissions',
      'orgs.roles.delete',
      'orgs.permissions.list',
      'orgs.permissions.library',
      'orgs.permissions.initialize',
    ],
  },
  admin: {
    title: 'Admin',
    icon: 'ShieldCheck',
    folders: ['users', 'sessions', 'organizations', 'invites', 'roles', 'audit-logs', 'stats'],
  },
  'admin/users': {
    title: 'Users',
    operations: [
      'admin.users.list',
      'admin.users.count',
      'admin.users.get',
      'admin.users.create',
      'admin.users.delete',
      'admin.users.ban',
      'admin.users.unban',
      'admin.users.bulkBan',
      'admin.users.bulkUnban',
      'admin.users.bulkDelete',
      'admin.users.bulkRevokeSessions',
      'admin.users.sessions.list',
      'admin.users.sessions.revoke',
      'admin.users.sessions.revokeAll',
      'admin.users.setFixedRole',
      'admin.users.getRole',
      'admin.users.setRole',
      'admin.users.getAccess',
      'admin.users.orgs.list',
      'admin.users.orgs.count',
      'admin.users.auditLogs.list',
      'admin.users.auditLogs.count',
    ],
  },
  'admin/sessions': {
    title: 'Sessions',
    operations: ['admin.sessions.list', 'admin.sessions.count'],
  },
  'admin/organizations': {
    title: 'Organizations',
    operations: [
      'admin.orgs.list',
      'admin.orgs.count',
      'admin.orgs.get',
      'admin.orgs.delete',
      'admin.orgs.members.list',
      'admin.orgs.members.count',
      'admin.orgs.members.add',
      'admin.orgs.members.setRole',
      'admin.orgs.members.remove',
    ],
  },
  'admin/invites': {
    title: 'Invites',
    operations: [
      'admin.invites.list',
      'admin.invites.count',
      'admin.invites.create',
      'admin.invites.resend',
      'admin.invites.revoke',
      'admin.invites.delete',
      'admin.invites.bulkSend',
      'admin.invites.bulkResend',
      'admin.invites.bulkRevoke',
      'admin.invites.bulkDelete',
    ],
  },
  'admin/roles': {
    title: 'Roles and permissions',
    operations: [
      'admin.roles.list',
      'admin.roles.create',
      'admin.roles.update',
      'admin.roles.setPermissions',
      'admin.roles.delete',
      'admin.permissions.list',
      'admin.permissions.library',
    ],
  },
  'admin/audit-logs': {
    title: 'Audit logs',
    operations: ['admin.auditLogs.list', 'admin.auditLogs.count'],
  },
  'admin/stats': {
    title: 'Stats',
    operations: ['admin.stats.get', 'admin.stats.registrations', 'admin.stats.logins'],
  },
};

const rootFolders = [
  'sign-in',
  'two-factor',
  'account',
  'email',
  'password',
  'sessions',
  'oauth',
  'organizations',
  'admin',
];

const folderOf = new Map<string, string>();
for (const [dir, folder] of Object.entries(folders)) {
  for (const id of folder.operations ?? []) folderOf.set(id, dir);
}

type OpenAPISource = Awaited<ReturnType<typeof openapi.staticSource>>;
type SourceFile = OpenAPISource['files'][number];

export async function openapiSource(): Promise<OpenAPISource> {
  const source = await openapi.staticSource({
    baseDir,
    per: 'operation',
    groupBy(entry) {
      const id = entry.type === 'operation' ? operationId(entry.item.path, entry.item.method) : undefined;
      const folder = id ? folderOf.get(id) : undefined;
      if (!folder) {
        throw new Error(`[openapi] operation "${id ?? entry.info.title}" has no sidebar folder; add it to lib/openapi.ts`);
      }
      return folder;
    },
  });

  const meta: SourceFile[] = [
    {
      type: 'meta',
      path: `${baseDir}/meta.json`,
      data: { title: 'API Reference', icon: 'Braces', pages: ['index', ...rootFolders] },
    },
  ];
  for (const [dir, folder] of Object.entries(folders)) {
    meta.push({
      type: 'meta',
      path: `${baseDir}/${dir}/meta.json`,
      data: {
        title: folder.title,
        icon: folder.icon,
        pages: [...(folder.operations ?? []), ...(folder.folders ?? [])],
      },
    });
  }

  return { files: [...source.files, ...meta] };
}

function operationId(path: string, method: string): string | undefined {
  const paths = document.paths as Record<string, Record<string, { operationId?: string }>>;
  return paths[path]?.[method.toLowerCase()]?.operationId;
}
