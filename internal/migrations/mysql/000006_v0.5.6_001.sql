-- goauth:statement
CREATE TABLE goauth_org_permission_backup AS SELECT p.id,p.permission_key,p.name,p.description,p.is_enabled,p.is_system,p.revision,p.created_at,p.updated_at FROM org_permissions p JOIN (SELECT permission_key, MIN(CAST(id AS CHAR)) AS retained_id FROM org_permissions GROUP BY permission_key) x ON p.permission_key=x.permission_key AND CAST(p.id AS CHAR)=x.retained_id;

-- goauth:statement
CREATE TABLE goauth_org_grant_backup AS SELECT g.org_id,g.role_id,n.id AS permission_id,g.granted_by,g.created_at FROM org_role_permissions g JOIN org_permissions p ON p.id=g.permission_id JOIN goauth_org_permission_backup n ON n.permission_key=p.permission_key;

-- goauth:statement
DROP TABLE org_role_permissions;

-- goauth:statement
DROP TABLE org_permissions;

-- goauth:statement
CREATE TABLE IF NOT EXISTS org_permissions (
    id VARCHAR(36) PRIMARY KEY,
    permission_key VARCHAR(160) COLLATE utf8mb4_bin NOT NULL,
    name VARCHAR(120) NOT NULL,
    description TEXT NOT NULL,
    is_enabled BOOLEAN NOT NULL DEFAULT true,
    is_system BOOLEAN NOT NULL DEFAULT false,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at DATETIME(6) NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    UNIQUE (permission_key),
    CHECK (NOT is_system OR is_enabled),
    CONSTRAINT org_permissions_namespace_owner CHECK (is_system = (substr(permission_key, 1, 11) = 'goauth.org.'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- goauth:statement
INSERT INTO org_permissions (id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at FROM goauth_org_permission_backup;

-- goauth:statement
CREATE TABLE IF NOT EXISTS org_role_permissions (
    org_id VARCHAR(36) NOT NULL,
    role_id VARCHAR(36) NOT NULL,
    permission_id VARCHAR(36) NOT NULL,
    granted_by VARCHAR(36),
    created_at DATETIME(6) NOT NULL,
    PRIMARY KEY (org_id, role_id, permission_id),
    FOREIGN KEY (org_id, role_id) REFERENCES org_roles(org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (permission_id) REFERENCES org_permissions(id) ON DELETE RESTRICT,
    FOREIGN KEY (granted_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT org_id,role_id,permission_id,granted_by,created_at FROM goauth_org_grant_backup;

-- goauth:statement
DROP TABLE goauth_org_grant_backup;

-- goauth:statement
DROP TABLE goauth_org_permission_backup;

-- goauth:statement
CREATE INDEX idx_org_role_permissions_permission ON org_role_permissions(org_id,permission_id,role_id);

-- goauth:statement
CREATE TABLE IF NOT EXISTS app_permission_defaults (
    permission_id VARCHAR(36) NOT NULL,
    system_key VARCHAR(40) NOT NULL,
    PRIMARY KEY (permission_id, system_key),
    FOREIGN KEY (permission_id) REFERENCES app_permissions(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- goauth:statement
CREATE TABLE IF NOT EXISTS org_permission_defaults (
    permission_id VARCHAR(36) NOT NULL,
    system_key VARCHAR(40) NOT NULL,
    PRIMARY KEY (permission_id, system_key),
    FOREIGN KEY (permission_id) REFERENCES org_permissions(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- goauth:statement
CREATE TABLE IF NOT EXISTS permission_catalog_lock (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    fingerprint VARCHAR(64) NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- goauth:statement
INSERT INTO permission_catalog_lock(id) VALUES (1);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '58868216-8bfd-52c6-bf75-36b28ee9edba','goauth.org.invites.create','Create invitations','Create invitations within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.invites.create');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.invites.create';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.invites.create' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '18f1e973-a1a8-5aa2-ac69-1edba052c870','goauth.org.invites.delete','Delete invitations','Delete invitations within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.invites.delete');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.invites.delete';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.invites.delete' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '422152e1-5501-560f-bddd-370fc57996d5','goauth.org.invites.read','Read invitations','Read invitations within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.invites.read');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.invites.read';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.invites.read' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '19ba1431-5be6-5964-9117-05aea1c343f6','goauth.org.invites.resend','Resend invitations','Resend invitations within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.invites.resend');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.invites.resend';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.invites.resend' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '8c354918-bd6f-566f-a66a-4b72c7d1a419','goauth.org.members.create','Add members','Add members within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.members.create');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.members.create';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.members.create' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '63d3d711-df8e-5326-8a08-1b22cb00b41b','goauth.org.members.read','Read members','Read members within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.members.read');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.members.read';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.members.read' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'member' FROM org_permissions WHERE permission_key='goauth.org.members.read';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.members.read' WHERE r.system_key='member' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '8bcf2431-01f9-59ce-895a-690158e9eab2','goauth.org.members.remove','Remove members','Remove members within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.members.remove');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.members.remove';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.members.remove' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '34e4a341-8a3b-5307-a9c1-07d11ea2c81a','goauth.org.permissions.read','Read permissions','Read permissions within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.permissions.read');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.permissions.read';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.permissions.read' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '6229de02-4e76-5330-86f0-a8cc1828488b','goauth.org.organization.read','Read organization','Read organization within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.organization.read');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.organization.read';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.organization.read' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'member' FROM org_permissions WHERE permission_key='goauth.org.organization.read';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.organization.read' WHERE r.system_key='member' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT 'c9fc8965-8687-5647-bb18-6f0f7f8163de','goauth.org.roles.assign','Assign roles','Assign roles within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.roles.assign');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.roles.assign';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.roles.assign' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '4719f52b-58fe-53c9-ac86-919f7d797cdf','goauth.org.roles.read','Read roles','Read roles within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.roles.read');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.roles.read';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.roles.read' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);

-- goauth:statement
INSERT INTO org_permissions(id,permission_key,name,description,is_enabled,is_system,revision,created_at,updated_at) SELECT '845d509f-2677-531b-ac94-b9bf6b58f7fb','goauth.org.organization.update','Update organization','Update organization within this organization',true,true,1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP WHERE NOT EXISTS (SELECT 1 FROM org_permissions WHERE permission_key='goauth.org.organization.update');

-- goauth:statement
INSERT INTO org_permission_defaults(permission_id,system_key) SELECT id,'admin' FROM org_permissions WHERE permission_key='goauth.org.organization.update';

-- goauth:statement
INSERT INTO org_role_permissions(org_id,role_id,permission_id,granted_by,created_at) SELECT r.org_id,r.id,p.id,NULL,CURRENT_TIMESTAMP FROM org_roles r JOIN org_permissions p ON p.permission_key='goauth.org.organization.update' WHERE r.system_key='admin' AND NOT EXISTS (SELECT 1 FROM org_role_permissions g WHERE g.org_id=r.org_id AND g.role_id=r.id AND g.permission_id=p.id);
