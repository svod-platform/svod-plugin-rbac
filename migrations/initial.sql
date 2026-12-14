CREATE TABLE asoc_rbac_roles (
    name text PRIMARY KEY
);

CREATE TABLE asoc_rbac_groups (
    name text PRIMARY KEY
);

CREATE TABLE asoc_rbac_memberships (
    uid text NOT NULL,
    group_name text NOT NULL REFERENCES asoc_rbac_groups(name) ON DELETE CASCADE,
    PRIMARY KEY (uid, group_name)
);
CREATE INDEX ON asoc_rbac_memberships (group_name);

CREATE TABLE asoc_rbac_user_roles (
    uid text NOT NULL,
    role_name text NOT NULL REFERENCES asoc_rbac_roles(name) ON DELETE CASCADE,
    PRIMARY KEY (uid, role_name)
);
CREATE INDEX ON asoc_rbac_user_roles (role_name);

CREATE TABLE asoc_rbac_group_roles (
    group_name text NOT NULL REFERENCES asoc_rbac_groups(name) ON DELETE CASCADE,
    role_name text NOT NULL REFERENCES asoc_rbac_roles(name) ON DELETE CASCADE,
    PRIMARY KEY (group_name, role_name)
);
CREATE INDEX ON asoc_rbac_group_roles (role_name);

CREATE TABLE asoc_rbac_permissions (
    role_name text NOT NULL REFERENCES asoc_rbac_roles(name) ON DELETE CASCADE,
    action text NOT NULL,
    scope text NOT NULL,
    PRIMARY KEY (role_name, action, scope)
);
