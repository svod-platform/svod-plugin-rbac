CREATE TABLE asoc_rbac_directory_memberships (
    uid text NOT NULL,
    group_name text NOT NULL,
    PRIMARY KEY (uid, group_name)
);
