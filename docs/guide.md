# RBAC authorization and extensions

[Back to overview](../README.md)

Add `Box::new(RbacPlugin::core())` to `Product::plugins()`. PostgreSQL, `Session`, the application's `RoleModel`, and the host's `StaticPermissions` registry are required.

The static module declares actions in its `Plugin` implementation:

```rust
fn permissions(&self) -> &'static [svod_kernel::plugin::Permission] {
    use svod_kernel::plugin::Permission;
    const ACTIONS: &[Permission] = &[Permission::new("reports.read", "Read reports")];
    ACTIONS
}
```

In the handler, call `svod_plugin_rbac::authorize(&state, &user, "reports.read", &report_id).await?`. Each key belongs to one module. `admin` is reserved for the application model; `integrations.` is reserved for dynamic packages. Without PluginHost, only permissions from enabled static modules are available.

`GET /rbac/permissions` returns the key catalog to an administrator. A user gets a map of their permissions via `GET /rbac/me/permissions?scope=<id>`. An unknown or disabled key cannot be assigned, but an existing assignment can be revoked. Keys and resource permissions are checked separately: for a connection with `scope = "demo"`, permission for `other` does not apply. `*` covers only connections where the key is active.

`authorize` checks assignments in PostgreSQL: a role is assigned to a user by stable UID or group, and a role's permission is set for a specific resource or for `*`. Without an assignment, `authorize` returns `Forbidden`, while `allowed_scopes` returns an empty set. `allowed_scopes` returns `None` if access is unrestricted for that action, or `Some(set)` with allowed resource IDs (possibly empty). Without registered RBAC, both checks return an error.

A guest and a user without a UID are denied access. With RBAC connected, the `admin` capability bypasses assigned grants and scope filters, but the action must still be active for the resource. The other `RoleModel` capabilities do not replace RBAC assignments. `AuthUser::can` and `clearance` still check the application model, not assignments. For service UIDs, `authorize_service` considers only explicit local assignments, excluding application role permissions and directory groups.

Before switching from product capability checks, grant the missing permissions and verify access using stable UIDs. Existing grants are preserved; there is no need to change product roles or reissue tokens.

The administrator reads the current roles, groups, and grants in a single request, `GET /rbac/policy`. Each `grants` entry can be used with `POST /rbac/revocations`. Built-in product roles are not included in this list.

## Extensions

Register extensions separately after `RbacPlugin::core()`.

### Directory group snapshot

Pass `RbacDirectoryPlugin` a file path and a mapping from directory group identifiers to local RBAC groups:

```rust
let directory = RbacDirectoryPlugin::file(
    "/etc/product/directory.json",
    [("directory-team-42".into(), "reviewers".into())].into(),
)?;
let plugins: Vec<Box<dyn svod_kernel::plugin::Plugin>> =
    vec![Box::new(RbacPlugin::core()), Box::new(directory)];
```

```json
{
  "users": [
    {"uid": "id-alice", "groups": ["directory-team-42"]},
    {"uid": "id-bob", "groups": []}
  ]
}
```

Use `AuthUser::uid()`, not the login: it must refer to the same account after a rename. Unmapped groups are ignored. Directory membership grants access only after an administrator assigns the local group a role with the required permissions. The extension does not create roles, change product capabilities, or grant `admin`.

The file is read at startup and on the administrator's request, `POST /api/v1/rbac/directory/refresh`, with no body. Publish a complete snapshot by atomically replacing the file. Remove a user from the snapshot, remove a group from their list, or provide `{"users":[]}` to revoke the corresponding directory membership. Updates are applied as a whole: if an error occurs, the previous snapshot remains in effect; at startup, an error stops the launch. If multiple application instances use one database, provide them with the same snapshot and group mapping.

Manual grants are stored separately. They can be revoked using `POST /rbac/revocations`, but this does not change the directory snapshot. `GET /rbac/policy` still returns only grants managed by the RBAC API. Without the extension, the saved snapshot is not used for checks, and the refresh route is absent from the running server's API and OpenAPI.

### Additional resource policy

Register `ScopePolicyPlugin` with a `ScopePolicy` implementation. The built-in `ClearanceScopePolicy` sets a user's minimum `clearance` by resource identifier and action:

```rust
let clearance = ClearanceScopePolicy::new(
    [("queries.execute".into(), [("dataset-a".into(), 2)].into())].into(),
)?;
let plugin = ScopePolicyPlugin::new(clearance);
```

The user must still have RBAC permission for the action. In the example, `queries.execute` is allowed only for `dataset-a`, and only with a clearance of at least 2. This policy does not restrict other actions. `authorize` and `allowed_scopes` apply the same filter; `None` from the filter implementation leaves the RBAC decision unchanged, while an empty set denies all resources for the action. The product administrator bypasses the additional scope filter but must still use an active permission. The extension adds no HTTP routes.

## Provisioning a resource grant

Suppose a static plugin has registered `reports.read`, and the application identifies a report by `report-42`. The user must already have an identity recognized by the product's session provider. In an authenticated administrator session, perform these requests (include the configured CSRF header for state-changing requests when using managed sessions).

1. `PUT /api/v1/rbac/roles/report-reader` with no body. A successful response is HTTP 204.
2. `POST /api/v1/rbac/grants`, JSON:

   ```json
   {"kind":"permission","role":"report-reader","action":"reports.read","scope":"report-42"}
   ```

3. Assign that role to the account using its stable UID (here an illustrative string). Replace it with the actual UID:

   ```json
   {"kind":"user_role","uid":"account-42","role":"report-reader"}
   ```

   Send this body to the same grants endpoint. Alternatively, create a group with `PUT /api/v1/rbac/groups/reviewers`. Send the two following objects as separate POST requests to the grants endpoint:

   ```json
   {"kind":"group_role","group":"reviewers","role":"report-reader"}
   ```

   ```json
   {"kind":"membership","uid":"account-42","group":"reviewers"}
   ```

4. In the member's session, inspect `GET /api/v1/rbac/me/permissions?scope=report-42`. The handler must still call `authorize` when executing a protected operation.
5. To revoke access, send the matching grant object to `POST /api/v1/rbac/revocations` and verify the resulting policy and access. If the same role is assigned via multiple paths, revoking one path does not necessarily remove effective permission.

Use explicit resource scopes by default. A wildcard grant can apply to future scopes where the permission becomes active. Do not select `*` merely to make a handler error disappear.

## Choosing the check

| Rust API | Use |
| --- | --- |
| `authorize(state, user, action, scope)` | Permit a single resource operation, or return an authorization error |
| `authorize_all(state, user, scope, required)` | Require multiple permission keys (empty list is satisfied) |
| `allowed_scopes(state, user, action)` | Compute an optional filter for resource listing |
| `PermissionSet::load(state, user)` | Create one request-local permission view for discovery/UI; recheck current assignments when executing |
| `service_actor(instance)` / `authorize_service(state, uid, action, scope)` | Internal plugin service identities; check explicitly assigned local permissions |

Resource scopes, roles and group names use 1–128 ASCII letters, digits, dots, underscores or hyphens; wildcard scope is a grant special case, not a normal resource ID. Built-in role names cannot be reused as locally managed role names. Guests and accounts with no stable UID cannot receive access through interactive checks.

## Operations

No RBAC-specific environment configuration is required by the core. The host supplies PostgreSQL via its storage configuration and the application selects the plugins. If the module is disabled, application handlers must not replace failed RBAC checks with unconditional access. Resource access is additive across direct and group role assignments; the scope-policy extension can reduce but cannot grant access. Verify missing keys and scope mismatches before changing assignments. The role and group policy is persisted in the plugin's own PostgreSQL tables; the host applies the [migrations](../migrations).
