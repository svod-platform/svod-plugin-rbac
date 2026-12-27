# svod-plugin-rbac

Resource-scoped role-based access control for [SVOD](https://github.com/svod-platform). Assign users and groups to local roles, associate named permissions with resources, and enforce those permissions in product and plugin handlers.

## How authorization works

- Static plugins declare action keys. Dynamic integrations can supply scoped permissions through `PermissionSource`.
- Users and groups receive RBAC roles; a role receives an action on a resource or the wildcard `*`.
- Checks use stable user IDs, not usernames. Unknown and inactive permission keys are denied, including for product administrators.
- The application's built-in `RoleModel` remains distinct from database-managed roles. The built-in `admin` capability bypasses RBAC assignments; other built-in capabilities do not imply scoped grants.
- An optional directory snapshot contributes groups, and an optional scope policy further restricts resource access.

## Integration

Version 0.1.0, compatible with kernel 0.4. The plugin requires PostgreSQL, a session provider (such as [svod-plugin-auth](https://github.com/svod-platform/svod-plugin-auth)), the product's `RoleModel`, and the host's static permission catalog. It runs migrations when enabled by the host.

Clone the public source into sibling checkouts. The following three are sufficient to build the crate itself:

```sh
git clone https://github.com/svod-platform/svod-kernel.git
git clone https://github.com/svod-platform/svod-tracing.git
git clone https://github.com/svod-platform/svod-plugin-rbac.git
```

Add the dependency to your application's manifest (adjust the path to your checkout):

```toml
svod-plugin-rbac = { version = "0.1", path = "../svod-plugin-rbac" }
```

Include the core in `Product::plugins()` alongside your application's existing session provider and other plugins:

```rust
use svod_plugin_rbac::RbacPlugin;
use svod_kernel::plugin::Plugin;

let rbac: Box<dyn Plugin> = Box::new(RbacPlugin::core());
```

Declare an action in a plugin's `permissions()` implementation and check it in the server handler, before reading or mutating the requested resource:

```rust
fn permissions(&self) -> &'static [svod_kernel::plugin::Permission] {
    use svod_kernel::plugin::Permission;
    const ACTIONS: &[Permission] = &[Permission::new("reports.read", "Read reports")];
    ACTIONS
}
```

```rust
svod_plugin_rbac::authorize(&state, &user, "reports.read", &report_id).await?;
```

A sample administrative workflow and additional authorization APIs are documented in the [RBAC guide](docs/guide.md).

## HTTP API

All endpoints are relative to the SVOD host's `/api/v1`. Administrators manage roles, groups, grants and permission keys; authenticated users may inspect their own effective permissions.

| Method and path | Description |
| --- | --- |
| `GET /rbac/policy` | Read current roles, groups and grants |
| `GET /rbac/permissions` | List active permission definitions |
| `GET /rbac/me/permissions?scope=<id>` | Effective permission map for a resource |
| `PUT /rbac/roles/{role}` | Ensure a local role exists |
| `PUT /rbac/groups/{group}` | Ensure a local group exists |
| `POST /rbac/grants` | Add an assignment |
| `POST /rbac/revocations` | Remove an assignment |
| `POST /rbac/directory/refresh` | Refresh the optional directory snapshot |

## Development

Rust stable, edition 2024. Install libpq development headers (`libpq-dev` on Debian/Ubuntu). The repository includes a lockfile; run in this crate's directory with kernel and tracing in sibling directories:

```sh
cargo fmt --all -- --check
cargo test --locked
SVOD_TEST_DATABASE_URL=postgres://localhost/svod_test cargo test --locked -- --ignored
```

Create and use a dedicated test database for the ignored PostgreSQL tests. The integration tests use temporary tables.

See the [SVOD workspace setup and dependency map](https://github.com/svod-platform/.github/blob/main/docs/workspace.md) for the full source checkout.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Applications built on SVOD may optionally include the attribution **Powered by SVOD**.
