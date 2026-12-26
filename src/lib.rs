use std::{collections::HashSet, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
};
use diesel::{
    QueryResult, QueryableByName,
    result::{DatabaseErrorKind, Error},
    sql_query,
    sql_types::{Array, Bool, Record, Text},
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde::{Deserialize, Serialize};
use svod_kernel::{
    AppState,
    authz::{RoleDef, RoleModel, caps},
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    migrations::Migration,
    platform::{Platform, Port},
    plugin::{Plugin, PluginDep, PluginManifest, StaticPermissions},
    session::{CurrentUser, Session},
    storage::{PgPool, Storage, internal},
};
use utoipa::{OpenApi, ToSchema};

mod directory;
mod scope_policy;

pub use directory::RbacDirectoryPlugin;
use permissions::Catalog;
pub use permissions::{
    PermissionDefinition, PermissionInfo, PermissionOwner, PermissionSet, PermissionSnapshot,
    PermissionSource, authorize_all,
};
pub use scope_policy::{ClearanceScopePolicy, ScopePolicy, ScopePolicyPlugin};

pub struct RbacPlugin(());

impl RbacPlugin {
    /// Resource assignment checks and management without additional extensions.
    pub const fn core() -> Self {
        Self(())
    }
}

struct Policy {
    pool: PgPool,
}

svod_kernel::port!(Policy, "RbacPolicy");

const RBAC_DEP: PluginDep = PluginDep {
    id: "rbac",
    version: env!("CARGO_PKG_VERSION"),
};

const MIGRATIONS: &[Migration] = &[
    Migration::new("0001_initial", include_str!("../migrations/initial.sql")),
    Migration::new(
        "0002_svod_names",
        include_str!("../migrations/svod_names.sql"),
    ),
];

pub fn role_model() -> RoleModel {
    RoleModel {
        roles: vec![
            RoleDef {
                id: "anonymous",
                label_ru: "Guest",
                label_en: "Anonymous",
                caps: &[],
                clearance: 0,
            },
            RoleDef {
                id: "member",
                label_ru: "Member",
                label_en: "Member",
                caps: &[],
                clearance: 1,
            },
            RoleDef {
                id: "admin",
                label_ru: "Administrator",
                label_en: "Administrator",
                caps: &[caps::ADMIN],
                clearance: u8::MAX,
            },
        ],
        anonymous: "anonymous",
        default: "member",
    }
}

#[async_trait::async_trait]
impl Plugin for RbacPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "rbac",
            name: "Role-based access control",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            deps: &[],
            default_enabled: true,
            requires: &[
                Storage::NAME,
                <dyn Session>::NAME,
                RoleModel::NAME,
                StaticPermissions::NAME,
            ],
            provides: &[Policy::NAME],
            features: &["rbac"],
        }
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        let pool = platform
            .get::<Storage>()
            .and_then(|store| store.pool().cloned())
            .ok_or_else(|| anyhow::anyhow!("RBAC requires PostgreSQL"))?;
        platform.provide(Arc::new(Policy { pool }));
        Ok(())
    }

    fn migrations(&self) -> &'static [Migration] {
        MIGRATIONS
    }

    fn routes(&self) -> Router<AppState> {
        Router::new()
            .route("/rbac/policy", get(read_policy))
            .route("/rbac/permissions", get(permissions::permissions))
            .route("/rbac/me/permissions", get(permissions::effective))
            .route("/rbac/roles/{role}", put(create_role))
            .route("/rbac/groups/{group}", put(create_group))
            .route("/rbac/grants", post(grant))
            .route("/rbac/revocations", post(revoke))
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        Some(Api::openapi())
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        read_policy,
        permissions::permissions,
        permissions::effective,
        create_role,
        create_group,
        grant,
        revoke
    ),
    components(schemas(Grant, PolicyView, PermissionInfo, PermissionOwner))
)]
struct Api;

enum Access {
    Admin,
    Assigned {
        policy: Arc<Policy>,
        limit: Option<HashSet<String>>,
    },
}

async fn access(state: &AppState, user: &AuthUser, action: &str) -> ApiResult<Access> {
    if user.uid().is_empty() || user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    let policy = policy(state)?;
    if user.can(caps::ADMIN) {
        return Ok(Access::Admin);
    }
    let limit = match state.get::<dyn ScopePolicy>() {
        Some(guard) => guard.allowed_scopes(user, action).await?,
        None => None,
    };
    Ok(Access::Assigned { policy, limit })
}

pub async fn authorize(
    state: &AppState,
    user: &AuthUser,
    action: &str,
    scope: &str,
) -> ApiResult<()> {
    let access = access(state, user, action).await?;
    if !Catalog::current(state)?.active(action, scope) {
        return Err(AppError::Forbidden);
    }
    let Access::Assigned { policy, limit } = access else {
        return Ok(());
    };
    if limit.is_some_and(|scopes| !scopes.contains(scope)) {
        return Err(AppError::Forbidden);
    }
    let mut conn = policy.pool.get().await.map_err(internal)?;
    if permits(
        &mut conn,
        user.uid(),
        action,
        scope,
        use_directory(state, user),
    )
    .await
    .map_err(internal)?
    {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// This subject exists only inside the host; it has no login, directory roles or capabilities.
pub fn service_actor(instance: impl std::fmt::Display) -> AuthUser {
    let uid = format!("plugin:{instance}");
    AuthUser {
        sub: uid.clone(),
        name: uid.clone(),
        uid,
        role: svod_kernel::domain::access::Role::new("service"),
        model: Some(Arc::new(RoleModel {
            roles: vec![],
            anonymous: "anonymous",
            default: "service",
        })),
    }
}

/// Service identities have only explicit local grants, never a user's role or directory entry.
pub async fn authorize_service(
    state: &AppState,
    uid: &str,
    action: &str,
    scope: &str,
) -> ApiResult<()> {
    let policy = policy(state)?;
    if !valid_identity(uid) || !Catalog::current(state)?.active(action, scope) {
        return Err(AppError::Forbidden);
    }
    let mut conn = policy.pool.get().await.map_err(internal)?;
    if permits(&mut conn, uid, action, scope, false)
        .await
        .map_err(internal)?
    {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

macro_rules! assigned {
    ($prefix:literal, $suffix:literal, $directory:expr) => {{
        macro_rules! query {
            ($extra:literal) => {
                concat!(
                    $prefix,
                    "FROM (
                        SELECT role_name FROM svod_rbac_user_roles WHERE uid = $1
                        UNION ALL
                        SELECT gr.role_name FROM svod_rbac_memberships m
                            JOIN svod_rbac_group_roles gr ON gr.group_name = m.group_name WHERE m.uid = $1",
                    $extra,
                    ") AS assigned JOIN svod_rbac_permissions p USING (role_name)",
                    $suffix
                )
            };
        }
        if $directory {
            query!(
                " UNION ALL SELECT gr.role_name FROM svod_rbac_directory_memberships m
                    JOIN svod_rbac_group_roles gr ON gr.group_name = m.group_name WHERE m.uid = $1"
            )
        } else {
            query!("")
        }
    }};
}

mod permissions;

fn use_directory(state: &AppState, user: &AuthUser) -> bool {
    !user.uid().starts_with("plugin:") && state.get::<directory::DirectorySource>().is_some()
}

/// Actual memberships only. Administrator privileges do not imply membership of private groups.
pub async fn groups(
    state: &AppState,
    user: &AuthUser,
) -> ApiResult<std::collections::BTreeSet<String>> {
    if user.is_guest() || user.uid().is_empty() {
        return Err(AppError::Unauthorized);
    }
    #[derive(QueryableByName)]
    struct Membership {
        #[diesel(sql_type = Text)]
        group_name: String,
    }
    let source = if use_directory(state, user) {
        "SELECT group_name FROM svod_rbac_memberships WHERE uid=$1
         UNION ALL SELECT group_name FROM svod_rbac_directory_memberships WHERE uid=$1"
    } else {
        "SELECT group_name FROM svod_rbac_memberships WHERE uid=$1"
    };
    let mut db = policy(state)?.pool.get().await.map_err(internal)?;
    let rows = sql_query(source)
        .bind::<Text, _>(user.uid())
        .load::<Membership>(&mut db)
        .await
        .map_err(internal)?;
    Ok(rows.into_iter().map(|row| row.group_name).collect())
}

/// For lists: None permits all resources; an empty set permits none. Call `authorize` again before
/// executing the request.
pub async fn allowed_scopes(
    state: &AppState,
    user: &AuthUser,
    action: &str,
) -> ApiResult<Option<HashSet<String>>> {
    #[derive(QueryableByName)]
    struct Scope {
        #[diesel(sql_type = Text)]
        scope: String,
    }

    let access = access(state, user, action).await?;
    let active = Catalog::current(state)?.scopes(action);
    let Access::Assigned { policy, limit } = access else {
        return Ok(active);
    };
    let limit = match (active, limit) {
        (Some(mut active), Some(limit)) => {
            active.retain(|scope| limit.contains(scope));
            Some(active)
        }
        (active, limit) => active.or(limit),
    };
    if limit.as_ref().is_some_and(HashSet::is_empty) {
        return Ok(limit);
    }
    let mut conn = policy.pool.get().await.map_err(internal)?;
    let rows = sql_query(assigned!(
        "SELECT DISTINCT p.scope ",
        " WHERE p.action = $2",
        use_directory(state, user)
    ))
    .bind::<Text, _>(user.uid())
    .bind::<Text, _>(action)
    .load::<Scope>(&mut conn)
    .await
    .map_err(internal)?;
    if rows.iter().any(|r| r.scope == "*") {
        return Ok(limit);
    }
    Ok(Some(
        rows.into_iter()
            .map(|r| r.scope)
            .filter(|scope| limit.as_ref().is_none_or(|scopes| scopes.contains(scope)))
            .collect(),
    ))
}

fn policy(state: &Platform) -> ApiResult<Arc<Policy>> {
    state
        .get::<Policy>()
        .ok_or_else(|| AppError::Internal("RBAC policy unavailable".into()))
}

async fn permits(
    conn: &mut AsyncPgConnection,
    uid: &str,
    action: &str,
    scope: &str,
    directory: bool,
) -> QueryResult<bool> {
    #[derive(QueryableByName)]
    struct Decision {
        #[diesel(sql_type = Bool)]
        allowed: bool,
    }

    sql_query(assigned!(
        "SELECT EXISTS (SELECT 1 ",
        " WHERE p.action = $2 AND p.scope IN ($3, '*')) AS allowed",
        directory
    ))
    .bind::<Text, _>(uid)
    .bind::<Text, _>(action)
    .bind::<Text, _>(scope)
    .get_result::<Decision>(conn)
    .await
    .map(|r| r.allowed)
}

fn admin(user: &AuthUser) -> ApiResult<()> {
    if user.uid().is_empty() || user.is_guest() {
        Err(AppError::Unauthorized)
    } else if !user.can(caps::ADMIN) {
        Err(AppError::Forbidden)
    } else {
        Ok(())
    }
}

fn key(field: &str, value: &str) -> ApiResult<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(AppError::BadRequest(format!(
            "{field} must be 1–128 ASCII letters, digits, dots, underscores or hyphens"
        )));
    }
    Ok(())
}

fn role_key(role: &str, model: Option<&RoleModel>) -> ApiResult<()> {
    key("role", role)?;
    if model.is_some_and(|m| m.role(role).is_some() || m.anonymous == role || m.default == role) {
        return Err(AppError::BadRequest(
            "Built-in role names are reserved".into(),
        ));
    }
    Ok(())
}

#[utoipa::path(put, path = "/api/v1/rbac/roles/{role}", params(("role" = String, Path)),
    responses((status = 204, description = "Role ensured"), (status = 400, description = "Invalid role"),
        (status = 401, description = "Sign-in required"), (status = 403, description = "Administrator required")))]
async fn create_role(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(role): Path<String>,
) -> ApiResult<StatusCode> {
    admin(&user)?;
    role_key(&role, user.model.as_deref())?;
    let mut conn = policy(&state)?.pool.get().await.map_err(internal)?;
    sql_query("INSERT INTO svod_rbac_roles (name) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind::<Text, _>(role)
        .execute(&mut conn)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(put, path = "/api/v1/rbac/groups/{group}", params(("group" = String, Path)),
    responses((status = 204, description = "Group ensured"), (status = 400, description = "Invalid group"),
        (status = 401, description = "Sign-in required"), (status = 403, description = "Administrator required")))]
async fn create_group(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(group): Path<String>,
) -> ApiResult<StatusCode> {
    admin(&user)?;
    key("group", &group)?;
    let mut conn = policy(&state)?.pool.get().await.map_err(internal)?;
    sql_query("INSERT INTO svod_rbac_groups (name) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind::<Text, _>(group)
        .execute(&mut conn)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Grant {
    Permission {
        role: String,
        action: String,
        scope: String,
    },
    UserRole {
        uid: String,
        role: String,
    },
    GroupRole {
        group: String,
        role: String,
    },
    Membership {
        uid: String,
        group: String,
    },
}

#[derive(Serialize, ToSchema)]
struct PolicyView {
    roles: Vec<String>,
    groups: Vec<String>,
    grants: Vec<Grant>,
}

#[utoipa::path(get, path = "/api/v1/rbac/policy", tag = "RBAC",
    responses((status = 200, body = PolicyView), (status = 401), (status = 403)))]
async fn read_policy(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<PolicyView>> {
    admin(&user)?;
    #[derive(QueryableByName)]
    struct PolicyRow {
        #[diesel(sql_type = Array<Text>)]
        roles: Vec<String>,
        #[diesel(sql_type = Array<Text>)]
        groups: Vec<String>,
        #[diesel(sql_type = Array<Record<(Text, Text, Text)>>)]
        permissions: Vec<(String, String, String)>,
        #[diesel(sql_type = Array<Record<(Text, Text)>>)]
        memberships: Vec<(String, String)>,
        #[diesel(sql_type = Array<Record<(Text, Text)>>)]
        users: Vec<(String, String)>,
        #[diesel(sql_type = Array<Record<(Text, Text)>>)]
        group_roles: Vec<(String, String)>,
    }
    let mut conn = policy(&state)?.pool.get().await.map_err(internal)?;
    let row = sql_query(
        "SELECT ARRAY(SELECT name FROM svod_rbac_roles ORDER BY name) AS roles,
                ARRAY(SELECT name FROM svod_rbac_groups ORDER BY name) AS groups,
                ARRAY(SELECT ROW(role_name,action,scope) FROM svod_rbac_permissions ORDER BY role_name,action,scope) AS permissions,
                ARRAY(SELECT ROW(uid,group_name) FROM svod_rbac_memberships ORDER BY uid,group_name) AS memberships,
                ARRAY(SELECT ROW(uid,role_name) FROM svod_rbac_user_roles ORDER BY uid,role_name) AS users,
                ARRAY(SELECT ROW(group_name,role_name) FROM svod_rbac_group_roles ORDER BY group_name,role_name) AS group_roles",
    ).get_result::<PolicyRow>(&mut conn).await.map_err(internal)?;
    let grants = row
        .permissions
        .into_iter()
        .map(|(role, action, scope)| Grant::Permission {
            role,
            action,
            scope,
        })
        .chain(
            row.memberships
                .into_iter()
                .map(|(uid, group)| Grant::Membership { uid, group }),
        )
        .chain(
            row.users
                .into_iter()
                .map(|(uid, role)| Grant::UserRole { uid, role }),
        )
        .chain(
            row.group_roles
                .into_iter()
                .map(|(group, role)| Grant::GroupRole { group, role }),
        )
        .collect();
    Ok(Json(PolicyView {
        roles: row.roles,
        groups: row.groups,
        grants,
    }))
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

impl Grant {
    fn validate(&self, reserved: Option<&RoleModel>) -> ApiResult<()> {
        fn user_id(uid: &str) -> ApiResult<()> {
            if valid_identity(uid) {
                Ok(())
            } else {
                Err(AppError::BadRequest("Invalid user ID".into()))
            }
        }
        match self {
            Self::Permission {
                role,
                action,
                scope,
            } => {
                role_key(role, reserved)?;
                key("action", action)?;
                if scope != "*" {
                    key("scope", scope)?;
                }
            }
            Self::UserRole { uid, role } => {
                user_id(uid)?;
                role_key(role, reserved)?;
            }
            Self::GroupRole { group, role } => {
                key("group", group)?;
                role_key(role, reserved)?;
            }
            Self::Membership { uid, group } => {
                user_id(uid)?;
                key("group", group)?;
            }
        }
        Ok(())
    }

    async fn apply(&self, conn: &mut AsyncPgConnection, allow: bool) -> ApiResult<()> {
        let (sql, first, second, scope) = match (self, allow) {
            (
                Self::Permission {
                    role,
                    action,
                    scope,
                },
                true,
            ) => (
                "INSERT INTO svod_rbac_permissions (role_name, action, scope) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                role,
                action,
                Some(scope),
            ),
            (
                Self::Permission {
                    role,
                    action,
                    scope,
                },
                false,
            ) => (
                "DELETE FROM svod_rbac_permissions WHERE role_name = $1 AND action = $2 AND scope = $3",
                role,
                action,
                Some(scope),
            ),
            (Self::UserRole { uid, role }, true) => (
                "INSERT INTO svod_rbac_user_roles (uid, role_name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                uid,
                role,
                None,
            ),
            (Self::UserRole { uid, role }, false) => (
                "DELETE FROM svod_rbac_user_roles WHERE uid = $1 AND role_name = $2",
                uid,
                role,
                None,
            ),
            (Self::GroupRole { group, role }, true) => (
                "INSERT INTO svod_rbac_group_roles (group_name, role_name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                group,
                role,
                None,
            ),
            (Self::GroupRole { group, role }, false) => (
                "DELETE FROM svod_rbac_group_roles WHERE group_name = $1 AND role_name = $2",
                group,
                role,
                None,
            ),
            (Self::Membership { uid, group }, true) => (
                "INSERT INTO svod_rbac_memberships (uid, group_name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                uid,
                group,
                None,
            ),
            (Self::Membership { uid, group }, false) => (
                "DELETE FROM svod_rbac_memberships WHERE uid = $1 AND group_name = $2",
                uid,
                group,
                None,
            ),
        };
        let query = sql_query(sql)
            .bind::<Text, _>(first)
            .bind::<Text, _>(second);
        let result = match scope {
            Some(scope) => query.bind::<Text, _>(scope).execute(conn).await,
            None => query.execute(conn).await,
        };
        result.map_err(|e| match e {
            Error::DatabaseError(DatabaseErrorKind::ForeignKeyViolation, _) => AppError::NotFound,
            other => internal(other),
        })?;
        Ok(())
    }
}

#[utoipa::path(post, path = "/api/v1/rbac/grants", request_body = Grant,
    responses((status = 204, description = "Grant ensured"), (status = 400, description = "Invalid grant"),
        (status = 401, description = "Sign-in required"), (status = 403, description = "Administrator required"),
        (status = 404, description = "Role or group not found")))]
async fn grant(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Json(grant): Json<Grant>,
) -> ApiResult<StatusCode> {
    update(&state, &user, &grant, true).await
}

#[utoipa::path(post, path = "/api/v1/rbac/revocations", request_body = Grant,
    responses((status = 204, description = "Grant absent"), (status = 400, description = "Invalid grant"),
        (status = 401, description = "Sign-in required"), (status = 403, description = "Administrator required")))]
async fn revoke(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Json(grant): Json<Grant>,
) -> ApiResult<StatusCode> {
    update(&state, &user, &grant, false).await
}

async fn update(
    state: &AppState,
    user: &AuthUser,
    grant: &Grant,
    allow: bool,
) -> ApiResult<StatusCode> {
    admin(user)?;
    // Revocation remains available even if the application adds a role with the same name.
    grant.validate(if allow { user.model.as_deref() } else { None })?;
    if allow
        && let Grant::Permission { action, scope, .. } = grant
        && !Catalog::current(state)?.grantable(action, scope)
    {
        return Err(AppError::BadRequest(
            "Unknown or inactive permission for this scope".into(),
        ));
    }
    let mut conn = policy(state)?.pool.get().await.map_err(internal)?;
    grant.apply(&mut conn, allow).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
