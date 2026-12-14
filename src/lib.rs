use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{post, put},
};
use diesel::{
    QueryResult, QueryableByName,
    result::{DatabaseErrorKind, Error},
    sql_query,
    sql_types::{Bool, Text},
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde::Deserialize;
use svod_kernel::{
    AppState,
    authz::{RoleDef, RoleModel, caps},
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    migrations::Migration,
    platform::{Platform, Port},
    plugin::{Plugin, PluginManifest},
    session::{CurrentUser, Session},
    storage::{PgPool, Storage, internal},
};
use utoipa::{OpenApi, ToSchema};

pub struct RbacPlugin;

struct Policy(PgPool);
svod_kernel::port!(Policy, "RbacPolicy");

const MIGRATIONS: &[Migration] = &[Migration::new(
    "0001_initial",
    include_str!("../migrations/initial.sql"),
)];

pub fn role_model() -> RoleModel {
    RoleModel {
        roles: vec![
            RoleDef {
                id: "anonymous",
                label_ru: "Гость",
                label_en: "Anonymous",
                caps: &[],
                clearance: 0,
            },
            RoleDef {
                id: "member",
                label_ru: "Участник",
                label_en: "Member",
                caps: &[],
                clearance: 1,
            },
            RoleDef {
                id: "admin",
                label_ru: "Администратор",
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
            kernel: "^0.4",
            deps: &[],
            default_enabled: true,
            requires: &[Storage::NAME, <dyn Session>::NAME, RoleModel::NAME],
            provides: &[Policy::NAME],
            features: &["rbac"],
        }
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        let pool = platform
            .get::<Storage>()
            .and_then(|store| store.pool().cloned())
            .ok_or_else(|| anyhow::anyhow!("RBAC requires PostgreSQL"))?;
        platform.provide(Arc::new(Policy(pool)));
        Ok(())
    }

    fn migrations(&self) -> &'static [Migration] {
        MIGRATIONS
    }

    fn routes(&self) -> Router<AppState> {
        Router::new()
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
    paths(create_role, create_group, grant, revoke),
    components(schemas(Grant))
)]
struct Api;

pub async fn authorize(
    state: &AppState,
    user: &AuthUser,
    action: &str,
    scope: &str,
) -> ApiResult<()> {
    if user.uid().is_empty() || user.is_guest() {
        return Err(AppError::Unauthorized);
    }
    if user.can(caps::ADMIN) {
        return Ok(());
    }
    let mut conn = policy(state)?.0.get().await.map_err(internal)?;
    if permits(&mut conn, user.uid(), action, scope)
        .await
        .map_err(internal)?
    {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

fn policy(state: &AppState) -> ApiResult<Arc<Policy>> {
    state
        .get::<Policy>()
        .ok_or_else(|| AppError::Internal("RBAC policy unavailable".into()))
}

async fn permits(
    conn: &mut AsyncPgConnection,
    uid: &str,
    action: &str,
    scope: &str,
) -> QueryResult<bool> {
    #[derive(QueryableByName)]
    struct Decision {
        #[diesel(sql_type = Bool)]
        allowed: bool,
    }

    sql_query(
        "SELECT EXISTS (
            SELECT 1 FROM (
                SELECT role_name FROM asoc_rbac_user_roles WHERE uid = $1
                UNION ALL
                SELECT gr.role_name FROM asoc_rbac_memberships m
                    JOIN asoc_rbac_group_roles gr ON gr.group_name = m.group_name WHERE m.uid = $1
            ) AS assigned JOIN asoc_rbac_permissions p USING (role_name)
            WHERE p.action = $2 AND p.scope IN ($3, '*')
        ) AS allowed",
    )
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

fn role_key(role: &str) -> ApiResult<()> {
    key("role", role)?;
    if matches!(role, "anonymous" | "member" | "admin") {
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
    role_key(&role)?;
    let mut conn = policy(&state)?.0.get().await.map_err(internal)?;
    sql_query("INSERT INTO asoc_rbac_roles (name) VALUES ($1) ON CONFLICT DO NOTHING")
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
    let mut conn = policy(&state)?.0.get().await.map_err(internal)?;
    sql_query("INSERT INTO asoc_rbac_groups (name) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind::<Text, _>(group)
        .execute(&mut conn)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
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

impl Grant {
    fn validate(&self) -> ApiResult<()> {
        fn user_id(uid: &str) -> ApiResult<()> {
            if uid.is_empty()
                || uid.len() > 512
                || uid.trim() != uid
                || uid.chars().any(char::is_control)
            {
                return Err(AppError::BadRequest("Invalid user ID".into()));
            }
            Ok(())
        }
        match self {
            Self::Permission {
                role,
                action,
                scope,
            } => {
                role_key(role)?;
                key("action", action)?;
                if scope != "*" {
                    key("scope", scope)?;
                }
            }
            Self::UserRole { uid, role } => {
                user_id(uid)?;
                role_key(role)?;
            }
            Self::GroupRole { group, role } => {
                key("group", group)?;
                role_key(role)?;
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
                "INSERT INTO asoc_rbac_permissions (role_name, action, scope) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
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
                "DELETE FROM asoc_rbac_permissions WHERE role_name = $1 AND action = $2 AND scope = $3",
                role,
                action,
                Some(scope),
            ),
            (Self::UserRole { uid, role }, true) => (
                "INSERT INTO asoc_rbac_user_roles (uid, role_name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                uid,
                role,
                None,
            ),
            (Self::UserRole { uid, role }, false) => (
                "DELETE FROM asoc_rbac_user_roles WHERE uid = $1 AND role_name = $2",
                uid,
                role,
                None,
            ),
            (Self::GroupRole { group, role }, true) => (
                "INSERT INTO asoc_rbac_group_roles (group_name, role_name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                group,
                role,
                None,
            ),
            (Self::GroupRole { group, role }, false) => (
                "DELETE FROM asoc_rbac_group_roles WHERE group_name = $1 AND role_name = $2",
                group,
                role,
                None,
            ),
            (Self::Membership { uid, group }, true) => (
                "INSERT INTO asoc_rbac_memberships (uid, group_name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                uid,
                group,
                None,
            ),
            (Self::Membership { uid, group }, false) => (
                "DELETE FROM asoc_rbac_memberships WHERE uid = $1 AND group_name = $2",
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
    grant.validate()?;
    let mut conn = policy(state)?.0.get().await.map_err(internal)?;
    grant.apply(&mut conn, allow).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
