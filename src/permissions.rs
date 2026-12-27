use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use axum::{
    Json,
    extract::{Query, State},
};
use diesel::{QueryableByName, sql_query, sql_types::Text};
use diesel_async::RunQueryDsl;
use serde::{Deserialize, Serialize};
use svod_kernel::{
    AppState,
    authz::caps,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    plugin::StaticPermissions,
    session::CurrentUser,
    storage::internal,
};
use utoipa::{IntoParams, ToSchema};

use super::{ScopePolicy, admin, authorize, key, policy, use_directory};

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PermissionDefinition {
    pub key: String,
    pub description: String,
}

/// The same immutable snapshot that dispatches the operations owns their active keys.
pub trait PermissionSnapshot: Send + Sync {
    fn definitions(&self, scope: &str) -> &[PermissionDefinition];
    fn scopes_for(&self, key: &str) -> HashSet<String>;
}

#[async_trait::async_trait]
pub trait PermissionSource: Send + Sync {
    fn permissions(&self) -> Arc<dyn PermissionSnapshot>;
    async fn catalog(&self) -> ApiResult<Vec<PermissionInfo>>;
}
svod_kernel::port!(dyn PermissionSource, "PluginPermissions");

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PermissionOwner {
    Static,
    Plugin,
}

#[derive(Serialize, ToSchema)]
pub struct PermissionInfo {
    pub key: String,
    pub description: String,
    pub source: PermissionOwner,
    pub plugin_id: String,
    pub scope: String,
    pub active: bool,
}

pub(super) struct Catalog {
    modules: Arc<StaticPermissions>,
    plugins: Option<Arc<dyn PermissionSnapshot>>,
}

impl Catalog {
    pub(super) fn current(state: &AppState) -> ApiResult<Self> {
        let modules = state
            .get::<StaticPermissions>()
            .ok_or_else(|| AppError::Internal("Static permission registry unavailable".into()))?;
        let plugins = state.get::<dyn PermissionSource>().map(|p| p.permissions());
        Ok(Self { modules, plugins })
    }

    fn definitions(&self, scope: &str) -> &[PermissionDefinition] {
        self.plugins.as_ref().map_or(&[], |p| p.definitions(scope))
    }

    pub(super) fn active(&self, action: &str, scope: &str) -> bool {
        self.modules.contains(action)
            || action.starts_with("integrations.")
                && self.definitions(scope).iter().any(|d| d.key == action)
    }

    pub(super) fn scopes(&self, action: &str) -> Option<HashSet<String>> {
        if self.modules.contains(action) {
            return None;
        }
        Some(
            self.plugins
                .as_ref()
                .map(|p| p.scopes_for(action))
                .unwrap_or_default(),
        )
    }

    pub(super) fn grantable(&self, action: &str, scope: &str) -> bool {
        if scope == "*" {
            self.scopes(action).is_none_or(|scopes| !scopes.is_empty())
        } else {
            self.active(action, scope)
        }
    }
}

/// One request-local view for discovery. Execution checks current grants again.
pub struct PermissionSet {
    catalog: Catalog,
    grants: Option<HashMap<String, HashSet<String>>>,
}

impl PermissionSet {
    pub async fn load(state: &AppState, user: &AuthUser) -> ApiResult<Self> {
        if user.uid().is_empty() || user.is_guest() {
            return Err(AppError::Unauthorized);
        }
        let policy = policy(state)?;
        let catalog = Catalog::current(state)?;
        if user.can(caps::ADMIN) {
            return Ok(Self {
                catalog,
                grants: None,
            });
        }
        #[derive(QueryableByName)]
        struct Row {
            #[diesel(sql_type = Text)]
            action: String,
            #[diesel(sql_type = Text)]
            scope: String,
        }
        let rows = sql_query(assigned!(
            "SELECT DISTINCT p.action, p.scope ",
            "",
            use_directory(state, user)
        ))
        .bind::<Text, _>(user.uid())
        .load::<Row>(&mut policy.pool.get().await.map_err(internal)?)
        .await
        .map_err(internal)?;
        let mut grants = HashMap::<String, HashSet<String>>::new();
        for row in rows {
            if catalog.grantable(&row.action, &row.scope) {
                grants.entry(row.action).or_default().insert(row.scope);
            }
        }
        if let Some(guard) = state.get::<dyn ScopePolicy>() {
            for (action, scopes) in &mut grants {
                if let Some(limit) = guard.allowed_scopes(user, action).await? {
                    if scopes.contains("*") {
                        *scopes = limit;
                    } else {
                        scopes.retain(|scope| limit.contains(scope));
                    }
                }
            }
        }
        Ok(Self {
            catalog,
            grants: Some(grants),
        })
    }

    /// Stable input for access-scoped cache keys, after directory and scope restrictions.
    /// `None` represents an administrator, not an account with no grants.
    pub fn effective_grants(&self) -> Option<BTreeMap<&str, Vec<&str>>> {
        self.grants.as_ref().map(|grants| {
            grants
                .iter()
                .map(|(action, scopes)| {
                    let mut scopes: Vec<_> = scopes.iter().map(String::as_str).collect();
                    scopes.sort_unstable();
                    (action.as_str(), scopes)
                })
                .collect()
        })
    }

    pub fn allows(&self, action: &str, scope: &str) -> bool {
        self.catalog.active(action, scope)
            && self.grants.as_ref().is_none_or(|g| {
                g.get(action)
                    .is_some_and(|scopes| scopes.contains("*") || scopes.contains(scope))
            })
    }

    pub fn allows_all(&self, required: &[String], scope: &str) -> bool {
        required.iter().all(|key| self.allows(key, scope))
    }
}

pub async fn authorize_all(
    state: &AppState,
    user: &AuthUser,
    scope: &str,
    required: &[String],
) -> ApiResult<()> {
    match required {
        [] => Ok(()),
        [action] => authorize(state, user, action, scope).await,
        _ if PermissionSet::load(state, user)
            .await?
            .allows_all(required, scope) =>
        {
            Ok(())
        }
        _ => Err(AppError::Forbidden),
    }
}

#[utoipa::path(get, path="/api/v1/rbac/permissions", tag="RBAC",
    responses((status=200,body=[PermissionInfo]),(status=401),(status=403)))]
pub(super) async fn permissions(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<PermissionInfo>>> {
    admin(&user)?;
    let mut result = match state.get::<dyn PermissionSource>() {
        Some(source) => source.catalog().await?,
        None => Vec::new(),
    };
    result.extend(
        Catalog::current(&state)?
            .modules
            .iter()
            .map(|(owner, p)| PermissionInfo {
                key: p.key.into(),
                description: p.description.into(),
                source: PermissionOwner::Static,
                plugin_id: owner.into(),
                scope: "*".into(),
                active: true,
            }),
    );
    result.sort_unstable_by(|a, b| (&a.key, &a.scope).cmp(&(&b.key, &b.scope)));
    Ok(Json(result))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    #[param(min_length = 1, max_length = 128, pattern = "^[A-Za-z0-9_.-]+$")]
    scope: String,
}

#[utoipa::path(get, path="/api/v1/rbac/me/permissions", tag="RBAC", params(Target),
    responses(
        (status=200,body=BTreeMap<String,bool>),
        (status=400,description="Invalid or missing scope",
            content((String="text/plain"),(svod_kernel::error::ErrorBody="application/json"))),
        (status=401)
    ))]
pub(super) async fn effective(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Query(target): Query<Target>,
) -> ApiResult<Json<BTreeMap<String, bool>>> {
    key("scope", &target.scope)?;
    let access = PermissionSet::load(&state, &user).await?;
    let keys = access.catalog.modules.iter().map(|(_, p)| p.key).chain(
        access
            .catalog
            .definitions(&target.scope)
            .iter()
            .map(|p| p.key.as_str()),
    );
    Ok(Json(
        keys.map(|k| (k.to_owned(), access.allows(k, &target.scope)))
            .collect(),
    ))
}
