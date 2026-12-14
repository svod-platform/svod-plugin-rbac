use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Router;
use svod_kernel::{
    AppState,
    domain::access::AuthUser,
    error::ApiResult,
    platform::{Platform, Port},
    plugin::{Plugin, PluginManifest},
};

use super::{Policy, RBAC_DEP, key};

/// Дополнительный фильтр областей: `None` не добавляет ограничений, `Some` содержит точные идентификаторы.
/// Фильтр не добавляет разрешений и не применяется к администраторам продукта.
#[async_trait::async_trait]
pub trait ScopePolicy: Send + Sync + 'static {
    async fn allowed_scopes(
        &self,
        user: &AuthUser,
        action: &str,
    ) -> ApiResult<Option<HashSet<String>>>;
}

svod_kernel::port!(dyn ScopePolicy, "RbacScopePolicy");

pub struct ScopePolicyPlugin(Arc<dyn ScopePolicy>);

impl ScopePolicyPlugin {
    pub fn new(policy: impl ScopePolicy) -> Self {
        Self(Arc::new(policy))
    }
}

#[async_trait::async_trait]
impl Plugin for ScopePolicyPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "rbac-scope-policy",
            name: "Дополнительная политика областей RBAC",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            deps: &[RBAC_DEP],
            default_enabled: true,
            requires: &[Policy::NAME],
            provides: &[<dyn ScopePolicy>::NAME],
            features: &["rbac-scope-policy"],
        }
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        platform.provide(self.0.clone());
        Ok(())
    }

    fn routes(&self) -> Router<AppState> {
        Router::new()
    }
}

/// Порог допуска на ресурс: `действие -> идентификатор ресурса -> минимальный clearance`.
/// Для заданного действия ресурс вне таблицы запрещён.
pub struct ClearanceScopePolicy(HashMap<String, HashMap<String, u8>>);

impl ClearanceScopePolicy {
    pub fn new(rules: HashMap<String, HashMap<String, u8>>) -> ApiResult<Self> {
        for (action, scopes) in &rules {
            key("action", action)?;
            for scope in scopes.keys() {
                key("scope", scope)?;
            }
        }
        Ok(Self(rules))
    }
}

#[async_trait::async_trait]
impl ScopePolicy for ClearanceScopePolicy {
    async fn allowed_scopes(
        &self,
        user: &AuthUser,
        action: &str,
    ) -> ApiResult<Option<HashSet<String>>> {
        Ok(self.0.get(action).map(|scopes| {
            let clearance = user.clearance();
            scopes
                .iter()
                .filter(|&(_, &minimum)| clearance >= minimum)
                .map(|(scope, _)| scope.clone())
                .collect()
        }))
    }
}
