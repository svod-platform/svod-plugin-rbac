use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, ensure};
use axum::{Router, extract::State, http::StatusCode, routing::post};
use diesel::{
    sql_query,
    sql_types::{Array, Text},
};
use diesel_async::{AsyncConnection, RunQueryDsl};
use serde::Deserialize;
use svod_kernel::{
    AppState,
    error::{ApiResult, AppError},
    migrations::Migration,
    platform::{Platform, Port},
    plugin::{Plugin, PluginManifest},
    session::CurrentUser,
    storage::{PgPool, internal},
};
use utoipa::OpenApi;

use super::{Policy, RBAC_DEP, admin, key, policy, valid_identity};

/// Loads group membership from the local catalog snapshot. Connects after `RbacPlugin::core()`.
pub struct RbacDirectoryPlugin(Arc<DirectorySource>);

pub(super) struct DirectorySource {
    path: PathBuf,
    groups: HashMap<String, String>,
}

svod_kernel::port!(DirectorySource, "RbacDirectorySource");

const MIGRATIONS: &[Migration] = &[
    Migration::new(
        "0001_directory",
        include_str!("../migrations/directory.sql"),
    ),
    Migration::new(
        "0002_svod_names",
        "ALTER TABLE asoc_rbac_directory_memberships RENAME TO svod_rbac_directory_memberships;",
    ),
];

impl RbacDirectoryPlugin {
    /// `groups` maps stable catalog group IDs to local RBAC group names.
    pub fn file(path: impl Into<PathBuf>, groups: HashMap<String, String>) -> anyhow::Result<Self> {
        for (external, local) in &groups {
            ensure!(valid_identity(external), "Invalid catalog group ID");
            key("group", local)?;
        }
        Ok(Self(Arc::new(DirectorySource {
            path: path.into(),
            groups,
        })))
    }
}

#[async_trait::async_trait]
impl Plugin for RbacDirectoryPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "rbac-directory",
            name: "RBAC catalog group synchronization",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            deps: &[RBAC_DEP],
            default_enabled: true,
            requires: &[Policy::NAME],
            provides: &[DirectorySource::NAME],
            features: &["rbac-directory"],
        }
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        let base = platform
            .get::<Policy>()
            .context("Connect RBAC before expanding the catalog")?;
        self.0.refresh(&base.pool).await?;
        platform.provide(self.0.clone());
        Ok(())
    }

    fn migrations(&self) -> &'static [Migration] {
        MIGRATIONS
    }

    fn routes(&self) -> Router<AppState> {
        Router::new().route("/rbac/directory/refresh", post(refresh))
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        Some(Api::openapi())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    users: Vec<DirectoryUser>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryUser {
    uid: String,
    groups: Vec<String>,
}

impl DirectorySource {
    async fn refresh(&self, pool: &PgPool) -> anyhow::Result<()> {
        let bytes = tokio::fs::read(&self.path).await.with_context(|| {
            format!(
                "Failed to read RBAC catalog snapshot: {}",
                self.path.display()
            )
        })?;
        let snapshot: Snapshot =
            serde_json::from_slice(&bytes).context("Invalid RBAC catalog snapshot JSON")?;
        drop(bytes);
        let mut seen = HashSet::with_capacity(snapshot.users.len());
        let mut uids = Vec::new();
        let mut groups = Vec::new();
        for user in &snapshot.users {
            ensure!(
                valid_identity(&user.uid),
                "Invalid UID in RBAC catalog snapshot"
            );
            ensure!(
                seen.insert(&user.uid),
                "Duplicate UID in RBAC catalog snapshot"
            );
            for group in &user.groups {
                ensure!(
                    valid_identity(group),
                    "Invalid group in RBAC catalog snapshot"
                );
                if let Some(local) = self.groups.get(group) {
                    uids.push(user.uid.as_str());
                    groups.push(local.as_str());
                }
            }
        }
        drop(seen);
        let mut conn = pool.get().await?;
        conn.transaction::<_, diesel::result::Error, _>(async |conn| {
            sql_query("LOCK TABLE svod_rbac_directory_memberships IN SHARE ROW EXCLUSIVE MODE")
                .execute(conn)
                .await?;
            sql_query("DELETE FROM svod_rbac_directory_memberships")
                .execute(conn)
                .await?;
            if !uids.is_empty() {
                sql_query(
                    "INSERT INTO svod_rbac_directory_memberships (uid, group_name)
                     SELECT * FROM unnest($1::text[], $2::text[]) ON CONFLICT DO NOTHING",
                )
                .bind::<Array<Text>, _>(&uids)
                .bind::<Array<Text>, _>(&groups)
                .execute(conn)
                .await?;
            }
            Ok(())
        })
        .await?;
        Ok(())
    }
}

#[derive(OpenApi)]
#[openapi(paths(refresh))]
struct Api;

#[utoipa::path(post, path = "/api/v1/rbac/directory/refresh", tag = "RBAC",
    responses((status = 204, description = "Catalog snapshot applied"),
        (status = 401), (status = 403), (status = 500, description = "Snapshot not updated")))]
pub(super) async fn refresh(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<StatusCode> {
    admin(&user)?;
    let source = state.get::<DirectorySource>().ok_or(AppError::NotFound)?;
    source
        .refresh(&policy(&state)?.pool)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}
