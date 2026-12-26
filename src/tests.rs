use anyhow::Context;
use diesel_async::{SimpleAsyncConnection, pooled_connection::AsyncDieselConnectionManager};
use std::{
    collections::HashMap,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use svod_kernel::domain::access::Role;

use super::*;

fn register_actions(platform: &mut Platform) -> anyhow::Result<()> {
    use svod_kernel::plugin::Permission;
    let actions = [
        Permission::new("queries.execute", "Run a query"),
        Permission::new("plugin.ui", "Open a UI"),
    ];
    platform.provide(Arc::new(StaticPermissions::new([(
        "examples",
        actions.as_slice(),
    )])?));
    Ok(())
}

#[test]
fn service_actor_has_no_login_capabilities() {
    let actor = service_actor("worker");
    assert_eq!(actor.uid(), "plugin:worker");
    assert!(!actor.is_guest());
    assert!(!actor.can(caps::ADMIN));
    assert_eq!(actor.clearance(), 0);
}

fn actor(uid: &str, role: &str) -> AuthUser {
    AuthUser {
        uid: uid.into(),
        sub: uid.into(),
        name: uid.into(),
        role: Role::new(role),
        model: Some(Arc::new(role_model())),
    }
}

fn project_actor(uid: &str, role: &str) -> AuthUser {
    let mut user = actor(uid, role);
    let mut model = role_model();
    model.roles[0].id = "visitor";
    model.anonymous = "visitor";
    model.roles[1].id = "reviewer";
    model.default = "reviewer";
    model.roles[1].caps = &["queries.execute"];
    model.roles[2].id = "operator";
    user.model = Some(Arc::new(model));
    user
}

#[test]
fn product_names_are_reserved_only_for_new_assignments() {
    let operator = project_actor("op", "operator");
    for name in ["visitor", "reviewer", "operator"] {
        let assignment = Grant::UserRole {
            uid: "alice".into(),
            role: name.into(),
        };
        assert!(assignment.validate(operator.model.as_deref()).is_err());
        assert!(assignment.validate(None).is_ok());
    }
    assert!(role_key("member", operator.model.as_deref()).is_ok());
}

#[tokio::test]
async fn authorization_requires_the_core_port() {
    let mut platform = Platform::new();
    assert!(
        RbacPlugin::core()
            .provide_ports(&mut platform)
            .await
            .is_err()
    );
    let state = Arc::new(platform);

    for user in [
        project_actor("alice", "reviewer"),
        project_actor("op", "operator"),
    ] {
        assert!(matches!(
            authorize(&state, &user, "queries.execute", "demo").await,
            Err(AppError::Internal(_))
        ));
        assert!(matches!(
            allowed_scopes(&state, &user, "queries.execute").await,
            Err(AppError::Internal(_))
        ));
    }
    assert!(matches!(
        authorize_service(&state, "worker", "queries.execute", "demo").await,
        Err(AppError::Internal(_))
    ));
}

#[tokio::test]
async fn guest_and_empty_uid_are_denied_before_policy_lookup() {
    let state = Arc::new(Platform::new());
    for user in [
        project_actor("visitor", "visitor"),
        project_actor("", "operator"),
    ] {
        assert!(matches!(
            authorize(&state, &user, "queries.execute", "demo").await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            allowed_scopes(&state, &user, "queries.execute").await,
            Err(AppError::Unauthorized)
        ));
    }
}

async fn test_pool() -> anyhow::Result<PgPool> {
    let url = std::env::var("SVOD_TEST_DATABASE_URL").context("Set SVOD_TEST_DATABASE_URL")?;
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = PgPool::builder(manager).max_size(1).build()?;
    {
        let mut conn = pool.get().await?;
        for migration in MIGRATIONS {
            conn.batch_execute(&migration.sql.replace("CREATE TABLE", "CREATE TEMP TABLE"))
                .await?;
        }
    }
    Ok(pool)
}

#[tokio::test]
#[ignore = "SVOD_TEST_DATABASE_URL is required; temporary tables are used"]
async fn direct_and_group_grants_match_scope_and_revoke_independently() -> anyhow::Result<()> {
    let pool = test_pool().await?;
    let mut platform = Platform::new();
    platform.provide(Arc::new(Storage::Postgres(pool)));
    register_actions(&mut platform)?;
    RbacPlugin::core().provide_ports(&mut platform).await?;
    let state = Arc::new(platform);
    let admin = CurrentUser(project_actor("op", "operator"));
    let member = project_actor("alice", "reviewer");

    create_role(
        State(state.clone()),
        CurrentUser(admin.0.clone()),
        Path("reader".into()),
    )
    .await?;
    create_group(
        State(state.clone()),
        CurrentUser(admin.0.clone()),
        Path("staff".into()),
    )
    .await?;
    let direct = Grant::UserRole {
        uid: "alice".into(),
        role: "reader".into(),
    };
    let group = Grant::GroupRole {
        group: "staff".into(),
        role: "reader".into(),
    };
    let membership = Grant::Membership {
        uid: "alice".into(),
        group: "staff".into(),
    };
    let scoped = Grant::Permission {
        role: "reader".into(),
        action: "queries.execute".into(),
        scope: "demo".into(),
    };
    let wildcard = Grant::Permission {
        role: "reader".into(),
        action: "plugin.ui".into(),
        scope: "*".into(),
    };
    for assignment in [&direct, &group, &membership, &scoped, &wildcard] {
        update(&state, &admin.0, assignment, true).await?;
    }
    for action in [caps::ADMIN, "queries.typo", "integrations.other.view"] {
        let invalid = Grant::Permission {
            role: "reader".into(),
            action: action.into(),
            scope: "demo".into(),
        };
        assert!(matches!(
            update(&state, &admin.0, &invalid, true).await,
            Err(AppError::BadRequest(_))
        ));
        update(&state, &admin.0, &invalid, false).await?;
        assert!(matches!(
            authorize(&state, &admin.0, action, "demo").await,
            Err(AppError::Forbidden)
        ));
    }
    let required = ["queries.execute".to_string(), "plugin.ui".to_string()];
    authorize_all(&state, &member, "demo", &required).await?;
    assert!(matches!(
        authorize_all(&state, &member, "other", &required).await,
        Err(AppError::Forbidden)
    ));
    let view = read_policy(State(state.clone()), CurrentUser(admin.0.clone()))
        .await?
        .0;
    assert_eq!(view.roles, ["reader"]);
    assert_eq!(view.groups, ["staff"]);
    assert_eq!(view.grants.len(), 5);
    assert!(matches!(
        read_policy(State(state.clone()), CurrentUser(member.clone())).await,
        Err(AppError::Forbidden)
    ));
    let unassigned = project_actor("bob", "reviewer");
    assert!(matches!(
        authorize(&state, &unassigned, "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    assert_eq!(
        allowed_scopes(&state, &unassigned, "queries.execute").await?,
        Some(HashSet::new())
    );
    assert_eq!(
        allowed_scopes(&state, &member, "queries.execute").await?,
        Some(HashSet::from(["demo".into()]))
    );
    assert_eq!(allowed_scopes(&state, &member, "plugin.ui").await?, None);
    authorize_service(&state, "alice", "queries.execute", "demo").await?;
    assert!(matches!(
        authorize_service(&state, "op", "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    for scope in ["different", "*"] {
        assert!(matches!(
            authorize(&state, &member, "queries.execute", scope).await,
            Err(AppError::Forbidden)
        ));
    }
    assert!(
        authorize(&state, &member, "queries.execute", "demo")
            .await
            .is_ok()
    );
    assert!(
        authorize(&state, &member, "plugin.ui", "different")
            .await
            .is_ok()
    );
    assert!(matches!(
        authorize(&state, &actor("bob", "member"), "plugin.ui", "demo").await,
        Err(AppError::Forbidden)
    ));

    update(&state, &admin.0, &direct, false).await?;
    assert!(
        authorize(&state, &member, "queries.execute", "demo")
            .await
            .is_ok()
    );
    update(&state, &admin.0, &wildcard, false).await?;
    assert!(matches!(
        authorize_all(&state, &member, "demo", &required).await,
        Err(AppError::Forbidden)
    ));
    assert!(matches!(
        authorize(&state, &member, "plugin.ui", "demo").await,
        Err(AppError::Forbidden)
    ));
    update(&state, &admin.0, &membership, false).await?;
    let view = read_policy(State(state.clone()), CurrentUser(admin.0.clone()))
        .await?
        .0;
    assert!(
        !view
            .grants
            .iter()
            .any(|g| matches!(g, Grant::Membership { .. } | Grant::UserRole { .. }))
    );
    assert_eq!(
        allowed_scopes(&state, &member, "queries.execute").await?,
        Some(HashSet::new())
    );
    assert!(matches!(
        authorize_service(&state, "alice", "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    assert!(matches!(
        authorize(&state, &member, "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    Ok(())
}

fn clearance_guard() -> ApiResult<ScopePolicyPlugin> {
    let scopes = HashMap::from([("demo".into(), 1), ("restricted".into(), 2)]);
    Ok(ScopePolicyPlugin::new(ClearanceScopePolicy::new(
        HashMap::from([
            ("queries.execute".into(), scopes.clone()),
            ("plugin.ui".into(), scopes),
        ]),
    )?))
}

#[tokio::test]
async fn directory_route_is_absent_from_base_contract_and_requires_core() -> anyhow::Result<()> {
    let path = "/api/v1/rbac/directory/refresh";
    let base = RbacPlugin::core()
        .openapi()
        .context("No core RBAC OpenAPI")?;
    let extension = RbacDirectoryPlugin::file("unused.json", HashMap::new())?;
    let extra = extension.openapi().context("No RBAC catalog OpenAPI")?;
    assert!(!base.paths.paths.contains_key(path));
    assert!(extra.paths.paths.contains_key(path));
    assert!(extension.provide_ports(&mut Platform::new()).await.is_err());
    Ok(())
}

struct SnapshotFile(PathBuf);

impl SnapshotFile {
    fn new() -> anyhow::Result<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let directory =
            std::env::temp_dir().join(format!("svod-rbac-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&directory)?;
        Ok(Self(directory))
    }

    fn path(&self) -> PathBuf {
        self.0.join("directory.json")
    }

    fn write(&self, json: &str) -> std::io::Result<()> {
        std::fs::write(self.path(), json)
    }
}

impl Drop for SnapshotFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
#[ignore = "SVOD_TEST_DATABASE_URL is required; temporary tables are used"]
async fn directory_refresh_is_atomic_and_never_mutates_manual_memberships() -> anyhow::Result<()> {
    let file = SnapshotFile::new()?;
    file.write(
        r#"{"users":[
        {"uid":"id-alice","groups":["external/staff"]},
        {"uid":"pat","groups":["external/staff"]},
        {"uid":"eve","groups":["staff"]}
    ]}"#,
    )?;
    let directory = RbacDirectoryPlugin::file(
        file.path(),
        HashMap::from([("external/staff".into(), "staff".into())]),
    )?;
    let pool = test_pool().await?;
    {
        let mut conn = pool.get().await?;
        for migration in directory.migrations() {
            conn.batch_execute(&migration.sql.replace("CREATE TABLE", "CREATE TEMP TABLE"))
                .await?;
        }
        conn.batch_execute(
            "ALTER TABLE svod_rbac_directory_memberships ADD CHECK (uid <> 'blocked')",
        )
        .await?;
    }
    let mut platform = Platform::new();
    platform.provide(Arc::new(Storage::Postgres(pool.clone())));
    register_actions(&mut platform)?;
    RbacPlugin::core().provide_ports(&mut platform).await?;
    directory.provide_ports(&mut platform).await?;
    clearance_guard()?.provide_ports(&mut platform).await?;
    let state = Arc::new(platform);
    let admin = project_actor("op", "operator");
    let mut alice = actor("id-alice", "member");
    alice.sub = "renamed-alice".into();
    let pat = actor("pat", "member");
    let eve = project_actor("eve", "reviewer");

    authorize(&state, &admin, "queries.execute", "other").await?;
    assert_eq!(
        allowed_scopes(&state, &admin, "queries.execute").await?,
        None
    );

    create_role(
        State(state.clone()),
        CurrentUser(admin.clone()),
        Path("reader".into()),
    )
    .await?;
    create_group(
        State(state.clone()),
        CurrentUser(admin.clone()),
        Path("staff".into()),
    )
    .await?;
    update(
        &state,
        &admin,
        &Grant::GroupRole {
            group: "staff".into(),
            role: "reader".into(),
        },
        true,
    )
    .await?;
    for (action, scope) in [
        ("queries.execute", "demo"),
        ("queries.execute", "restricted"),
        ("plugin.ui", "*"),
    ] {
        update(
            &state,
            &admin,
            &Grant::Permission {
                role: "reader".into(),
                action: action.into(),
                scope: scope.into(),
            },
            true,
        )
        .await?;
    }
    update(
        &state,
        &admin,
        &Grant::Membership {
            uid: "pat".into(),
            group: "staff".into(),
        },
        true,
    )
    .await?;

    let permissions = PermissionSet::load(&state, &alice).await?;
    for action in ["plugin.ui", "queries.execute"] {
        assert!(permissions.allows(action, "demo"));
        assert!(!permissions.allows(action, "restricted"));
        authorize(&state, &alice, action, "demo").await?;
        assert!(matches!(
            authorize(&state, &alice, action, "restricted").await,
            Err(AppError::Forbidden)
        ));
        assert_eq!(
            allowed_scopes(&state, &alice, action).await?,
            Some(HashSet::from(["demo".into()]))
        );
    }
    assert!(matches!(
        authorize(&state, &eve, "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    assert_eq!(
        allowed_scopes(&state, &eve, "queries.execute").await?,
        Some(HashSet::new())
    );
    assert!(matches!(
        authorize_service(&state, "id-alice", "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    assert!(matches!(
        authorize(&state, &alice, caps::ADMIN, "demo").await,
        Err(AppError::Forbidden)
    ));
    assert_eq!(
        allowed_scopes(&state, &alice, caps::ADMIN).await?,
        Some(HashSet::new())
    );

    let mut without_directory = Platform::new();
    without_directory.provide(Arc::new(Storage::Postgres(pool)));
    register_actions(&mut without_directory)?;
    RbacPlugin::core()
        .provide_ports(&mut without_directory)
        .await?;
    let without_directory = Arc::new(without_directory);
    assert!(matches!(
        authorize(&without_directory, &alice, "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    authorize(&without_directory, &pat, "queries.execute", "demo").await?;

    for invalid in [
        r#"{"users":[]} {"users":[]}"#,
        r#"{"users":[{"uid":"duplicate","groups":[]},{"uid":"duplicate","groups":[]}]}"#,
        r#"{"users":[{"uid":"blocked","groups":["external/staff"]}]}"#,
    ] {
        file.write(invalid)?;
        assert!(
            directory::refresh(State(state.clone()), CurrentUser(admin.clone()))
                .await
                .is_err()
        );
        authorize(&state, &alice, "plugin.ui", "demo").await?;
    }
    file.write(r#"{"users":[{"uid":"id-alice","groups":[]}]}"#)?;
    assert!(matches!(
        directory::refresh(State(state.clone()), CurrentUser(alice.clone())).await,
        Err(AppError::Forbidden)
    ));
    authorize(&state, &alice, "plugin.ui", "demo").await?;
    assert_eq!(
        directory::refresh(State(state.clone()), CurrentUser(admin)).await?,
        StatusCode::NO_CONTENT
    );
    assert!(matches!(
        authorize(&state, &alice, "plugin.ui", "demo").await,
        Err(AppError::Forbidden)
    ));
    assert_eq!(
        allowed_scopes(&state, &alice, "queries.execute").await?,
        Some(HashSet::new())
    );
    authorize(&state, &pat, "queries.execute", "demo").await?;
    Ok(())
}
