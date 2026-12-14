use anyhow::Context;
use diesel_async::{SimpleAsyncConnection, pooled_connection::AsyncDieselConnectionManager};
use svod_kernel::domain::access::Role;

use super::*;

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

#[tokio::test]
async fn product_roles_need_no_storage_and_do_not_publish_grants() -> anyhow::Result<()> {
    let plugin = "roles".parse::<RbacPlugin>()?;
    let mut platform = Platform::new();
    plugin.provide_ports(&mut platform).await?;
    assert!(!plugin.manifest().requires.contains(&Storage::NAME));
    assert!(plugin.migrations().is_empty());
    assert!(plugin.openapi().is_none());
    let state = Arc::new(platform);
    let reviewer = project_actor("alice", "reviewer");
    authorize(&state, &reviewer, "queries.execute", "demo").await?;
    assert_eq!(
        allowed_scopes(&state, &reviewer, "queries.execute").await?,
        None
    );
    assert_eq!(
        allowed_scopes(&state, &reviewer, "plugin.ui").await?,
        Some(HashSet::new())
    );
    assert!(matches!(
        authorize(&state, &reviewer, "plugin.ui", "demo").await,
        Err(AppError::Forbidden)
    ));
    for role in ["visitor", "unknown", "admin"] {
        assert!(
            authorize(
                &state,
                &project_actor("bob", role),
                "queries.execute",
                "demo"
            )
            .await
            .is_err()
        );
    }
    let operator = project_actor("op", "operator");
    authorize(&state, &operator, "plugin.ui", "demo").await?;
    assert!(matches!(
        create_role(State(state), CurrentUser(operator), Path("reader".into())).await,
        Err(AppError::Forbidden)
    ));
    Ok(())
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
async fn scoped_modes_never_fall_back_when_storage_is_missing() -> anyhow::Result<()> {
    assert_eq!(RbacPlugin, "scoped".parse::<RbacPlugin>()?);
    assert!("".parse::<RbacPlugin>().is_err());
    assert!("scope".parse::<RbacPlugin>().is_err());
    for mode in [RbacPlugin, "hybrid".parse()?] {
        assert!(mode.provide_ports(&mut Platform::new()).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn anonymous_is_denied_before_policy_lookup_but_admin_is_allowed() {
    let state = Arc::new(Platform::new());
    let admin = actor("operator", "admin");
    let guest = AuthUser::guest(admin.model.clone());
    assert!(matches!(
        authorize(&state, &guest, "queries.execute", "demo").await,
        Err(AppError::Unauthorized)
    ));
    assert!(
        authorize(&state, &admin, "queries.execute", "demo")
            .await
            .is_ok()
    );
    assert!(matches!(
        self::admin(&actor("alice", "member")),
        Err(AppError::Forbidden)
    ));
}

#[tokio::test]
#[ignore = "requires ASOC_TEST_DATABASE_URL (session-local temporary tables only)"]
async fn direct_and_group_grants_match_scope_and_revoke_independently() -> anyhow::Result<()> {
    let url = std::env::var("ASOC_TEST_DATABASE_URL").context("set ASOC_TEST_DATABASE_URL")?;
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = PgPool::builder(manager).max_size(1).build()?;
    {
        let mut conn = pool.get().await?;
        conn.batch_execute(
            &MIGRATIONS[0]
                .sql
                .replace("CREATE TABLE", "CREATE TEMP TABLE"),
        )
        .await?;
    }
    let mut platform = Platform::new();
    platform.provide(Arc::new(Storage::Postgres(pool.clone())));
    RbacPlugin.provide_ports(&mut platform).await?;
    let state = Arc::new(platform);
    let admin = CurrentUser(actor("operator", "admin"));
    let member = actor("alice", "member");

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
    let mut transition = Platform::new();
    transition.provide(Arc::new(Storage::Postgres(pool)));
    RbacPlugin::Hybrid.provide_ports(&mut transition).await?;
    let transition = Arc::new(transition);
    let existing = project_actor("bob", "reviewer");
    authorize(&transition, &existing, "queries.execute", "other").await?;
    assert!(matches!(
        authorize(&state, &existing, "queries.execute", "other").await,
        Err(AppError::Forbidden)
    ));
    authorize(&transition, &member, "queries.execute", "demo").await?;
    assert_eq!(
        allowed_scopes(&transition, &member, "queries.execute").await?,
        Some(HashSet::from(["demo".into()]))
    );
    assert_eq!(allowed_scopes(&state, &member, "plugin.ui").await?, None);
    assert!(matches!(
        authorize(&transition, &member, "queries.execute", "other").await,
        Err(AppError::Forbidden)
    ));
    let mut rollback = Platform::new();
    RbacPlugin::Roles.provide_ports(&mut rollback).await?;
    assert!(matches!(
        authorize(&Arc::new(rollback), &member, "queries.execute", "demo").await,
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
        authorize(&transition, &member, "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    assert!(matches!(
        authorize(&state, &member, "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    Ok(())
}
