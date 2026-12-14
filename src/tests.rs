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
    platform.provide(Arc::new(Storage::Postgres(pool)));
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
    assert!(matches!(
        authorize(&state, &member, "queries.execute", "demo").await,
        Err(AppError::Forbidden)
    ));
    Ok(())
}
