//! Disposable PostgreSQL quota, attribution, worker and release acceptance.
use auth360_platform_adapters::{
    deployments::{self, CreateDeployment, Error},
    enrollment::enroll_validated_human,
    entitlements::{self, Policy},
    jobs, postgres, runtime, workspaces,
};
use sqlx::{Connection, Executor, PgConnection};
use uuid::Uuid;
fn input(key: &str) -> CreateDeployment {
    CreateDeployment {
        product: "customer-identity".into(),
        name: "Test server".into(),
        administrator_identifier: "operator@example.test".into(),
        idempotency_key: key.into(),
    }
}
#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn cross_workspace_admission_retention_policy_changes_and_release() {
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let database = format!("platform_entitlement_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {database}").as_str())
        .await
        .unwrap();
    let pool = postgres::initialize(
        &format!("{}/{database}", url.rsplit_once('/').unwrap().0),
        Uuid::new_v4(),
    )
    .await
    .unwrap();
    let (a, a2) = tokio::join!(
        enroll_validated_human(&pool, "https://issuer.test", "sponsor"),
        enroll_validated_human(&pool, "https://issuer.test", "sponsor")
    );
    let a = a.unwrap();
    assert_eq!(a, a2.unwrap());
    let b = enroll_validated_human(&pool, "https://issuer.test", "collaborator")
        .await
        .unwrap();
    assert_eq!(
        workspaces::create_team(&pool, a.principal_id, "Team").await,
        Err(workspaces::Error::Forbidden)
    );
    let team = Uuid::new_v4();
    sqlx::query("INSERT INTO platform_workspaces(id,kind,name,sponsor_id) VALUES($1,'team','Existing team',$2)").bind(team).bind(a.principal_id).execute(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'owner')",
    )
    .bind(team)
    .bind(a.principal_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        deployments::create(&pool, team, b.principal_id, input("foreign-attempt")).await,
        Err(Error::NotFound)
    );
    sqlx::query(
        "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'owner')",
    )
    .bind(team)
    .bind(b.principal_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        deployments::create(&pool, team, b.principal_id, input("missing-policy")).await,
        Err(Error::PolicyUnavailable)
    );
    entitlements::configure(
        &pool,
        Policy {
            revision: 1,
            enabled: true,
            paid_limit: Some(3),
            upgrade_url: Some("https://example.test/upgrade".into()),
        },
        "fixture-review",
    )
    .await
    .unwrap();
    for invalid in [Some(0), Some(1), Some(1_000_001)] {
        assert_eq!(
            entitlements::configure(
                &pool,
                Policy {
                    revision: 2,
                    enabled: true,
                    paid_limit: invalid,
                    upgrade_url: None
                },
                "fixture"
            )
            .await,
            Err(Error::Invalid)
        );
    }
    let (one, two) = tokio::join!(
        deployments::create(
            &pool,
            a.workspace_id,
            a.principal_id,
            input("personal-create")
        ),
        deployments::create(
            &pool,
            team,
            b.principal_id,
            input("team-collaborator-create")
        )
    );
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
    let (id, workspace, actor, key) = if let Ok(id) = one {
        assert_eq!(two, Err(Error::EntitlementLimit));
        (id, a.workspace_id, a.principal_id, "personal-create")
    } else {
        assert_eq!(one, Err(Error::EntitlementLimit));
        (
            two.unwrap(),
            team,
            b.principal_id,
            "team-collaborator-create",
        )
    };
    assert_eq!(
        deployments::create(&pool, workspace, actor, input(key))
            .await
            .unwrap(),
        id
    );
    let mut changed = input(key);
    changed.name = "Changed".into();
    assert_eq!(
        deployments::create(&pool, workspace, actor, changed).await,
        Err(Error::Conflict)
    );
    assert_eq!(
        entitlements::summary(&pool, a.workspace_id, a.principal_id)
            .await
            .unwrap()
            .used,
        1
    );
    let collaborator = entitlements::summary(&pool, team, b.principal_id)
        .await
        .unwrap();
    assert_eq!(collaborator.used, 1);
    assert!(!collaborator.is_sponsor);
    assert!(collaborator.upgrade_url.is_none());
    assert_eq!(
        entitlements::summary(&pool, b.workspace_id, b.principal_id)
            .await
            .unwrap()
            .used,
        0
    );
    assert!(
        sqlx::query("UPDATE platform_workspaces SET sponsor_id=$2 WHERE id=$1")
            .bind(team)
            .bind(b.principal_id)
            .execute(&pool)
            .await
            .is_err()
    );
    let lease = jobs::claim(&pool, Uuid::new_v4()).await.unwrap().unwrap();
    // A legacy worker's direct gate write is rejected before any external effect.
    assert!(
        sqlx::query("UPDATE platform_jobs SET external_started_at=now() WHERE id=$1")
            .bind(lease.id)
            .execute(&pool)
            .await
            .is_err()
    );
    entitlements::release_no_effect(&pool, workspace, id, "fixture-inspected-no-effects")
        .await
        .unwrap();
    entitlements::release_no_effect(&pool, workspace, id, "fixture-repeat")
        .await
        .unwrap();
    assert_eq!(jobs::admit(&pool, &lease).await, Err(Error::Conflict));
    assert_eq!(
        deployments::create(&pool, workspace, actor, input(key))
            .await
            .unwrap(),
        id
    );
    assert_eq!(
        entitlements::summary(&pool, workspace, actor)
            .await
            .unwrap()
            .used,
        0
    );
    // Paid admission, then downgrade selects the oldest unstarted reservation deterministically.
    entitlements::assign(&pool, a.principal_id, "paid", "fixture")
        .await
        .unwrap();
    let first = deployments::create(
        &pool,
        a.workspace_id,
        a.principal_id,
        input("paid-first-create"),
    )
    .await
    .unwrap();
    let second = deployments::create(&pool, team, b.principal_id, input("paid-second-create"))
        .await
        .unwrap();
    entitlements::assign(&pool, a.principal_id, "free", "fixture")
        .await
        .unwrap();
    let mut leases = Vec::new();
    for _ in 0..2 {
        leases.push(jobs::claim(&pool, Uuid::new_v4()).await.unwrap().unwrap());
    }
    for current in &leases {
        if current.deployment_id == first {
            jobs::admit(&pool, current).await.unwrap();
        } else {
            assert_eq!(current.deployment_id, second);
            assert_eq!(
                jobs::admit(&pool, current).await,
                Err(Error::EntitlementLimit)
            );
        }
    }
    let held: (String, String) =
        sqlx::query_as("SELECT stage,safe_error FROM platform_deployments WHERE id=$1")
            .bind(second)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        held,
        ("policy_held".into(), "entitlement_policy_held".into())
    );
    assert_eq!(
        entitlements::release_no_effect(&pool, a.workspace_id, first, "unsafe").await,
        Err(Error::Conflict)
    );
    let summary = entitlements::summary(&pool, team, b.principal_id)
        .await
        .unwrap();
    assert!(summary.over_limit);
    assert_eq!(summary.remaining, 0);
    entitlements::configure(
        &pool,
        Policy {
            revision: 2,
            enabled: false,
            paid_limit: Some(3),
            upgrade_url: None,
        },
        "pause",
    )
    .await
    .unwrap();
    let established = leases.iter().find(|l| l.deployment_id == first).unwrap();
    jobs::admit(&pool, established).await.unwrap();
    jobs::finish(&pool, established, true).await.unwrap();
    assert_eq!(
        deployments::create(&pool, workspace, actor, input("paused-request")).await,
        Err(Error::PolicyUnavailable)
    );
    // Legacy attribution is explicit and non-destructive, even for retired resources.
    let legacy = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team','Unresolved legacy')",
    )
    .bind(legacy)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'owner')",
    )
    .bind(legacy)
    .bind(a.principal_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        deployments::create(&pool, legacy, a.principal_id, input("unresolved-create")).await,
        Err(Error::SponsorshipUnresolved)
    );
    let old = Uuid::new_v4();
    sqlx::query("INSERT INTO platform_deployments(workspace_id,id,name,product,administrator_identifier,status,desired_state,desired_version,api_port,ui_port) VALUES($1,$2,'Legacy','customer_identity','old@example.test','retired','retired','local-v1',32999,33999)").bind(legacy).bind(old).execute(&pool).await.unwrap();
    entitlements::map_workspace(&pool, legacy, a.principal_id, "reviewed-legacy-mapping")
        .await
        .unwrap();
    entitlements::map_workspace(&pool, legacy, a.principal_id, "repeat-mapping")
        .await
        .unwrap();
    assert_eq!(
        entitlements::map_workspace(&pool, legacy, b.principal_id, "transfer").await,
        Err(Error::Conflict)
    );
    let retained: (bool, i64) = sqlx::query_as("SELECT effects_started,(SELECT count(*) FROM platform_server_reservations WHERE deployment_id=$1) FROM platform_server_reservations WHERE deployment_id=$1").bind(old).fetch_one(&pool).await.unwrap();
    assert_eq!(retained, (true, 1));
    let inventory = entitlements::inventory(&pool).await.unwrap();
    assert!(
        inventory
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["workspace_id"] == legacy.to_string())
    );
    assert_eq!(
        runtime::presentation(&pool, legacy, b.principal_id)
            .await
            .unwrap_err(),
        Error::NotFound
    );
    assert_eq!(
        runtime::presentation(&pool, legacy, a.principal_id)
            .await
            .unwrap()
            .presentation,
        "local_developer"
    );
    // Disabled sponsors retain attribution; collaborators never acquire a fresh allowance.
    sqlx::query("UPDATE platform_principals SET enabled=false WHERE id=$1")
        .bind(a.principal_id)
        .execute(&pool)
        .await
        .unwrap();
    let sponsor: Uuid =
        sqlx::query_scalar("SELECT sponsor_id FROM platform_workspaces WHERE id=$1")
            .bind(team)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(sponsor, a.principal_id);
    pool.close().await;
    admin
        .execute(format!("DROP DATABASE {database} WITH (FORCE)").as_str())
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn rollback_and_over_limit_lifecycle_preserve_ledger() {
    use auth360_platform_domain::deployment::Command;
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let database = format!("platform_entitlement_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {database}").as_str())
        .await
        .unwrap();
    let fixture_url = format!("{}/{database}", url.rsplit_once('/').unwrap().0);
    let installation = Uuid::new_v4();
    let pool = postgres::initialize(&fixture_url, installation)
        .await
        .unwrap();
    let owner = enroll_validated_human(&pool, "https://issuer.test", "rollback-owner")
        .await
        .unwrap();
    entitlements::configure(
        &pool,
        Policy {
            revision: 1,
            enabled: true,
            paid_limit: Some(2),
            upgrade_url: None,
        },
        "fixture",
    )
    .await
    .unwrap();
    pool.execute("CREATE FUNCTION fixture_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='deployment.requested' THEN RAISE EXCEPTION 'fixture rollback'; END IF; RETURN NEW; END $$; CREATE TRIGGER fixture_fail_audit BEFORE INSERT ON platform_audit FOR EACH ROW EXECUTE FUNCTION fixture_fail_audit()").await.unwrap();
    assert_eq!(
        deployments::create(
            &pool,
            owner.workspace_id,
            owner.principal_id,
            input("rollback-request")
        )
        .await,
        Err(Error::Unavailable)
    );
    for table in [
        "platform_deployments",
        "platform_server_reservations",
        "platform_deployment_requests",
        "platform_jobs",
    ] {
        let count: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0, "partial admission in {table}");
    }
    pool.execute(
        "DROP TRIGGER fixture_fail_audit ON platform_audit; DROP FUNCTION fixture_fail_audit()",
    )
    .await
    .unwrap();
    entitlements::assign(&pool, owner.principal_id, "paid", "fixture")
        .await
        .unwrap();
    let first = deployments::create(
        &pool,
        owner.workspace_id,
        owner.principal_id,
        input("retained-first"),
    )
    .await
    .unwrap();
    let second = deployments::create(
        &pool,
        owner.workspace_id,
        owner.principal_id,
        input("retained-second"),
    )
    .await
    .unwrap();
    for _ in 0..2 {
        let lease = jobs::claim(&pool, Uuid::new_v4()).await.unwrap().unwrap();
        jobs::admit(&pool, &lease).await.unwrap();
        jobs::finish(&pool, &lease, true).await.unwrap();
    }
    entitlements::assign(&pool, owner.principal_id, "free", "fixture-downgrade")
        .await
        .unwrap();
    let summary = entitlements::summary(&pool, owner.workspace_id, owner.principal_id)
        .await
        .unwrap();
    assert_eq!(
        (summary.used, summary.remaining, summary.over_limit),
        (2, 0, true)
    );
    assert_eq!(
        deployments::create(
            &pool,
            owner.workspace_id,
            owner.principal_id,
            input("blocked-after-downgrade")
        )
        .await,
        Err(Error::EntitlementLimit)
    );
    for command in [Command::Stop, Command::Start, Command::Retire] {
        let revision: i64 =
            sqlx::query_scalar("SELECT revision FROM platform_deployments WHERE id=$1")
                .bind(first)
                .fetch_one(&pool)
                .await
                .unwrap();
        deployments::command(
            &pool,
            owner.workspace_id,
            owner.principal_id,
            first,
            revision,
            command,
        )
        .await
        .unwrap();
        let lease = jobs::claim(&pool, Uuid::new_v4()).await.unwrap().unwrap();
        assert_eq!(lease.deployment_id, first);
        jobs::admit(&pool, &lease).await.unwrap();
        jobs::finish(&pool, &lease, true).await.unwrap();
        assert_eq!(
            entitlements::summary(&pool, owner.workspace_id, owner.principal_id)
                .await
                .unwrap()
                .used,
            2
        );
    }
    assert_eq!(
        entitlements::release_no_effect(&pool, owner.workspace_id, first, "unsafe-retired-release")
            .await,
        Err(Error::Conflict)
    );
    let count_before: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_entitlement_audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    let inventory = entitlements::inventory_existing(&fixture_url, installation)
        .await
        .unwrap();
    assert!(
        inventory
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["workspace_id"] == owner.workspace_id.to_string()
                && r["over_limit"] == true
                && r["retained_servers"] == 2)
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM platform_entitlement_audit")
            .fetch_one(&pool)
            .await
            .unwrap(),
        count_before
    );
    assert_eq!(
        deployments::list(&pool, owner.workspace_id, owner.principal_id, None)
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(
        deployments::list(&pool, owner.workspace_id, owner.principal_id, None)
            .await
            .unwrap()
            .iter()
            .any(|d| d.id == second)
    );
    pool.close().await;
    admin
        .execute(format!("DROP DATABASE {database} WITH (FORCE)").as_str())
        .await
        .unwrap();
}
