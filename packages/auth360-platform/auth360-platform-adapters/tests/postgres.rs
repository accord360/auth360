//! Real PostgreSQL ownership and concurrent startup checks.
use auth360_platform_adapters::postgres::initialize;
use sqlx::{Connection, Executor, PgConnection};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn ownership_restart_concurrent_startup_and_foreign_rejection() {
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").expect("test database URL");
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let name = format!("platform_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let (base, _) = url.rsplit_once('/').unwrap();
    let fixture = format!("{base}/{name}");
    let installation = Uuid::new_v4();
    let (first, second) = tokio::join!(
        initialize(&fixture, installation),
        initialize(&fixture, installation)
    );
    let first = first.expect("first migration");
    let second = second.expect("concurrent restart");
    auth360_platform_adapters::entitlements::configure(
        &first,
        auth360_platform_adapters::entitlements::Policy {
            revision: 1,
            enabled: true,
            paid_limit: Some(60),
            upgrade_url: None,
        },
        "fixture",
    )
    .await
    .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_installation")
        .fetch_one(&first)
        .await
        .unwrap();
    assert_eq!(count, 1);
    use auth360_platform_adapters::authentication::{Authentication, OidcConfig};
    let auth = Authentication::new(
        first.clone(),
        OidcConfig {
            issuer: "http://localhost:3102/directories/test".into(),
            internal_origin: "http://127.0.0.1:9".into(),
            client_id: "test-client".into(),
            client_secret: "test-secret".into(),
            redirect_uri: "http://localhost:3000/auth/callback".into(),
        },
        installation,
        &[31; 32],
        &[32; 32],
    )
    .unwrap();
    assert!(auth.start("https://foreign.test/").await.is_err());
    let login = auth.start("/").await.unwrap();
    let url = url::Url::parse(&login.authorization_url).unwrap();
    let state = url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned();
    assert!(
        auth.complete(&state, "wrong-binding", "code")
            .await
            .is_err()
    );
    let consumed: bool =
        sqlx::query_scalar("SELECT consumed_at IS NOT NULL FROM platform_login_transactions")
            .fetch_one(&first)
            .await
            .unwrap();
    assert!(!consumed);
    assert!(auth.complete(&state, &login.binding, "code").await.is_err());

    let consumed: bool =
        sqlx::query_scalar("SELECT consumed_at IS NOT NULL FROM platform_login_transactions")
            .fetch_one(&first)
            .await
            .unwrap();
    assert!(consumed);
    assert!(auth.complete(&state, &login.binding, "code").await.is_err());

    auth.cleanup().await.expect("bounded cleanup queries");
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_login_transactions")
        .fetch_one(&first)
        .await
        .unwrap();
    assert_eq!(remaining, 0, "consumed PKCE payload removed");

    use auth360_platform_adapters::enrollment::enroll_validated_human;
    let (a, b) = tokio::join!(
        enroll_validated_human(&first, "https://issuer.test/directory", "subject-a"),
        enroll_validated_human(&second, "https://issuer.test/directory", "subject-a")
    );
    let a = a.unwrap();
    auth360_platform_adapters::entitlements::assign(&first, a.principal_id, "paid", "fixture")
        .await
        .unwrap();
    assert_eq!(a, b.unwrap());
    let other = enroll_validated_human(&first, "https://issuer.test/other", "subject-a")
        .await
        .unwrap();
    assert_ne!(a.principal_id, other.principal_id);
    assert_ne!(a.workspace_id, other.workspace_id);
    let owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform_memberships WHERE workspace_id=$1 AND role='owner'",
    )
    .bind(a.workspace_id)
    .fetch_one(&first)
    .await
    .unwrap();
    assert_eq!(owners, 1);
    use auth360_platform_adapters::deployments::{self, CreateDeployment};
    let input = || CreateDeployment {
        product: "customer-identity".into(),
        name: "First server".into(),
        administrator_identifier: "operator@example.test".into(),
        idempotency_key: "fixture-create-001".into(),
    };
    let (one, two) = tokio::join!(
        deployments::create(&first, a.workspace_id, a.principal_id, input()),
        deployments::create(&second, a.workspace_id, a.principal_id, input())
    );
    let deployment_id = one.unwrap();
    assert_eq!(deployment_id, two.unwrap());
    let mut conflicting = input();
    conflicting.name = "Different payload".into();
    assert_eq!(
        deployments::create(&first, a.workspace_id, a.principal_id, conflicting).await,
        Err(deployments::Error::Conflict)
    );
    let mut workforce = input();
    workforce.product = "workforce-identity".into();
    assert_eq!(
        deployments::create(&first, a.workspace_id, a.principal_id, workforce).await,
        Err(deployments::Error::ProductUnavailable)
    );
    assert_eq!(
        deployments::create(&first, a.workspace_id, other.principal_id, input()).await,
        Err(deployments::Error::NotFound)
    );
    assert_eq!(
        deployments::list(&first, a.workspace_id, a.principal_id, None)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        deployments::list(&first, a.workspace_id, other.principal_id, None)
            .await
            .is_err()
    );
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_jobs")
        .fetch_one(&first)
        .await
        .unwrap();
    assert_eq!(jobs, 1);

    let audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM platform_audit WHERE workspace_id=$1")
            .bind(a.workspace_id)
            .fetch_one(&first)
            .await
            .unwrap();
    assert_eq!(audits, 2);
    for role in ["owner", "admin", "developer", "business_analyst", "viewer"] {
        sqlx::query("INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,$3) ON CONFLICT(workspace_id,principal_id) DO UPDATE SET role=excluded.role").bind(a.workspace_id).bind(other.principal_id).bind(role).execute(&first).await.unwrap();
        assert!(
            deployments::list(&first, a.workspace_id, other.principal_id, None)
                .await
                .is_ok()
        );
        assert_eq!(
            deployments::configuration(&first, a.workspace_id, other.principal_id, deployment_id)
                .await
                .is_ok(),
            role != "viewer"
        );
        assert!(
            deployments::configuration(
                &first,
                other.workspace_id,
                other.principal_id,
                deployment_id
            )
            .await
            .is_err()
        );
        if matches!(role, "business_analyst" | "viewer") {
            assert_eq!(
                deployments::create(&first, a.workspace_id, other.principal_id, input()).await,
                Err(deployments::Error::Forbidden)
            );
        }
    }
    sqlx::query("DELETE FROM platform_memberships WHERE workspace_id=$1 AND principal_id=$2")
        .bind(a.workspace_id)
        .bind(other.principal_id)
        .execute(&first)
        .await
        .unwrap();
    // An audit-storage failure must roll back intent, reservations and jobs.
    sqlx::query("CREATE FUNCTION fixture_reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture audit unavailable'; END $$").execute(&first).await.unwrap();
    sqlx::query("CREATE TRIGGER fixture_reject_audit BEFORE INSERT ON platform_audit FOR EACH ROW EXECUTE FUNCTION fixture_reject_audit()").execute(&first).await.unwrap();
    let mut rejected = input();
    rejected.idempotency_key = "fixture-audit-rejection".into();
    assert_eq!(
        deployments::create(&first, a.workspace_id, a.principal_id, rejected).await,
        Err(deployments::Error::Unavailable)
    );
    sqlx::query("DROP TRIGGER fixture_reject_audit ON platform_audit")
        .execute(&first)
        .await
        .unwrap();
    let intents: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_deployments")
        .fetch_one(&first)
        .await
        .unwrap();
    assert_eq!(intents, 1);
    let charges: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_server_reservations")
        .fetch_one(&first)
        .await
        .unwrap();
    assert_eq!(charges, 1, "audit failure rolls back the allowance too");
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_jobs")
        .fetch_one(&first)
        .await
        .unwrap();
    assert_eq!(queued, 1);
    use auth360_platform_adapters::jobs;
    let lease = jobs::claim(&first, Uuid::new_v4()).await.unwrap().unwrap();
    sqlx::query(
        "UPDATE platform_memberships SET role='viewer' WHERE workspace_id=$1 AND principal_id=$2",
    )
    .bind(a.workspace_id)
    .bind(a.principal_id)
    .execute(&first)
    .await
    .unwrap();
    assert_eq!(
        jobs::admit(&first, &lease).await,
        Err(deployments::Error::Forbidden)
    );
    sqlx::query(
        "UPDATE platform_memberships SET role='owner' WHERE workspace_id=$1 AND principal_id=$2",
    )
    .bind(a.workspace_id)
    .bind(a.principal_id)
    .execute(&first)
    .await
    .unwrap();
    jobs::admit(&first, &lease).await.unwrap();
    // Revocation after admission must not strand already-created resources.
    sqlx::query(
        "UPDATE platform_memberships SET role='viewer' WHERE workspace_id=$1 AND principal_id=$2",
    )
    .bind(a.workspace_id)
    .bind(a.principal_id)
    .execute(&first)
    .await
    .unwrap();

    assert!(
        jobs::claim(&second, Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("UPDATE platform_jobs SET lease_until=now()-interval '1 second' WHERE id=$1")
        .bind(lease.id)
        .execute(&first)
        .await
        .unwrap();
    let replacement = jobs::claim(&second, Uuid::new_v4()).await.unwrap().unwrap();
    assert!(replacement.fence > lease.fence);
    assert_eq!(
        jobs::finish(&first, &lease, true).await,
        Err(deployments::Error::Conflict)
    );
    jobs::finish(&second, &replacement, true).await.unwrap();
    sqlx::query(
        "UPDATE platform_memberships SET role='owner' WHERE workspace_id=$1 AND principal_id=$2",
    )
    .bind(a.workspace_id)
    .bind(a.principal_id)
    .execute(&first)
    .await
    .unwrap();

    let handoff_envelope =
        identity_core_adapters::envelope::LocalSecretEnvelope::new(&[32; 32]).unwrap();
    let handoff_context = EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Management,
            subject: IdentityId::from_uuid(a.workspace_id),
            purpose: TokenPurpose::ClientSecret,
        },
        record: IdentityId::from_uuid(deployment_id),
    };
    let secret = "fixture-one-time-handoff-canary";
    let encrypted_handoff = handoff_envelope
        .seal(handoff_context, secret.as_bytes())
        .await
        .unwrap();
    assert!(
        !encrypted_handoff
            .windows(secret.len())
            .any(|window| window == secret.as_bytes())
    );
    sqlx::query("INSERT INTO platform_deployment_secrets(workspace_id,deployment_id,protected_config,protected_handoff,handoff_expires_at) VALUES($1,$2,$3,$4,now()+interval '15 minutes')").bind(a.workspace_id).bind(deployment_id).bind(vec![1_u8]).bind(encrypted_handoff).execute(&first).await.unwrap();
    for role in ["business_analyst", "viewer"] {
        sqlx::query("INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,$3) ON CONFLICT(workspace_id,principal_id) DO UPDATE SET role=excluded.role").bind(a.workspace_id).bind(other.principal_id).bind(role).execute(&first).await.unwrap();
        assert_eq!(
            deployments::reveal(
                &first,
                &handoff_envelope,
                a.workspace_id,
                other.principal_id,
                deployment_id
            )
            .await,
            Err(deployments::Error::Forbidden)
        );
    }
    sqlx::query("DELETE FROM platform_memberships WHERE workspace_id=$1 AND principal_id=$2")
        .bind(a.workspace_id)
        .bind(other.principal_id)
        .execute(&first)
        .await
        .unwrap();
    let (left, right) = tokio::join!(
        deployments::reveal(
            &first,
            &handoff_envelope,
            a.workspace_id,
            a.principal_id,
            deployment_id
        ),
        deployments::reveal(
            &second,
            &handoff_envelope,
            a.workspace_id,
            a.principal_id,
            deployment_id
        )
    );
    assert_eq!(
        usize::from(left.is_ok()) + usize::from(right.is_ok()),
        1,
        "only one request receives handoff"
    );
    assert_eq!(left.or(right).unwrap(), secret);
    let purged:bool=sqlx::query_scalar("SELECT protected_handoff IS NULL AND handoff_consumed_by IS NOT NULL FROM platform_deployment_secrets WHERE deployment_id=$1").bind(deployment_id).fetch_one(&first).await.unwrap();
    assert!(purged);

    use auth360_platform_adapters::workspaces::{Error, change_member};
    use auth360_platform_domain::Role;
    let team = legacy_team(&first, a.principal_id, "Team").await;
    assert_eq!(
        change_member(&first, a.principal_id, team, a.principal_id, None, 1).await,
        Err(Error::Conflict)
    );
    sqlx::query(
        "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'admin')",
    )
    .bind(team)
    .bind(other.principal_id)
    .execute(&first)
    .await
    .unwrap();
    assert_eq!(
        change_member(
            &first,
            other.principal_id,
            team,
            a.principal_id,
            Some(Role::Viewer),
            1
        )
        .await,
        Err(Error::Forbidden)
    );
    assert_eq!(
        change_member(
            &first,
            other.principal_id,
            team,
            other.principal_id,
            Some(Role::Owner),
            1
        )
        .await,
        Err(Error::Forbidden)
    );
    assert_eq!(
        change_member(
            &first,
            a.principal_id,
            team,
            other.principal_id,
            Some(Role::Owner),
            1
        )
        .await,
        Ok(2)
    );
    let (left, right) = tokio::join!(
        change_member(&first, a.principal_id, team, a.principal_id, None, 2),
        change_member(
            &second,
            other.principal_id,
            team,
            other.principal_id,
            None,
            2
        )
    );
    assert_eq!(usize::from(left.is_ok()) + usize::from(right.is_ok()), 1);
    let remaining: Uuid = sqlx::query_scalar(
        "SELECT principal_id FROM platform_memberships WHERE workspace_id=$1 AND role='owner'",
    )
    .bind(team)
    .fetch_one(&first)
    .await
    .unwrap();
    assert_eq!(
        change_member(&first, remaining, team, remaining, None, 3).await,
        Err(Error::Conflict)
    );
    assert_eq!(
        change_member(&first, remaining, Uuid::new_v4(), remaining, None, 3).await,
        Err(Error::NotFound)
    );

    use auth360_platform_adapters::invitations::Invitations;
    use identity_core_application::ports::{
        envelope::{EnvelopeContext, SecretEnvelope},
        opaque_token::{TokenContext, TokenPurpose},
    };
    use identity_core_domain::identity::{IdentityId, IdentityScope};
    let invited_team = legacy_team(&first, a.principal_id, "Invited team").await;
    let invitations = Invitations::new(
        first.clone(),
        &[31; 32],
        &[32; 32],
        "http://localhost:3000".into(),
    )
    .unwrap();
    let invitation = invitations
        .create(
            invited_team,
            a.principal_id,
            "recipient@example.test",
            Role::Developer,
            1,
        )
        .await
        .unwrap();
    let (outbox, encrypted): (Uuid, Vec<u8>) = sqlx::query_as(
        "SELECT id,protected_payload FROM platform_notification_outbox WHERE invitation_id=$1",
    )
    .bind(invitation)
    .fetch_one(&first)
    .await
    .unwrap();
    let envelope = identity_core_adapters::envelope::LocalSecretEnvelope::new(&[32; 32]).unwrap();
    // A failed delivery remains durable, with a later retry and the same secret.
    sqlx::query("UPDATE platform_notification_outbox SET protected_payload=$1 WHERE id=$2")
        .bind(vec![0u8])
        .bind(outbox)
        .execute(&first)
        .await
        .unwrap();
    assert!(
        auth360_platform_adapters::notification::deliver_one(&first, &envelope)
            .await
            .is_err()
    );
    let retry: (String, i32, bool) = sqlx::query_as(
        "SELECT status,attempts,available_at>now() FROM platform_notification_outbox WHERE id=$1",
    )
    .bind(outbox)
    .fetch_one(&first)
    .await
    .unwrap();
    assert_eq!(retry, ("pending".into(), 1, true));
    sqlx::query("UPDATE platform_notification_outbox SET protected_payload=$1 WHERE id=$2")
        .bind(&encrypted)
        .bind(outbox)
        .execute(&first)
        .await
        .unwrap();
    let mail: serde_json::Value = serde_json::from_slice(
        &envelope
            .open(
                EnvelopeContext {
                    token: TokenContext {
                        scope: IdentityScope::Management,
                        subject: IdentityId::from_uuid(invited_team),
                        purpose: TokenPurpose::Invitation,
                    },
                    record: IdentityId::from_uuid(outbox),
                },
                &encrypted,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let link = mail["body"]
        .as_str()
        .unwrap()
        .lines()
        .find(|line| line.starts_with("http://"))
        .unwrap();
    let token = url::Url::parse(link)
        .unwrap()
        .query_pairs()
        .find(|(name, _)| name == "token")
        .unwrap()
        .1
        .into_owned();
    assert!(
        invitations
            .preview(&token, "wrong@example.test")
            .await
            .is_err()
    );
    assert_eq!(
        invitations
            .preview(&token, "recipient@example.test")
            .await
            .unwrap()
            .role,
        "developer"
    );
    sqlx::query("UPDATE platform_invitations SET expires_at=now()-interval '1 second' WHERE id=$1")
        .bind(invitation)
        .execute(&first)
        .await
        .unwrap();
    assert!(
        invitations
            .preview(&token, "recipient@example.test")
            .await
            .is_err()
    );
    assert!(
        invitations
            .accept(&token, "recipient@example.test", other.principal_id)
            .await
            .is_err()
    );
    sqlx::query("UPDATE platform_invitations SET expires_at=now()+interval '7 days' WHERE id=$1")
        .bind(invitation)
        .execute(&first)
        .await
        .unwrap();
    let (accepted, replayed) = tokio::join!(
        invitations.accept(&token, "recipient@example.test", other.principal_id),
        invitations.accept(&token, "recipient@example.test", other.principal_id)
    );
    assert_eq!(
        usize::from(accepted.is_ok()) + usize::from(replayed.is_ok()),
        1
    );
    assert!(
        invitations
            .preview(&token, "recipient@example.test")
            .await
            .is_err()
    );
    change_member(
        &first,
        a.principal_id,
        invited_team,
        other.principal_id,
        Some(Role::Admin),
        3,
    )
    .await
    .unwrap();
    assert_eq!(
        invitations
            .create(
                invited_team,
                other.principal_id,
                "another@example.test",
                Role::Owner,
                4
            )
            .await,
        Err(deployments::Error::Forbidden)
    );
    let canceled = invitations
        .create(
            invited_team,
            other.principal_id,
            "another@example.test",
            Role::BusinessAnalyst,
            4,
        )
        .await
        .unwrap();
    invitations
        .revoke(invited_team, other.principal_id, canceled, 5)
        .await
        .unwrap();
    sqlx::query("UPDATE platform_principals SET enabled=false WHERE id=$1")
        .bind(a.principal_id)
        .execute(&first)
        .await
        .unwrap();
    assert!(
        enroll_validated_human(&first, "https://issuer.test/directory", "subject-a")
            .await
            .is_err()
    );

    // A corrupt envelope aborts the entire offline rotation without committing
    // earlier rows. After repair, the previous key can actually be removed.
    let ring =
        identity_core_adapters::envelope::LocalSecretEnvelope::with_keys(&[[33; 32], [32; 32]])
            .unwrap();
    assert!(
        auth360_platform_adapters::rotation::rewrap(&first, installation, &ring)
            .await
            .is_err()
    );
    let config_context = EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Management,
            subject: IdentityId::from_uuid(a.workspace_id),
            purpose: TokenPurpose::ProviderSecret,
        },
        record: IdentityId::from_uuid(deployment_id),
    };
    let protected = envelope
        .seal(config_context, b"persistent-config-canary")
        .await
        .unwrap();
    sqlx::query(
        "UPDATE platform_deployment_secrets SET protected_config=$1 WHERE deployment_id=$2",
    )
    .bind(protected)
    .bind(deployment_id)
    .execute(&first)
    .await
    .unwrap();
    assert!(
        auth360_platform_adapters::rotation::rewrap(&first, installation, &ring)
            .await
            .unwrap()
            > 0
    );
    let new_only = identity_core_adapters::envelope::LocalSecretEnvelope::new(&[33; 32]).unwrap();
    assert!(
        auth360_platform_adapters::rotation::rewrap(&first, installation, &new_only)
            .await
            .unwrap()
            > 0
    );
    let rotated: Vec<u8> = sqlx::query_scalar(
        "SELECT protected_config FROM platform_deployment_secrets WHERE deployment_id=$1",
    )
    .bind(deployment_id)
    .fetch_one(&first)
    .await
    .unwrap();
    assert_eq!(
        new_only.open(config_context, &rotated).await.unwrap(),
        b"persistent-config-canary"
    );
    assert!(envelope.open(config_context, &rotated).await.is_err());

    // Collections remain bounded and ordered within one workspace, including later pages.
    let paging = enroll_validated_human(&first, "https://issuer.test/paging", "paging-owner")
        .await
        .unwrap();
    auth360_platform_adapters::entitlements::assign(&first, paging.principal_id, "paid", "fixture")
        .await
        .unwrap();
    for index in 0..51 {
        let mut request = input();
        request.idempotency_key = format!("pagination-fixture-{index}");
        let history_id =
            deployments::create(&first, paging.workspace_id, paging.principal_id, request)
                .await
                .unwrap();
        sqlx::query(
            "UPDATE platform_deployments SET status='retired', desired_state='retired' WHERE id=$1",
        )
        .bind(history_id)
        .execute(&first)
        .await
        .unwrap();
    }
    let page = deployments::list(&first, paging.workspace_id, paging.principal_id, None)
        .await
        .unwrap();
    assert_eq!(page.len(), 50);
    let tail = deployments::list(
        &first,
        paging.workspace_id,
        paging.principal_id,
        Some(page.last().unwrap().id),
    )
    .await
    .unwrap();
    assert_eq!(tail.len(), 1);
    assert!(page.iter().all(|item| item.id != tail[0].id));
    assert!(
        deployments::list(&first, paging.workspace_id, a.principal_id, None)
            .await
            .is_err()
    );
    // A confirmation rendered before a lifecycle revision cannot enqueue any operation.
    let jobs_before: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_jobs")
        .fetch_one(&first)
        .await
        .unwrap();
    for action in [
        auth360_platform_domain::deployment::Command::Stop,
        auth360_platform_domain::deployment::Command::Retire,
        auth360_platform_domain::deployment::Command::Retry,
    ] {
        assert_eq!(
            deployments::command(
                &first,
                paging.workspace_id,
                paging.principal_id,
                page[0].id,
                0,
                action
            )
            .await,
            Err(deployments::Error::Conflict)
        );
    }
    let jobs_after: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_jobs")
        .fetch_one(&first)
        .await
        .unwrap();
    assert_eq!(jobs_before, jobs_after);

    // Composite ownership is enforced by PostgreSQL, not only by HTTP handlers.
    let foreign_secret = sqlx::query("INSERT INTO platform_deployment_secrets(workspace_id,deployment_id,protected_config) VALUES($1,$2,$3)")
        .bind(paging.workspace_id).bind(deployment_id).bind(vec![0_u8]).execute(&first).await.unwrap_err();
    assert_eq!(
        foreign_secret
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23503")
    );

    assert!(initialize(&fixture, Uuid::new_v4()).await.is_err());
    sqlx::query("CREATE TABLE unrelated_product(id integer)")
        .execute(&first)
        .await
        .unwrap();
    assert!(initialize(&fixture, installation).await.is_err());
    sqlx::query("DROP TABLE unrelated_product")
        .execute(&first)
        .await
        .unwrap();
    first.close().await;
    second.close().await;
    let restart = initialize(&fixture, installation).await.unwrap();
    restart.close().await;
    admin
        .execute(format!("DROP DATABASE {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let foreign = sqlx::PgPool::connect(&fixture).await.unwrap();
    sqlx::query("CREATE TABLE customer_installation(id integer)")
        .execute(&foreign)
        .await
        .unwrap();
    assert!(initialize(&fixture, installation).await.is_err());
    let altered: bool =
        sqlx::query_scalar("SELECT to_regclass('platform_installation') IS NOT NULL")
            .fetch_one(&foreign)
            .await
            .unwrap();
    assert!(!altered);
    foreign.close().await;
    admin
        .execute(format!("DROP DATABASE {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
}

// Existing teams remain supported; seed legacy data without invoking creation.
async fn legacy_team(pool: &sqlx::PgPool, owner: Uuid, name: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team',$2)")
        .bind(id)
        .bind(name)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'owner')",
    )
    .bind(id)
    .bind(owner)
    .execute(pool)
    .await
    .unwrap();
    id
}
