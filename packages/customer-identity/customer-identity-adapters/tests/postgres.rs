//! Real PostgreSQL checks; explicitly run ignored tests with a CREATEDB fixture role.
use customer_identity_adapters::{
    config::Config, postgres::PostgresProbe, telemetry::Measurements,
};
use customer_identity_application::ReadinessProbe;
use opentelemetry::metrics::MeterProvider;
use sqlx::{ConnectOptions, PgPool};
use uuid::Uuid;

// Shared signed fixtures also supply assertion cases for the core verifier tests.
#[allow(dead_code)]
#[path = "../../../identity-core/identity-core-adapters/tests/support/passkey.rs"]
mod passkey_fixture;

/// Exercises the actual router, dedicated proof headers and public serialization
/// from password-free admission to login and policy no-stranding decisions.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn passkey_http_password_free_journey_and_policy_guards() {
    use customer_identity_adapters::challenge_store::{ChallengeDelivery, challenge_context};
    use customer_identity_domain::challenge::ChallengePurpose;
    use identity_core_adapters::envelope::LocalSecretEnvelope;
    use identity_core_application::{
        passkey::{ServerData, StartedCeremony},
        ports::envelope::SecretEnvelope,
    };
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
    use serde_json::{Value, json};
    async fn call(
        router: &axum::Router,
        path: &str,
        body: Value,
        session: Option<&str>,
        grant: Option<&str>,
        browser: &str,
        origin: &str,
    ) -> (u16, Value) {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("origin", origin)
            .header("x-customer-browser", browser)
            .extension(axum::extract::ConnectInfo(
                "127.0.0.1:4567".parse::<std::net::SocketAddr>().unwrap(),
            ));
        if let Some(value) = session {
            request = request.header("authorization", format!("Bearer {value}"));
        }
        if let Some(value) = grant {
            request = request.header("x-passkey-grant", value);
        }
        let response = router
            .clone()
            .oneshot(
                request
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_options(&fixture, true, true, None, false, true).await;
    let pool = probe.pool();
    let directory = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,passkeys_allowed) VALUES($1,'HTTP passkeys',$2,'active','open',true)").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
    let path =
        |suffix: &str| format!("/v1/identity-directories/{directory}/auth/passkeys/{suffix}");
    let browser = "http-passkey-browser";
    let origin = "http://localhost:3000";
    let input = json!({"identifier":"http-passkey@example.test","display_name":"HTTP passkey"});
    assert_eq!(
        call(
            &router,
            &path("signup"),
            input.clone(),
            None,
            None,
            browser,
            "https://attacker.example"
        )
        .await
        .0,
        403
    );
    let mut password_input = input.clone();
    password_input["password"] = "must-not-create-a-password".into();
    assert_eq!(
        call(
            &router,
            &path("signup"),
            password_input,
            None,
            None,
            browser,
            origin
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(&router, &path("signup"), input, None, None, browser, origin)
            .await
            .0,
        200
    );
    let (email,user,encrypted):(Uuid,Uuid,Vec<u8>)=sqlx::query_as("SELECT id,user_id,encrypted_payload FROM customer_delivery_outbox WHERE identity_directory_id=$1 AND purpose='passkey_signup' AND status='pending'").bind(directory).fetch_one(&pool).await.unwrap();
    let payload: ChallengeDelivery = serde_json::from_slice(
        &LocalSecretEnvelope::new(&[4; 32])
            .unwrap()
            .open(
                challenge_context(
                    IdentityDirectoryId::from_uuid(directory),
                    IdentityId::from_uuid(user),
                    ChallengePurpose::PasskeySignup,
                    IdentityId::from_uuid(email),
                ),
                &encrypted,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let verified = call(
        &router,
        &path("signup/verify"),
        json!({"token":payload.token}),
        None,
        None,
        browser,
        origin,
    )
    .await;
    assert_eq!(verified.0, 200, "{}", verified.1);
    let grant = verified.1["enrollment_grant"].as_str().unwrap();
    assert_eq!(
        call(
            &router,
            &path("registration/begin"),
            json!({"name":"Device"}),
            None,
            Some(grant),
            "other-browser",
            origin
        )
        .await
        .0,
        401
    );
    let started = call(
        &router,
        &path("registration/begin"),
        json!({"name":"Device"}),
        None,
        Some(grant),
        browser,
        origin,
    )
    .await;
    assert_eq!(started.0, 200, "{}", started.1);
    assert!(!started.1.to_string().contains("server_state"));
    assert!(!started.1.to_string().contains(grant));
    let mut key = passkey_fixture::Authenticator::new();
    let handle: Uuid =
        sqlx::query_scalar("SELECT user_handle FROM customer_passkey_users WHERE user_id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap();
    key.handle = *handle.as_bytes();
    let signed = key.registration(
        &StartedCeremony {
            public_options: serde_json::to_vec(&started.1["public_options"]).unwrap(),
            state: ServerData::new(vec![1]).unwrap(),
        },
        "localhost",
        origin,
        5,
    );
    let finished = call(
        &router,
        &path("registration/finish"),
        json!({"ceremony_id":started.1["ceremony_id"],"response":signed}),
        None,
        Some(grant),
        browser,
        origin,
    )
    .await;
    assert_eq!(finished.0, 200, "{}", finished.1);
    assert_eq!(finished.1["recovery_codes"].as_array().unwrap().len(), 8);
    let grant = finished.1["grant"]["enrollment_grant"].as_str().unwrap();
    assert_eq!(
        call(
            &router,
            &path("registration/confirm"),
            json!({"saved":true}),
            None,
            Some(grant),
            browser,
            origin
        )
        .await
        .0,
        200
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_user_credentials WHERE user_id=$1"
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    let started = call(
        &router,
        &path("login/begin"),
        json!({"identifier":"http-passkey@example.test"}),
        None,
        None,
        browser,
        origin,
    )
    .await;
    assert_eq!(started.0, 200, "{}", started.1);
    let signed = key.assertion(
        &StartedCeremony {
            public_options: serde_json::to_vec(&started.1["public_options"]).unwrap(),
            state: ServerData::new(vec![1]).unwrap(),
        },
        "localhost",
        origin,
        5,
        1,
    );
    let logged = call(
        &router,
        &path("login/finish"),
        json!({"ceremony_id":started.1["ceremony_id"],"response":signed}),
        None,
        None,
        browser,
        origin,
    )
    .await;
    assert_eq!(logged.0, 200, "{}", logged.1);
    let session = logged.1["access_token"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{directory}/me"),
            Some(session),
            json!(null)
        )
        .await
        .0,
        200
    );
    let admin = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(business_request(&router,"POST","/v1/admin/me/password",admin.1["access_token"].as_str(),json!({"current_password":" correct café ","new_password":"new admin passkey policy password"})).await.0,200);
    let admin = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"new admin passkey policy password"}),
    )
    .await;
    let admin = admin.1["access_token"].as_str().unwrap();
    let policy =
        |kind: &str| format!("/v1/admin/identity-directories/{directory}/passkey-policy/{kind}");
    let unsafe_change =
        json!({"expected_revision":1,"allow_passkeys":false,"require_passkey":false});
    let preview = business_request(
        &router,
        "POST",
        &policy("preview"),
        Some(admin),
        unsafe_change.clone(),
    )
    .await;
    assert_eq!(preview.0, 200, "{}", preview.1);
    assert_eq!(preview.1["passkey_only_users"], 1);
    assert!(
        preview.1["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "passkey_only_users_would_lose_access")
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &policy("apply"),
            Some(admin),
            unsafe_change
        )
        .await
        .0,
        409
    );
    // A scoped customer session has no policy authority.
    assert_eq!(
        business_request(
            &router,
            "POST",
            &policy("apply"),
            Some(session),
            json!({"expected_revision":1,"allow_passkeys":true,"require_passkey":true})
        )
        .await
        .0,
        401
    );
    let applied = business_request(
        &router,
        "POST",
        &policy("apply"),
        Some(admin),
        json!({"expected_revision":1,"allow_passkeys":true,"require_passkey":true}),
    )
    .await;
    assert_eq!(applied.0, 200, "{}", applied.1);
    assert_eq!(applied.1["revision"], 2);
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{directory}/me"),
            Some(session),
            json!(null)
        )
        .await
        .0,
        401
    );
    // Explicit invitations remain password-free even under a directory-wide
    // passkey requirement; the email proof may authorize only its pending owner.
    let invited = business_request(
        &router,
        "POST",
        &format!("/v1/admin/identity-directories/{directory}/users/invitations"),
        Some(admin),
        json!({"identifier":"invited-passkey@example.test","display_name":"Invited passkey"}),
    )
    .await;
    assert_eq!(invited.0, 200, "{}", invited.1);
    let invited_user = Uuid::parse_str(invited.1["user_id"].as_str().unwrap()).unwrap();
    let (email,encrypted):(Uuid,Vec<u8>)=sqlx::query_as("SELECT id,encrypted_payload FROM customer_delivery_outbox WHERE identity_directory_id=$1 AND user_id=$2 AND purpose='invitation' AND status='pending'").bind(directory).bind(invited_user).fetch_one(&pool).await.unwrap();
    let proof: ChallengeDelivery = serde_json::from_slice(
        &LocalSecretEnvelope::new(&[4; 32])
            .unwrap()
            .open(
                challenge_context(
                    IdentityDirectoryId::from_uuid(directory),
                    IdentityId::from_uuid(invited_user),
                    ChallengePurpose::Invitation,
                    IdentityId::from_uuid(email),
                ),
                &encrypted,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let verified = call(
        &router,
        &path("invitation/verify"),
        json!({"token":proof.token}),
        None,
        None,
        browser,
        origin,
    )
    .await;
    assert_eq!(verified.0, 200, "{}", verified.1);
    let grant = verified.1["enrollment_grant"].as_str().unwrap();
    let started = call(
        &router,
        &path("registration/begin"),
        json!({"name":"Invited authenticator"}),
        None,
        Some(grant),
        browser,
        origin,
    )
    .await;
    assert_eq!(started.0, 200, "{}", started.1);
    let handle:Uuid=sqlx::query_scalar("SELECT user_handle FROM customer_passkey_users WHERE identity_directory_id=$1 AND user_id=$2").bind(directory).bind(invited_user).fetch_one(&pool).await.unwrap();
    let mut key = passkey_fixture::Authenticator::new();
    key.id = vec![48; 32];
    key.handle = *handle.as_bytes();
    let signed = key.registration(
        &StartedCeremony {
            public_options: serde_json::to_vec(&started.1["public_options"]).unwrap(),
            state: ServerData::new(vec![1]).unwrap(),
        },
        "localhost",
        origin,
        5,
    );
    let staged = call(
        &router,
        &path("registration/finish"),
        json!({"ceremony_id":started.1["ceremony_id"],"response":signed}),
        None,
        Some(grant),
        browser,
        origin,
    )
    .await;
    assert_eq!(staged.0, 200, "{}", staged.1);
    let grant = staged.1["grant"]["enrollment_grant"].as_str().unwrap();
    assert_eq!(
        call(
            &router,
            &path("registration/confirm"),
            json!({"saved":true}),
            None,
            Some(grant),
            browser,
            origin
        )
        .await
        .0,
        200
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT status FROM customer_users WHERE identity_directory_id=$1 AND id=$2"
        )
        .bind(directory)
        .bind(invited_user)
        .fetch_one(&pool)
        .await
        .unwrap(),
        "active"
    );
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2").bind(directory).bind(invited_user).fetch_one(&pool).await.unwrap(),0);
    probe.close().await;
    pool.close().await;
    fixture.cleanup().await;
}

/// Existing password owners need their current password, with current session and
/// credential checks repeated after verification; cancellation leaves methods intact.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn passkey_existing_password_enrollment_preserves_current_methods() {
    use customer_identity_adapters::{
        challenge_store::PgChallengeStore, identity_store::PgIdentityStore,
        passkey_enrollment::PgPasskeyPasswordEnrollment,
        passkey_registration::PgPasskeyRegistration,
    };
    use customer_identity_application::passkey::{
        CustomerPasskeyError, CustomerPasskeyPasswordEnrollment, CustomerPasskeyRegistration,
    };
    use customer_identity_domain::passkey::PasskeyName;
    use identity_core_adapters::{
        envelope::LocalSecretEnvelope, passkey::WebauthnPasskeys, password::Argon2PasswordVerifier,
    };
    use identity_core_application::{
        authentication::input::{AttemptSource, Password},
        passkey::{CredentialResponse, ServerData, StartedCeremony},
        session::token::SessionToken,
    };
    use identity_core_domain::identity::IdentityDirectoryId;
    use std::sync::Arc;
    let fixture = Fixture::new().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let pool = probe.pool();
    let directory = IdentityDirectoryId::from_uuid(Uuid::new_v4());
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,passkeys_allowed) VALUES($1,'Existing passkeys',$2,'active','closed',true)").bind(directory.as_uuid()).bind(format!("https://example.test/{}",directory.as_uuid())).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkey_rp(singleton,rp_id,allowed_origins,proof_key_binding) VALUES(true,'id.example.test','[\"https://id.example.test\"]',decode(repeat('11',32),'hex'))").execute(&pool).await.unwrap();
    let user = Uuid::new_v4();
    let session = SessionToken::new(
        seed_customer_session(
            &pool,
            *directory.as_uuid(),
            user,
            "existing-passkey@example.test",
        )
        .await,
    )
    .unwrap();
    let passwords = Arc::new(
        Argon2PasswordVerifier::new(Default::default())
            .await
            .unwrap(),
    );
    let hash = customer_identity_application::enrollment::enroll_password(
        passwords.as_ref(),
        "a deliberately separate existing password".into(),
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES($1,$2,$3)").bind(directory.as_uuid()).bind(user).bind(hash.expose_secret()).execute(&pool).await.unwrap();
    let identities = PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]);
    let challenges = PgChallengeStore::new(
        identities,
        &[3; 32],
        LocalSecretEnvelope::new(&[4; 32]).unwrap(),
        passwords.clone(),
    );
    let browser = SessionToken::new("existing-enrollment-browser".into()).unwrap();
    let source = AttemptSource::new("existing-enrollment-fixture".into()).unwrap();
    let port = PgPasskeyPasswordEnrollment {
        challenges: &challenges,
        passwords: passwords.as_ref(),
        directory,
        session: &session,
        browser: &browser,
        source: &source,
        configuration_revision: 1,
    };
    assert_eq!(
        port.authorize(Password::new("wrong-password".into()).unwrap())
            .await
            .unwrap_err(),
        CustomerPasskeyError::Unauthenticated
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_passkey_flows")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    let grant = port
        .authorize(Password::new("a deliberately separate existing password".into()).unwrap())
        .await
        .unwrap();
    let verifier = WebauthnPasskeys::new(
        "id.example.test",
        &["https://id.example.test".into()],
        false,
    )
    .unwrap();
    let deployment = sqlx::query_scalar("SELECT deployment_id FROM customer_installation")
        .fetch_one(&pool)
        .await
        .unwrap();
    let register = PgPasskeyRegistration {
        challenges: &challenges,
        directory,
        grant: &grant.token,
        browser: &browser,
        source: &source,
        verifier: &verifier,
        deployment,
        configuration_revision: 1,
    };
    let options = register
        .begin(PasskeyName::new("My first passkey".into()).unwrap())
        .await
        .unwrap();
    let mut key = passkey_fixture::Authenticator::new();
    let handle: Uuid =
        sqlx::query_scalar("SELECT user_handle FROM customer_passkey_users WHERE user_id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap();
    key.handle = *handle.as_bytes();
    let response = key.registration(
        &StartedCeremony {
            public_options: options.public_options,
            state: ServerData::new(vec![1]).unwrap(),
        },
        "id.example.test",
        "https://id.example.test",
        5,
    );
    let staged = register
        .complete(
            options.ceremony_id,
            CredentialResponse::new(serde_json::to_vec(&response).unwrap()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT password_hash FROM customer_user_credentials WHERE user_id=$1"
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap(),
        hash.expose_secret()
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT revoked FROM customer_user_sessions WHERE user_id=$1"
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    // Revoking the source actor after staging must prevent final activation.
    sqlx::query("UPDATE customer_user_sessions SET revoked=true WHERE user_id=$1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    let confirm = PgPasskeyRegistration {
        grant: &staged.grant.token,
        ..register
    };
    assert!(confirm.confirm(true).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_passkeys WHERE status='active'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_user_credentials WHERE user_id=$1"
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    probe.close().await;
    pool.close().await;
    fixture.cleanup().await;
}

/// Password-free admission yields only restricted enrollment authority after a
/// single-use, browser-bound email proof; audit failure rolls the transition back.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn passkey_signup_email_is_restricted_bound_and_atomic() {
    use customer_identity_adapters::{
        challenge_store::{ChallengeDelivery, PgChallengeStore, challenge_context},
        identity_store::PgIdentityStore,
        passkey_signup::PgPasskeySignup,
    };
    use customer_identity_application::{
        challenge::{CompleteChallenge, CustomerChallenges},
        passkey::*,
    };
    use customer_identity_domain::challenge::ChallengePurpose;
    use identity_core_adapters::{envelope::LocalSecretEnvelope, password::Argon2PasswordVerifier};
    use identity_core_application::{
        authentication::input::AttemptSource,
        ports::{envelope::SecretEnvelope, session::SessionReader},
        session::token::SessionToken,
    };
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
    use std::sync::Arc;
    let fixture = Fixture::new().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let pool = fixture.control().await;
    let directory = IdentityDirectoryId::from_uuid(Uuid::new_v4());
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,passkeys_allowed) VALUES($1,'Passkey signup',$2,'active','open',true)").bind(directory.as_uuid()).bind(format!("https://example.test/{}",directory.as_uuid())).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkey_rp(singleton,rp_id,allowed_origins,proof_key_binding) VALUES(true,'id.example.test','[\"https://id.example.test\"]',decode(repeat('11',32),'hex'))").execute(&pool).await.unwrap();
    let identities = PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]);
    let challenges = PgChallengeStore::new(
        identities.clone(),
        &[3; 32],
        LocalSecretEnvelope::new(&[4; 32]).unwrap(),
        Arc::new(
            Argon2PasswordVerifier::new(Default::default())
                .await
                .unwrap(),
        ),
    );
    let source = AttemptSource::new("passkey-signup-fixture".into()).unwrap();
    let port = PgPasskeySignup {
        challenges: &challenges,
        source: &source,
        configuration_revision: 1,
    };
    let signup = || RequestPasskeySignup {
        directory,
        identifier: "new-passkey@example.test".into(),
        display_name: "New customer".into(),
        browser: SessionToken::new("initiating-browser-proof".into()).unwrap(),
    };
    port.request(signup()).await.unwrap();
    port.request(signup()).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_users")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_user_credentials")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    let (id,user,encrypted):(Uuid,Uuid,Vec<u8>)=sqlx::query_as("SELECT id,user_id,encrypted_payload FROM customer_delivery_outbox WHERE purpose='passkey_signup' AND status='pending'").fetch_one(&pool).await.unwrap();
    let envelope = LocalSecretEnvelope::new(&[4; 32]).unwrap();
    let payload: ChallengeDelivery = serde_json::from_slice(
        &envelope
            .open(
                challenge_context(
                    directory,
                    IdentityId::from_uuid(user),
                    ChallengePurpose::PasskeySignup,
                    IdentityId::from_uuid(id),
                ),
                &encrypted,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let verify = |kind, browser: &str| VerifyPasskeySignup {
        directory,
        kind,
        token: SessionToken::new(payload.token.clone()).unwrap(),
        browser: SessionToken::new(browser.into()).unwrap(),
    };
    assert!(
        port.verify(verify(PasskeySignupProof::Signup, "foreign-browser"))
            .await
            .is_err()
    );
    assert!(
        port.verify(verify(
            PasskeySignupProof::Invitation,
            "initiating-browser-proof"
        ))
        .await
        .is_err()
    );
    assert!(
        challenges
            .complete(CompleteChallenge {
                directory,
                purpose: ChallengePurpose::PasskeySignup,
                token: SessionToken::new(payload.token.clone()).unwrap(),
                password: None
            })
            .await
            .is_err()
    );
    sqlx::raw_sql("CREATE FUNCTION fixture_passkey_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='passkey.signup_verified' THEN RAISE EXCEPTION 'fixture audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER fixture_passkey_audit_failure BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION fixture_passkey_audit_failure()").execute(&pool).await.unwrap();
    assert_eq!(
        port.verify(verify(
            PasskeySignupProof::Signup,
            "initiating-browser-proof"
        ))
        .await
        .unwrap_err(),
        CustomerPasskeyError::Unavailable
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT consumed FROM customer_user_challenges WHERE id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    sqlx::query("DROP TRIGGER fixture_passkey_audit_failure ON customer_identity_audit")
        .execute(&pool)
        .await
        .unwrap();
    let grant = port
        .verify(verify(
            PasskeySignupProof::Signup,
            "initiating-browser-proof",
        ))
        .await
        .unwrap();
    assert!(
        port.verify(verify(
            PasskeySignupProof::Signup,
            "initiating-browser-proof"
        ))
        .await
        .is_err()
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM customer_users WHERE id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap(),
        "pending"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_user_sessions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert!(
        identities
            .find_session(
                IdentityScope::Application {
                    directory_id: directory
                },
                &grant.token
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(!format!("{grant:?}").contains(grant.token.expose_secret()));
    // Continue through real signed registration, staging and kit acknowledgment.
    use customer_identity_adapters::passkey_registration::PgPasskeyRegistration;
    use customer_identity_domain::passkey::PasskeyName;
    use identity_core_application::passkey::{
        CredentialResponse, PasskeyError, ServerData, StartedCeremony,
    };
    let verifier = identity_core_adapters::passkey::WebauthnPasskeys::new(
        "id.example.test",
        &["https://id.example.test".into()],
        false,
    )
    .unwrap();
    let deployment: Uuid =
        sqlx::query_scalar("SELECT deployment_id FROM customer_installation WHERE singleton")
            .fetch_one(&pool)
            .await
            .unwrap();
    let browser = SessionToken::new("initiating-browser-proof".into()).unwrap();
    let registration = PgPasskeyRegistration {
        challenges: &challenges,
        directory,
        grant: &grant.token,
        browser: &browser,
        source: &source,
        verifier: &verifier,
        deployment,
        configuration_revision: 1,
    };
    let options = registration
        .begin(PasskeyName::new("My passkey".into()).unwrap())
        .await
        .unwrap();
    let started = StartedCeremony {
        public_options: options.public_options,
        state: ServerData::new(vec![1]).unwrap(),
    };
    let mut authenticator = passkey_fixture::Authenticator::new();
    let signed =
        authenticator.registration(&started, "id.example.test", "https://id.example.test", 5);
    let response = || CredentialResponse::new(serde_json::to_vec(&signed).unwrap()).unwrap();
    sqlx::raw_sql("CREATE OR REPLACE FUNCTION fixture_passkey_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='passkey.registration_staged' THEN RAISE EXCEPTION 'fixture audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER fixture_passkey_audit_failure BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION fixture_passkey_audit_failure()").execute(&pool).await.unwrap();
    assert_eq!(
        registration
            .complete(options.ceremony_id, response())
            .await
            .unwrap_err(),
        PasskeyError::Unavailable
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_passkeys")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_passkey_recovery_codes")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    sqlx::query("DROP TRIGGER fixture_passkey_audit_failure ON customer_identity_audit")
        .execute(&pool)
        .await
        .unwrap();
    let staged = registration
        .complete(options.ceremony_id, response())
        .await
        .unwrap();
    assert_eq!(staged.recovery_codes.len(), 8);
    assert!(
        registration
            .complete(options.ceremony_id, response())
            .await
            .is_err()
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM customer_users WHERE id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap(),
        "pending"
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM customer_passkeys")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "staged"
    );
    let confirm = PgPasskeyRegistration {
        grant: &staged.grant.token,
        ..registration
    };
    assert!(confirm.confirm(false).await.is_err());
    sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES($1,$2,'untrusted pending credential')").bind(directory.as_uuid()).bind(user).execute(&pool).await.unwrap();
    sqlx::raw_sql("CREATE OR REPLACE FUNCTION fixture_passkey_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='passkey.signup_activated' THEN RAISE EXCEPTION 'fixture audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER fixture_passkey_audit_failure BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION fixture_passkey_audit_failure()").execute(&pool).await.unwrap();
    assert_eq!(
        confirm.confirm(true).await.unwrap_err(),
        PasskeyError::Unavailable
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM customer_users WHERE id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap(),
        "pending"
    );
    sqlx::query("DROP TRIGGER fixture_passkey_audit_failure ON customer_identity_audit")
        .execute(&pool)
        .await
        .unwrap();
    confirm.confirm(true).await.unwrap();
    assert!(confirm.confirm(true).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM customer_users WHERE id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap(),
        "active"
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM customer_passkeys")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "active"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_user_credentials")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_user_sessions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    use customer_identity_adapters::passkey_authentication::PgPasskeyAuthentication;
    use identity_core_domain::session::AuthenticationEvidence;
    let handle:Uuid=sqlx::query_scalar("SELECT user_handle FROM customer_passkey_users WHERE identity_directory_id=$1 AND user_id=$2").bind(directory.as_uuid()).bind(user).fetch_one(&pool).await.unwrap();
    authenticator.handle = *handle.as_bytes();
    let authentication = PgPasskeyAuthentication {
        management: None,
        challenges: &challenges,
        directory,
        browser: &browser,
        source: &source,
        verifier: &verifier,
        deployment,
        configuration_revision: 1,
    };
    let unknown = authentication
        .begin("unknown@example.test".into())
        .await
        .unwrap();
    let again = authentication
        .begin("UNKNOWN@example.test".into())
        .await
        .unwrap();
    let unknown_options: serde_json::Value =
        serde_json::from_slice(&unknown.public_options).unwrap();
    let again_options: serde_json::Value = serde_json::from_slice(&again.public_options).unwrap();
    assert_eq!(
        unknown_options["publicKey"]["allowCredentials"],
        again_options["publicKey"]["allowCredentials"]
    );
    assert_ne!(
        unknown_options["publicKey"]["challenge"],
        again_options["publicKey"]["challenge"]
    );
    let login_options = authentication
        .begin(" NEW-PASSKEY@example.test ".into())
        .await
        .unwrap();
    let known: serde_json::Value = serde_json::from_slice(&login_options.public_options).unwrap();
    assert_eq!(
        known["publicKey"]["allowCredentials"]
            .as_array()
            .unwrap()
            .len(),
        20
    );
    assert_eq!(
        unknown_options["publicKey"]["allowCredentials"]
            .as_array()
            .unwrap()
            .len(),
        20
    );
    assert_eq!(
        known["publicKey"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        unknown_options["publicKey"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>()
    );
    let started = StartedCeremony {
        public_options: login_options.public_options,
        state: ServerData::new(vec![1]).unwrap(),
    };
    let signed =
        authenticator.assertion(&started, "id.example.test", "https://id.example.test", 5, 1);
    let response = || CredentialResponse::new(serde_json::to_vec(&signed).unwrap()).unwrap();
    sqlx::raw_sql("CREATE OR REPLACE FUNCTION fixture_passkey_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='passkey.authenticated' THEN RAISE EXCEPTION 'fixture audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER fixture_passkey_audit_failure BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION fixture_passkey_audit_failure()").execute(&pool).await.unwrap();
    assert_eq!(
        authentication
            .complete(
                login_options.ceremony_id,
                authenticator.id.clone(),
                response()
            )
            .await
            .unwrap_err(),
        PasskeyError::Unavailable
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_user_sessions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT counter FROM customer_passkeys")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    sqlx::query("DROP TRIGGER fixture_passkey_audit_failure ON customer_identity_audit")
        .execute(&pool)
        .await
        .unwrap();
    let login = authentication
        .complete(
            login_options.ceremony_id,
            authenticator.id.clone(),
            response(),
        )
        .await
        .unwrap();
    assert!(
        authentication
            .complete(
                login_options.ceremony_id,
                authenticator.id.clone(),
                response()
            )
            .await
            .is_err()
    );
    let snapshot = identities
        .find_session(
            IdentityScope::Application {
                directory_id: directory,
            },
            &login.token,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(snapshot.identity.eligible);
    assert_eq!(*snapshot.session.owner().id().as_uuid(), user);
    assert!(matches!(
        snapshot.session.evidence(),
        AuthenticationEvidence::Passkey { .. }
    ));
    assert!(
        identities
            .find_session(IdentityScope::Management, &login.token)
            .await
            .unwrap()
            .is_none()
    );
    // Existing email-only password recovery cannot create a fallback credential.
    use customer_identity_application::enrollment::CustomerEnrollment;
    challenges
        .resend(directory, "new-passkey@example.test".into(), true)
        .await
        .unwrap();
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM customer_delivery_outbox WHERE purpose='recovery' AND status='pending'").fetch_one(&pool).await.unwrap(),0);
    use identity_core_application::ports::opaque_token::OpaqueTokenProtector;
    let old_proof = Uuid::new_v4();
    let secret = SessionToken::new("fixture-old-password-recovery".into()).unwrap();
    let protector = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[3; 32]);
    let recovery_verifier = protector.derive(
        challenge_context(
            directory,
            IdentityId::from_uuid(user),
            ChallengePurpose::Recovery,
            IdentityId::from_uuid(old_proof),
        )
        .token,
        &secret,
    );
    let security: i64 =
        sqlx::query_scalar("SELECT security_revision FROM customer_users WHERE id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query("INSERT INTO customer_user_challenges(identity_directory_id,id,user_id,purpose,token_verifier,security_revision,expires_at_seconds) VALUES($1,$2,$3,'recovery',$4,$5,$6)").bind(directory.as_uuid()).bind(old_proof).bind(user).bind(recovery_verifier.expose_bytes().as_slice()).bind(security).bind(jiff::Timestamp::now().as_second()+1800).execute(&pool).await.unwrap();
    let hashes = Argon2PasswordVerifier::new(Default::default())
        .await
        .unwrap();
    let password = customer_identity_application::enrollment::enroll_password(
        &hashes,
        "would create an unsafe fallback".into(),
    )
    .await
    .unwrap();
    assert!(
        challenges
            .complete(CompleteChallenge {
                directory,
                purpose: ChallengePurpose::Recovery,
                token: SessionToken::new(format!("{old_proof}.{}", secret.expose_secret()))
                    .unwrap(),
                password: Some(password)
            })
            .await
            .is_err()
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_user_credentials")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    // Start an independent recovery window after deliberate negative attempts.
    sqlx::query("UPDATE customer_authentication_attempts SET window_start=0")
        .execute(&pool)
        .await
        .unwrap();
    use customer_identity_adapters::passkey_recovery::PgPasskeyRecovery;
    let recovery = PgPasskeyRecovery {
        challenges: &challenges,
        source: &source,
        configuration_revision: 1,
    };
    let recover = |code: &str| RequestPasskeyRecovery {
        directory,
        identifier: "new-passkey@example.test".into(),
        code: SessionToken::new(code.into()).unwrap(),
        browser: SessionToken::new("recovery-browser-proof".into()).unwrap(),
    };
    recovery
        .request(recover("wrong-offline-code"))
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_delivery_outbox WHERE purpose='passkey_recovery'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    recovery
        .request(recover(staged.recovery_codes[0].expose_secret()))
        .await
        .unwrap();
    let (email,encrypted):(Uuid,Vec<u8>)=sqlx::query_as("SELECT id,encrypted_payload FROM customer_delivery_outbox WHERE purpose='passkey_recovery' AND status='pending'").fetch_one(&pool).await.unwrap();
    let payload: ChallengeDelivery = serde_json::from_slice(
        &envelope
            .open(
                challenge_context(
                    directory,
                    IdentityId::from_uuid(user),
                    ChallengePurpose::PasskeyRecovery,
                    IdentityId::from_uuid(email),
                ),
                &encrypted,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let confirm_email = |browser: &str| VerifyPasskeyRecovery {
        directory,
        token: SessionToken::new(payload.token.clone()).unwrap(),
        browser: SessionToken::new(browser.into()).unwrap(),
    };
    assert!(
        recovery
            .verify(confirm_email("wrong-browser"))
            .await
            .is_err()
    );
    sqlx::raw_sql("CREATE OR REPLACE FUNCTION fixture_passkey_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='passkey.recovery_verified' THEN RAISE EXCEPTION 'fixture audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER fixture_passkey_audit_failure BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION fixture_passkey_audit_failure()").execute(&pool).await.unwrap();
    assert_eq!(
        recovery
            .verify(confirm_email("recovery-browser-proof"))
            .await
            .unwrap_err(),
        CustomerPasskeyError::Unavailable
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_passkey_recovery_codes WHERE consumed"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    sqlx::query("DROP TRIGGER fixture_passkey_audit_failure ON customer_identity_audit")
        .execute(&pool)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        recovery.verify(confirm_email("recovery-browser-proof")),
        recovery.verify(confirm_email("recovery-browser-proof"))
    );
    let recovered = match (a, b) {
        (Ok(grant), Err(_)) | (Err(_), Ok(grant)) => grant,
        _ => panic!("exactly one recovery completion must commit"),
    };
    assert!(
        recovery
            .verify(confirm_email("recovery-browser-proof"))
            .await
            .is_err()
    );
    assert!(
        identities
            .find_session(
                IdentityScope::Application {
                    directory_id: directory
                },
                &recovered.token
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        identities
            .find_session(
                IdentityScope::Application {
                    directory_id: directory
                },
                &login.token
            )
            .await
            .unwrap()
            .unwrap()
            .identity
            .eligible
    );
    let recovery_browser = SessionToken::new("recovery-browser-proof".into()).unwrap();
    let replacement = PgPasskeyRegistration {
        challenges: &challenges,
        directory,
        grant: &recovered.token,
        browser: &recovery_browser,
        source: &source,
        verifier: &verifier,
        deployment,
        configuration_revision: 1,
    };
    let options = replacement
        .begin(PasskeyName::new("Replacement passkey".into()).unwrap())
        .await
        .unwrap();
    let started = StartedCeremony {
        public_options: options.public_options,
        state: ServerData::new(vec![1]).unwrap(),
    };
    let mut new_key = passkey_fixture::Authenticator::new();
    new_key.id = vec![43; 32];
    new_key.handle = *handle.as_bytes();
    let signed = new_key.registration(&started, "id.example.test", "https://id.example.test", 5);
    let replaced = replacement
        .complete(
            options.ceremony_id,
            CredentialResponse::new(serde_json::to_vec(&signed).unwrap()).unwrap(),
        )
        .await
        .unwrap();
    assert!(
        identities
            .find_session(
                IdentityScope::Application {
                    directory_id: directory
                },
                &login.token
            )
            .await
            .unwrap()
            .unwrap()
            .identity
            .eligible
    );
    let confirm = PgPasskeyRegistration {
        grant: &replaced.grant.token,
        ..replacement
    };
    sqlx::raw_sql("CREATE OR REPLACE FUNCTION fixture_passkey_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='passkey.recovered' THEN RAISE EXCEPTION 'fixture audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER fixture_passkey_audit_failure BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION fixture_passkey_audit_failure()").execute(&pool).await.unwrap();
    assert_eq!(
        confirm.confirm(true).await.unwrap_err(),
        identity_core_application::passkey::PasskeyError::Unavailable
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_passkeys WHERE status='active'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM customer_notification_outbox WHERE purpose='passkey_security_notice'").fetch_one(&pool).await.unwrap(),0);
    sqlx::query("DROP TRIGGER fixture_passkey_audit_failure ON customer_identity_audit")
        .execute(&pool)
        .await
        .unwrap();
    confirm.confirm(true).await.unwrap();
    let old = identities
        .find_session(
            IdentityScope::Application {
                directory_id: directory,
            },
            &login.token,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(old.session.is_revoked() && !old.identity.eligible);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_passkeys WHERE status='active'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_passkey_recovery_kits WHERE status='active'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT passkey_reauthentication_required FROM customer_users WHERE id=$1"
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    let fresh = PgPasskeyAuthentication {
        browser: &recovery_browser,
        ..authentication
    };
    let options = fresh
        .begin("new-passkey@example.test".into())
        .await
        .unwrap();
    let started = StartedCeremony {
        public_options: options.public_options,
        state: ServerData::new(vec![1]).unwrap(),
    };
    let signed = new_key.assertion(&started, "id.example.test", "https://id.example.test", 5, 1);
    let new_login = fresh
        .complete(
            options.ceremony_id,
            new_key.id.clone(),
            CredentialResponse::new(serde_json::to_vec(&signed).unwrap()).unwrap(),
        )
        .await
        .unwrap();
    assert!(
        identities
            .find_session(
                IdentityScope::Application {
                    directory_id: directory
                },
                &new_login.token
            )
            .await
            .unwrap()
            .unwrap()
            .identity
            .eligible
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT passkey_reauthentication_required FROM customer_users WHERE id=$1"
        )
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    use customer_identity_application::delivery::{DeliverMessage, DeliveryPurpose, DeliveryQueue};
    let queue =
        customer_identity_adapters::delivery_store::PgDeliveryQueue::new(identities.clone());
    let notice = queue.claim().await.unwrap().unwrap();
    assert_eq!(notice.purpose, DeliveryPurpose::PasskeySecurityNotice);
    let capture = customer_identity_adapters::mail::LocalMailCapture::default();
    let deliver = customer_identity_adapters::mail::EncryptedMailDelivery::new(
        LocalSecretEnvelope::new(&[4; 32]).unwrap(),
        capture.clone(),
    );
    deliver.deliver(&notice).await.unwrap();
    queue.finish(&notice, true).await.unwrap();
    assert_eq!(capture.take().unwrap().len(), 1);
    // Management proofs bind the original action, target and current actor.
    use customer_identity_adapters::passkey_management::PgPasskeyManagement;
    async fn manage(
        manager: &PgPasskeyManagement<'_, LocalSecretEnvelope>,
        pool: &PgPool,
        key: &passkey_fixture::Authenticator,
        action: PasskeyAction,
        counter: u32,
    ) -> Result<PasskeyManagementResult, identity_core_application::passkey::PasskeyError> {
        sqlx::query("UPDATE customer_authentication_attempts SET window_start=0")
            .execute(pool)
            .await
            .unwrap();
        let pending = manager.begin(action).await?;
        let signed = key.assertion(
            &StartedCeremony {
                public_options: pending.options.public_options,
                state: ServerData::new(vec![1]).unwrap(),
            },
            "id.example.test",
            "https://id.example.test",
            5,
            counter,
        );
        manager
            .complete(
                &pending.grant.token,
                pending.options.ceremony_id,
                key.id.clone(),
                CredentialResponse::new(serde_json::to_vec(&signed).unwrap()).unwrap(),
            )
            .await
    }
    async fn sign_in(
        base: &PgPasskeyAuthentication<'_, LocalSecretEnvelope>,
        pool: &PgPool,
        key: &passkey_fixture::Authenticator,
        counter: u32,
    ) -> PasskeyLogin {
        sqlx::query("UPDATE customer_authentication_attempts SET window_start=0")
            .execute(pool)
            .await
            .unwrap();
        let pending = base.begin("new-passkey@example.test".into()).await.unwrap();
        let signed = key.assertion(
            &StartedCeremony {
                public_options: pending.public_options,
                state: ServerData::new(vec![1]).unwrap(),
            },
            "id.example.test",
            "https://id.example.test",
            5,
            counter,
        );
        base.complete(
            pending.ceremony_id,
            key.id.clone(),
            CredentialResponse::new(serde_json::to_vec(&signed).unwrap()).unwrap(),
        )
        .await
        .unwrap()
    }
    let manager = PgPasskeyManagement {
        authentication: fresh,
        session: &new_login.token,
    };
    let owned = manager.list().await.unwrap();
    assert_eq!(owned.len(), 1);
    assert!(matches!(
        manage(
            &manager,
            &pool,
            &new_key,
            PasskeyAction::Remove {
                id: owned[0].id,
                revision: owned[0].revision
            },
            2
        )
        .await,
        Err(identity_core_application::passkey::PasskeyError::StateChanged)
    ));
    assert_eq!(manager.list().await.unwrap().len(), 1);
    let backup = match manage(&manager, &pool, &new_key, PasskeyAction::AddBackup, 2)
        .await
        .unwrap()
    {
        PasskeyManagementResult::Enrollment(grant) => grant,
        _ => panic!("backup must grant enrollment only"),
    };
    let backup_registration = PgPasskeyRegistration {
        challenges: &challenges,
        directory,
        grant: &backup.token,
        browser: &recovery_browser,
        source: &source,
        verifier: &verifier,
        deployment,
        configuration_revision: 1,
    };
    let pending = backup_registration
        .begin(PasskeyName::new("Backup authenticator".into()).unwrap())
        .await
        .unwrap();
    let mut backup_key = passkey_fixture::Authenticator::new();
    backup_key.id = vec![44; 32];
    backup_key.handle = *handle.as_bytes();
    let signed = backup_key.registration(
        &StartedCeremony {
            public_options: pending.public_options,
            state: ServerData::new(vec![1]).unwrap(),
        },
        "id.example.test",
        "https://id.example.test",
        5,
    );
    let staged_backup = backup_registration
        .complete(
            pending.ceremony_id,
            CredentialResponse::new(serde_json::to_vec(&signed).unwrap()).unwrap(),
        )
        .await
        .unwrap();
    assert!(staged_backup.recovery_codes.is_empty());
    let confirm_backup = PgPasskeyRegistration {
        grant: &staged_backup.grant.token,
        ..backup_registration
    };
    confirm_backup.confirm(true).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_passkeys WHERE status='active'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_passkey_recovery_kits WHERE status='active'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    let next = sign_in(&manager.authentication, &pool, &new_key, 3).await;
    let manager = PgPasskeyManagement {
        session: &next.token,
        ..manager
    };
    let owned = manager.list().await.unwrap();
    let backup = owned
        .iter()
        .find(|key| key.name == "Backup authenticator")
        .unwrap();
    let backup_id = backup.id;
    assert!(matches!(
        manage(
            &manager,
            &pool,
            &new_key,
            PasskeyAction::Rename {
                id: backup_id,
                revision: backup.revision,
                name: PasskeyName::new("Renamed backup".into()).unwrap()
            },
            4
        )
        .await
        .unwrap(),
        PasskeyManagementResult::Completed
    ));
    let next = sign_in(&manager.authentication, &pool, &new_key, 5).await;
    let manager = PgPasskeyManagement {
        session: &next.token,
        ..manager
    };
    let old_kit: Uuid =
        sqlx::query_scalar("SELECT id FROM customer_passkey_recovery_kits WHERE status='active'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let rotated = match manage(
        &manager,
        &pool,
        &new_key,
        PasskeyAction::RotateRecoveryKit,
        6,
    )
    .await
    .unwrap()
    {
        PasskeyManagementResult::RecoveryCodes(codes) => codes,
        _ => panic!("rotation must return codes only"),
    };
    assert_eq!(rotated.len(), 8);
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT status FROM customer_passkey_recovery_kits WHERE id=$1"
        )
        .bind(old_kit)
        .fetch_one(&pool)
        .await
        .unwrap(),
        "revoked"
    );
    let next = sign_in(&manager.authentication, &pool, &new_key, 7).await;
    let manager = PgPasskeyManagement {
        session: &next.token,
        ..manager
    };
    let owned = manager.list().await.unwrap();
    let backup = owned.iter().find(|key| key.id == backup_id).unwrap();
    assert_eq!(backup.name, "Renamed backup");
    sqlx::query("UPDATE customer_authentication_attempts SET window_start=0")
        .execute(&pool)
        .await
        .unwrap();
    let primary = owned.iter().find(|key| key.id != backup_id).unwrap();
    let first = manager
        .begin(PasskeyAction::Remove {
            id: backup_id,
            revision: backup.revision,
        })
        .await
        .unwrap();
    let second = manager
        .begin(PasskeyAction::Remove {
            id: primary.id,
            revision: primary.revision,
        })
        .await
        .unwrap();
    let signed = |options: PasskeyRegistrationOptions, counter| {
        CredentialResponse::new(
            serde_json::to_vec(&new_key.assertion(
                &StartedCeremony {
                    public_options: options.public_options,
                    state: ServerData::new(vec![1]).unwrap(),
                },
                "id.example.test",
                "https://id.example.test",
                5,
                counter,
            ))
            .unwrap(),
        )
        .unwrap()
    };
    let (a, b) = tokio::join!(
        manager.complete(
            &first.grant.token,
            first.options.ceremony_id,
            new_key.id.clone(),
            signed(first.options, 8)
        ),
        manager.complete(
            &second.grant.token,
            second.options.ceremony_id,
            new_key.id.clone(),
            signed(second.options, 9)
        )
    );
    assert_eq!(
        usize::from(a.is_ok()) + usize::from(b.is_ok()),
        1,
        "concurrent removals must preserve one usable key"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_passkeys WHERE status='active'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    pool.close().await;
    probe.close().await;
    fixture.cleanup().await;
}

/// Rejects false-positive security tests caused by malformed SQL or wire types.
fn assert_passkey_constraint(result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) {
    let error = result.expect_err("unsafe write must be rejected by a storage invariant");
    let code = error
        .as_database_error()
        .and_then(|error| error.code())
        .expect("database constraint error");
    assert!(
        ["23503", "23505", "23514", "P0001"].contains(&code.as_ref()),
        "unexpected error category: {code}"
    );
}

/// RP-wide credential uniqueness, ownership, immutable backup state and complete
/// session evidence are enforced by PostgreSQL, including direct mistaken writes.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn passkey_storage_ownership_and_state_constraints() {
    let fixture = Fixture::new().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let pool = fixture.control().await;
    let directories = [Uuid::new_v4(), Uuid::new_v4()];
    let users = [Uuid::new_v4(), Uuid::new_v4()];
    for (directory, user) in directories.iter().zip(users) {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Passkey fixture',$2,'active','open')").bind(directory).bind(format!("https://example.test/{directory}")).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'Fixture','active')").bind(directory).bind(user).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_passkey_users(identity_directory_id,user_id,user_handle) VALUES($1,$2,$3)").bind(directory).bind(user).bind(Uuid::new_v4()).execute(&pool).await.unwrap();
    }
    let key = Uuid::new_v4();
    let insert = "INSERT INTO customer_passkeys(identity_directory_id,id,user_id,credential_id,public_credential,name,status,counter,backup_eligible,backup_state) VALUES($1,$2,$3,$4,$5,'Fixture key','active',1,true,true)";
    sqlx::query(insert)
        .bind(directories[0])
        .bind(key)
        .bind(users[0])
        .bind(vec![1u8; 32])
        .bind(vec![2u8; 32])
        .execute(&pool)
        .await
        .unwrap();
    // The same credential cannot be duplicated into another directory/account.
    assert_passkey_constraint(
        sqlx::query(insert)
            .bind(directories[1])
            .bind(Uuid::new_v4())
            .bind(users[1])
            .bind(vec![1u8; 32])
            .bind(vec![2u8; 32])
            .execute(&pool)
            .await,
    );
    // A foreign owner cannot be referred to through an otherwise valid directory.
    assert_passkey_constraint(
        sqlx::query(insert)
            .bind(directories[0])
            .bind(Uuid::new_v4())
            .bind(users[1])
            .bind(vec![3u8; 32])
            .bind(vec![2u8; 32])
            .execute(&pool)
            .await,
    );
    for statement in [
        "UPDATE customer_passkeys SET backup_eligible=false WHERE id=$1",
        "UPDATE customer_passkeys SET counter=0 WHERE id=$1",
        "UPDATE customer_passkeys SET credential_id=decode('1234','hex') WHERE id=$1",
    ] {
        assert_passkey_constraint(sqlx::query(statement).bind(key).execute(&pool).await);
    }
    let insert_session = "INSERT INTO customer_user_sessions(identity_directory_id,id,user_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds,passkey_credential_id,passkey_revision,passkey_policy_revision) VALUES($1,$2,$3,$4,1,1000,1300,$5,$6,$7)";
    for (owner, credential, revision, policy) in [
        (users[0], Some(key), None::<i64>, Some(1i64)),
        (users[0], None, Some(1), Some(1)),
        (users[1], Some(key), Some(1), Some(1)),
    ] {
        assert_passkey_constraint(
            sqlx::query(insert_session)
                .bind(directories[0])
                .bind(Uuid::new_v4())
                .bind(owner)
                .bind(vec![5u8; 32])
                .bind(credential)
                .bind(revision)
                .bind(policy)
                .execute(&pool)
                .await,
        );
    }
    sqlx::query(insert_session)
        .bind(directories[0])
        .bind(Uuid::new_v4())
        .bind(users[0])
        .bind(vec![5u8; 32])
        .bind(Some(key))
        .bind(Some(1i64))
        .bind(Some(1i64))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE customer_passkeys SET status='revoked' WHERE id=$1")
        .bind(key)
        .execute(&pool)
        .await
        .unwrap();
    assert_passkey_constraint(
        sqlx::query("UPDATE customer_passkeys SET status='active' WHERE id=$1")
            .bind(key)
            .execute(&pool)
            .await,
    );
    let unsafe_policy =
        sqlx::query("UPDATE identity_directories SET passkey_required=true WHERE id=$1")
            .bind(directories[0])
            .execute(&pool)
            .await;
    assert_passkey_constraint(unsafe_policy);
    // Expired abandoned setup loses its usable state and releases only the
    // reservation; cleanup cannot activate it or erase audit history.
    let abandoned = Uuid::new_v4();
    let staged_key = Uuid::new_v4();
    let kit = Uuid::new_v4();
    let code = Uuid::new_v4();
    let ceremony = Uuid::new_v4();
    let now = jiff::Timestamp::now().as_second();
    sqlx::query(insert)
        .bind(directories[0])
        .bind(staged_key)
        .bind(users[0])
        .bind(vec![7u8; 32])
        .bind(vec![8u8; 32])
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE customer_passkeys SET status='staged' WHERE id=$1")
        .bind(staged_key)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_passkey_recovery_kits(identity_directory_id,id,user_id,status) VALUES($1,$2,$3,'staged')").bind(directories[0]).bind(kit).bind(users[0]).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,staged_passkey_id,recovery_kit_id,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'enrollment',$4,$5,$5,1,1,1,'credential_staged',$4,$6,$7,$8)").bind(directories[0]).bind(abandoned).bind(users[0]).bind(staged_key).bind(vec![9u8;32]).bind(kit).bind(now-700).bind(now-100).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkey_recovery_codes(identity_directory_id,id,user_id,kit_id,code_verifier,reserved_flow_id,reserved_until_seconds) VALUES($1,$2,$3,$4,$5,$6,$7)").bind(directories[0]).bind(code).bind(users[0]).bind(kit).bind(vec![10u8;32]).bind(abandoned).bind(now-100).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkey_ceremonies(identity_directory_id,id,user_id,purpose,target_id,browser_verifier,security_revision,policy_revision,configuration_revision,credential_revisions,server_state,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'enrollment',$4,$5,1,1,1,'{}',$6,$7,$8)").bind(directories[0]).bind(ceremony).bind(users[0]).bind(abandoned).bind(vec![11u8;32]).bind(vec![12u8]).bind(now-350).bind(now-100).execute(&pool).await.unwrap();
    use customer_identity_application::maintenance::Cleanup;
    let identities = customer_identity_adapters::identity_store::PgIdentityStore::new(
        pool.clone(),
        &[1; 32],
        &[2; 32],
    );
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_identity_audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    identities.cleanup().await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT consumed AND server_state IS NULL FROM customer_passkey_ceremonies WHERE id=$1"
        )
        .bind(ceremony)
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT phase FROM customer_passkey_flows WHERE id=$1")
            .bind(abandoned)
            .fetch_one(&pool)
            .await
            .unwrap(),
        "expired"
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM customer_passkeys WHERE id=$1")
            .bind(staged_key)
            .fetch_one(&pool)
            .await
            .unwrap(),
        "revoked"
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT status FROM customer_passkey_recovery_kits WHERE id=$1"
        )
        .bind(kit)
        .fetch_one(&pool)
        .await
        .unwrap(),
        "revoked"
    );
    assert!(sqlx::query_scalar::<_,bool>("SELECT reserved_flow_id IS NULL AND reserved_until_seconds IS NULL AND NOT consumed FROM customer_passkey_recovery_codes WHERE id=$1").bind(code).fetch_one(&pool).await.unwrap());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_identity_audit")
            .fetch_one(&pool)
            .await
            .unwrap(),
        before
    );

    pool.close().await;
    probe.close().await;
    fixture.cleanup().await;
}

/// Passkey evidence remains distinct from passwords and becomes ineligible when
/// its credential, directory policy or accepted generation stops being current.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn passkey_session_evidence_and_rp_pinning() {
    use customer_identity_adapters::passkey_config::PasskeyConfig;
    use identity_core_application::{
        ports::{
            opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
            session::SessionReader,
        },
        session::token::SessionToken,
    };
    use identity_core_domain::{
        identity::{IdentityDirectoryId, IdentityId, IdentityScope},
        session::AuthenticationEvidence,
    };
    let fixture = Fixture::new().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let pool = fixture.control().await;
    assert_eq!(PasskeyConfig::pin(&pool, None, None).await.unwrap(), None);
    let settings = PasskeyConfig::parse(&|key| match key {
        "CUSTOMER_PASSKEY_RP_ID" => Some("id.example.test".into()),
        "CUSTOMER_PASSKEY_ALLOWED_ORIGINS" => Some("https://id.example.test".into()),
        "CUSTOMER_AUTH_UI_ORIGIN" => Some("https://id.example.test".into()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        PasskeyConfig::pin(&pool, Some(&settings), Some([55; 32]))
            .await
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        PasskeyConfig::pin(&pool, Some(&settings), Some([55; 32]))
            .await
            .unwrap(),
        Some(1)
    );
    assert!(PasskeyConfig::pin(&pool, None, None).await.is_err());
    assert!(
        PasskeyConfig::pin(&pool, Some(&settings), Some([56; 32]))
            .await
            .is_err()
    );
    let changed = PasskeyConfig::parse(&|key| match key {
        "CUSTOMER_PASSKEY_RP_ID" => Some("example.test".into()),
        "CUSTOMER_PASSKEY_ALLOWED_ORIGINS" => Some("https://id.example.test".into()),
        "CUSTOMER_AUTH_UI_ORIGIN" => Some("https://id.example.test".into()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    assert!(
        PasskeyConfig::pin(&pool, Some(&changed), Some([55; 32]))
            .await
            .is_err()
    );
    let directory = Uuid::new_v4();
    let user = Uuid::new_v4();
    let key = Uuid::new_v4();
    let session = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,passkeys_allowed) VALUES($1,'Passkey fixture',$2,'active','open',true)").bind(directory).bind(format!("https://example.test/{directory}")).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'Fixture','active')").bind(directory).bind(user).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_user_identifiers(identity_directory_id,user_id,normalized_identifier,verified) VALUES($1,$2,'passkey@example.test',true)").bind(directory).bind(user).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkey_users(identity_directory_id,user_id,user_handle) VALUES($1,$2,$3)").bind(directory).bind(user).bind(Uuid::new_v4()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkeys(identity_directory_id,id,user_id,credential_id,public_credential,name,status,counter,backup_eligible,backup_state) VALUES($1,$2,$3,$4,$5,'Fixture','active',0,true,true)").bind(directory).bind(key).bind(user).bind(vec![7u8;32]).bind(vec![8u8;32]).execute(&pool).await.unwrap();
    let scope = IdentityScope::Application {
        directory_id: IdentityDirectoryId::from_uuid(directory),
    };
    let secret = SessionToken::new("passkey-session-fixture".into()).unwrap();
    let protector = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[12; 32]);
    let verifier = protector.derive(
        TokenContext {
            scope,
            subject: IdentityId::from_uuid(user),
            purpose: TokenPurpose::Session,
        },
        &secret,
    );
    let now = jiff::Timestamp::now().as_second();
    sqlx::query("INSERT INTO customer_user_sessions(identity_directory_id,id,user_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds,passkey_credential_id,passkey_revision,passkey_policy_revision) VALUES($1,$2,$3,$4,1,$5,$6,$7,1,1)").bind(directory).bind(session).bind(user).bind(verifier.expose_bytes().as_slice()).bind(now-1).bind(now+3600).bind(key).execute(&pool).await.unwrap();
    let store = customer_identity_adapters::identity_store::PgIdentityStore::new(
        pool.clone(),
        &[11; 32],
        &[12; 32],
    );
    let token = SessionToken::new(format!("{session}.{}", secret.expose_secret())).unwrap();
    let snapshot = store.find_session(scope, &token).await.unwrap().unwrap();
    assert!(snapshot.identity.eligible);
    assert_eq!(
        snapshot.session.evidence(),
        AuthenticationEvidence::Passkey {
            credential_id: key,
            credential_revision: 1,
            policy_revision: 1
        }
    );
    sqlx::query("UPDATE identity_directories SET passkeys_allowed=false WHERE id=$1")
        .bind(directory)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !store
            .find_session(scope, &token)
            .await
            .unwrap()
            .unwrap()
            .identity
            .eligible
    );
    sqlx::query("UPDATE identity_directories SET passkeys_allowed=true WHERE id=$1")
        .bind(directory)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE customer_passkeys SET status='revoked',revision=revision+1 WHERE id=$1")
        .bind(key)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !store
            .find_session(scope, &token)
            .await
            .unwrap()
            .unwrap()
            .identity
            .eligible
    );
    pool.close().await;
    probe.close().await;
    fixture.cleanup().await;
}

/// Isolated randomly named database; never drops an operator-provided database.
struct Fixture {
    /// Administrative fixture connection.
    admin: PgPool,
    /// Only generated database names reach CREATE/DROP statements.
    name: String,
    /// Connection URL for this newly created database.
    url: String,
}
/// Safe fixture lifecycle.
impl Fixture {
    /// Creates a fresh dedicated database using the explicitly supplied test role.
    async fn new() -> Self {
        let base = std::env::var("CUSTOMER_TEST_DATABASE_URL")
            .expect("set CUSTOMER_TEST_DATABASE_URL to a CREATEDB test role");
        let options = base
            .parse::<sqlx::postgres::PgConnectOptions>()
            .unwrap()
            .disable_statement_logging();
        let admin = sqlx::postgres::PgPoolOptions::new()
            .connect_with(options)
            .await
            .unwrap();
        let name = format!("customer_fixture_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .unwrap();
        let mut url = url::Url::parse(&base).unwrap();
        url.set_path(&name);
        Self {
            admin,
            name,
            url: url.into(),
        }
    }
    /// Connects a test controller without statement logging.
    async fn control(&self) -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .connect_with(
                self.url
                    .parse::<sqlx::postgres::PgConnectOptions>()
                    .unwrap()
                    .disable_statement_logging(),
            )
            .await
            .unwrap()
    }
    /// Constructs bounded settings for this generated database only.
    fn config(&self) -> Config {
        Config::parse(|k| match k {
            "CUSTOMER_DATABASE_URL" => Some(self.url.clone()),
            "CUSTOMER_DB_TIMEOUT_SECONDS" => Some("1".into()),
            _ => None,
        })
        .unwrap()
    }
    /// Drops only the fixture database after connections close.
    async fn cleanup(self) {
        sqlx::query(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .execute(&self.admin)
            .await
            .unwrap();
        self.admin.close().await;
    }
}
/// No-export metric instruments for persistence tests.
fn measurements() -> Measurements {
    Measurements::new(opentelemetry_sdk::metrics::SdkMeterProvider::default().meter("test"))
}

/// Fresh, repeated and concurrent startup preserve metadata and serialize migrations.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn migration_restart_concurrency_and_history() {
    let fixture = Fixture::new().await;
    let a = fixture.config();
    let b = fixture.config();
    let (a, b) = tokio::join!(
        PostgresProbe::initialize(&a, measurements()),
        PostgresProbe::initialize(&b, measurements())
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.check().await.is_ok());
    a.close().await;
    b.close().await;
    let controller = fixture.control().await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_installation")
        .fetch_one(&controller)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let restarted = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    restarted.close().await;
    sqlx::query("UPDATE _sqlx_migrations SET checksum = decode('00','hex')")
        .execute(&controller)
        .await
        .unwrap();
    assert!(
        PostgresProbe::initialize(&fixture.config(), measurements())
            .await
            .is_err()
    );
    controller.close().await;
    fixture.cleanup().await;
}

/// Foreign schemas and missing applied migration history are rejected rather than adopted.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn refuses_unrelated_database_and_missing_history() {
    let fixture = Fixture::new().await;
    let controller = fixture.control().await;
    sqlx::query("CREATE TABLE unrelated (id integer)")
        .execute(&controller)
        .await
        .unwrap();
    assert!(
        PostgresProbe::initialize(&fixture.config(), measurements())
            .await
            .is_err()
    );
    sqlx::query("DROP TABLE unrelated")
        .execute(&controller)
        .await
        .unwrap();
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    probe.close().await;
    sqlx::query("DELETE FROM _sqlx_migrations")
        .execute(&controller)
        .await
        .unwrap();
    assert!(
        PostgresProbe::initialize(&fixture.config(), measurements())
            .await
            .is_err()
    );
    controller.close().await;
    fixture.cleanup().await;
}

/// Readiness fails on locked/missing data and recovers without reconstructing the adapter.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn readiness_timeout_incompatibility_and_recovery() {
    let fixture = Fixture::new().await;
    let controller = fixture.control().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let mut transaction = controller.begin().await.unwrap();
    sqlx::query("LOCK TABLE customer_installation IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    assert!(probe.check().await.is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    transaction.rollback().await.unwrap();
    assert!(probe.check().await.is_ok());
    sqlx::query("DELETE FROM customer_installation")
        .execute(&controller)
        .await
        .unwrap();
    assert!(probe.check().await.is_err());
    assert!(
        PostgresProbe::initialize(&fixture.config(), measurements())
            .await
            .is_err()
    );
    sqlx::query("INSERT INTO customer_installation(singleton,product,schema_version) VALUES (true,'customer',41)")
        .execute(&controller)
        .await
        .unwrap();
    assert!(probe.check().await.is_ok());
    sqlx::query("ALTER TABLE customer_installation DROP CONSTRAINT customer_installation_schema_version_check")
        .execute(&controller).await.unwrap();
    sqlx::query("UPDATE customer_installation SET schema_version = 999")
        .execute(&controller)
        .await
        .unwrap();
    assert!(probe.check().await.is_err());
    assert!(
        PostgresProbe::initialize(&fixture.config(), measurements())
            .await
            .is_err()
    );
    probe.close().await;
    assert!(probe.check().await.is_err());
    controller.close().await;
    fixture.cleanup().await;
}

/// An exact foundation database upgrades without erasing its migration provenance.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn foundation_upgrade_and_administration_constraints() {
    let fixture = Fixture::new().await;
    let controller = fixture.control().await;
    let mut foundation = sqlx::migrate!("./migrations");
    foundation.migrations = std::borrow::Cow::Owned(foundation.iter().take(1).cloned().collect());
    foundation.run(&controller).await.unwrap();
    let checksum: Vec<u8> = sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations")
        .fetch_one(&controller)
        .await
        .unwrap();
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    assert!(probe.check().await.is_ok());
    assert_eq!(
        sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT checksum FROM _sqlx_migrations ORDER BY version LIMIT 1"
        )
        .fetch_one(&controller)
        .await
        .unwrap(),
        checksum
    );
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let admin = Uuid::new_v4();
    for directory in [a, b] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES ($1,'Customers',$2,'active','closed')").bind(directory).bind(format!("https://example.test/directories/{directory}")).execute(&controller).await.unwrap();
    }
    sqlx::query("INSERT INTO customer_administrators(id,normalized_identifier,display_name,status) VALUES ($1,'owner@example.test','Owner','active')").bind(admin).execute(&controller).await.unwrap();
    for directory in [a, b] {
        sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,permissions) VALUES ($1,$2,$3,ARRAY['users.read'])").bind(Uuid::new_v4()).bind(admin).bind(directory).execute(&controller).await.unwrap();
    }
    assert!(sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,permissions) VALUES ($1,$2,$3,ARRAY['users.read'])").bind(Uuid::new_v4()).bind(admin).bind(Uuid::new_v4()).execute(&controller).await.is_err());
    assert!(
        sqlx::query("UPDATE identity_directories SET issuer = 'https://other.test' WHERE id=$1")
            .bind(a)
            .execute(&controller)
            .await
            .is_err()
    );
    sqlx::query("UPDATE identity_directories SET status='retired' WHERE id=$1")
        .bind(a)
        .execute(&controller)
        .await
        .unwrap();
    assert!(
        sqlx::query("UPDATE identity_directories SET status='active' WHERE id=$1")
            .bind(a)
            .execute(&controller)
            .await
            .is_err()
    );
    let event = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_administration_audit(id,identity_directory_id,administrator_id,actor_kind,action,target_id,revision) VALUES ($1,$2,$3,'administrator','directory.updated',$2,1)").bind(event).bind(b).bind(admin).execute(&controller).await.unwrap();
    assert!(
        sqlx::query("DELETE FROM customer_administration_audit WHERE id=$1")
            .bind(event)
            .execute(&controller)
            .await
            .is_err()
    );
    probe.close().await;
    controller.close().await;
    fixture.cleanup().await;
}

/// Bootstrap serializes across instances and never resets an established credential.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn bootstrap_is_one_time_and_audited() {
    let fixture = Fixture::new().await;
    let config = || {
        Config::parse(|key| match key {
        "CUSTOMER_DATABASE_URL" => Some(fixture.url.clone()),
        "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER" => Some(" Owner@Example.Test ".into()),
        "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER" => Some("$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q".into()),
        _ => None,
    }).unwrap()
    };
    let a = config();
    let b = config();
    let (a, b) = tokio::join!(
        PostgresProbe::initialize(&a, measurements()),
        PostgresProbe::initialize(&b, measurements())
    );
    a.unwrap().close().await;
    b.unwrap().close().await;
    let controller = fixture.control().await;
    let state: (i64,bool) = sqlx::query_as("SELECT count(*),bool_and(must_rotate_credential AND normalized_identifier='owner@example.test') FROM customer_administrators").fetch_one(&controller).await.unwrap();
    assert_eq!(state, (1, true));
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_administration_audit WHERE actor_kind='bootstrap'"
        )
        .fetch_one(&controller)
        .await
        .unwrap(),
        1
    );
    sqlx::query("UPDATE customer_administrator_credentials SET revision=7")
        .execute(&controller)
        .await
        .unwrap();
    let restarted = PostgresProbe::initialize(&config(), measurements())
        .await
        .unwrap();
    restarted.close().await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT revision FROM customer_administrator_credentials")
            .fetch_one(&controller)
            .await
            .unwrap(),
        7
    );
    controller.close().await;
    fixture.cleanup().await;
}

/// A failed required audit write rolls back owner, grant, credential and marker.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn bootstrap_audit_failure_rolls_back_everything() {
    let fixture = Fixture::new().await;
    PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap()
        .close()
        .await;
    let controller = fixture.control().await;
    sqlx::raw_sql("CREATE FUNCTION test_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'secret-canary'; END; $$; CREATE TRIGGER test_fail_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION test_fail_audit();").execute(&controller).await.unwrap();
    let config = Config::parse(|key| match key {
        "CUSTOMER_DATABASE_URL" => Some(fixture.url.clone()),
        "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER" => Some("owner@example.test".into()),
        "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER" => Some("$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q".into()),
        _ => None,
    }).unwrap();
    assert!(
        PostgresProbe::initialize(&config, measurements())
            .await
            .is_err()
    );
    for table in [
        "customer_administrators",
        "customer_administrator_credentials",
        "customer_administrator_grants",
        "customer_bootstrap",
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {table}"))
                .fetch_one(&controller)
                .await
                .unwrap(),
            0
        );
    }
    controller.close().await;
    fixture.cleanup().await;
}

/// All customer tables receive timestamps; creation is immutable and updates are automatic.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn record_timestamps_cover_every_owned_table() {
    let fixture = Fixture::new().await;
    let controller = fixture.control().await;
    let mut prior = sqlx::migrate!("./migrations");
    prior.migrations = std::borrow::Cow::Owned(prior.iter().take(4).cloned().collect());
    prior.run(&controller).await.unwrap();
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_administrators(id,normalized_identifier,display_name,status) VALUES ($1,'timestamps@example.test','Before','active')").bind(id).execute(&controller).await.unwrap();
    let original: String =
        sqlx::query_scalar("SELECT created_at::text FROM customer_administrators WHERE id=$1")
            .bind(id)
            .fetch_one(&controller)
            .await
            .unwrap();
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let missing:Vec<String>=sqlx::query_scalar("SELECT t.table_name FROM information_schema.tables t WHERE t.table_schema='public' AND t.table_type='BASE TABLE' AND t.table_name<>'_sqlx_migrations' AND (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema=t.table_schema AND c.table_name=t.table_name AND c.column_name IN ('created_at','updated_at') AND c.data_type='timestamp with time zone' AND c.is_nullable='NO')<>2").fetch_all(&controller).await.unwrap();
    assert!(missing.is_empty(), "missing timestamps: {missing:?}");
    sqlx::query("UPDATE customer_administrators SET display_name='After',created_at='2000-01-01',updated_at='2000-01-01' WHERE id=$1").bind(id).execute(&controller).await.unwrap();
    let (created, advanced): (String, bool) = sqlx::query_as(
        "SELECT created_at::text,updated_at>created_at FROM customer_administrators WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&controller)
    .await
    .unwrap();
    assert_eq!(created, original);
    assert!(advanced);
    let backfilled: bool = sqlx::query_scalar(
        "SELECT created_at IS NOT NULL AND updated_at IS NOT NULL FROM customer_installation",
    )
    .fetch_one(&controller)
    .await
    .unwrap();
    assert!(backfilled);
    probe.close().await;
    controller.close().await;
    fixture.cleanup().await;
}

/// Calls the actual business router with a real trusted socket peer and JSON request.
async fn business_request(
    router: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(
            "127.0.0.1:40000".parse::<std::net::SocketAddr>().unwrap(),
        ));
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(
            builder
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::json!({"raw":String::from_utf8_lossy(&bytes)}));
    (status, value)
}
/// Boots a real independent customer router with deterministic test-only keys.
async fn business_router(fixture: &Fixture) -> (PostgresProbe, axum::Router) {
    business_router_configured(fixture, false).await
}
/// Enables explicit local delivery configuration without starting any external mail connection.
async fn business_router_configured(
    fixture: &Fixture,
    delivery: bool,
) -> (PostgresProbe, axum::Router) {
    business_router_capabilities(fixture, delivery, false).await
}
/// Composes optional real local custody without connecting to cloud services.
async fn business_router_capabilities(
    fixture: &Fixture,
    delivery: bool,
    signing: bool,
) -> (PostgresProbe, axum::Router) {
    business_router_provider(fixture, delivery, signing, None).await
}
/// Composes one explicit controlled loopback provider without changing process environment.
async fn business_router_provider(
    fixture: &Fixture,
    delivery: bool,
    signing: bool,
    provider_origin: Option<&str>,
) -> (PostgresProbe, axum::Router) {
    business_router_options(fixture, delivery, signing, provider_origin, false, false).await
}
async fn business_router_options(
    fixture: &Fixture,
    delivery: bool,
    signing: bool,
    provider_origin: Option<&str>,
    vault: bool,
    passkeys: bool,
) -> (PostgresProbe, axum::Router) {
    use base64::Engine;
    let config=Config::parse(|key|match key {
        "CUSTOMER_DATABASE_URL"=>Some(fixture.url.clone()),
        "CUSTOMER_PASSKEY_RP_ID" if passkeys=>Some("localhost".into()),
        "CUSTOMER_PASSKEY_ALLOWED_ORIGINS" if passkeys=>Some("http://localhost:3000".into()),
        "CUSTOMER_AUTH_UI_ORIGIN" if passkeys=>Some("http://localhost:3000".into()),
        "CUSTOMER_PROVIDER_FIXTURE_ORIGIN"=>provider_origin.map(str::to_owned),
        "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER"=>Some("owner@example.test".into()),
        "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER"=>Some("$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q".into()),
        "CUSTOMER_ADMIN_SESSION_KEY"=>Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8;32])),
        "CUSTOMER_USER_SESSION_KEY"=>Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([2u8;32])),
        "CUSTOMER_PUBLIC_ORIGIN"=>Some("https://identity.example.test".into()),
        "CUSTOMER_VAULT_BACKEND" if vault=>Some("local_dev".into()),
        "CUSTOMER_VAULT_ENCRYPTION_KEY" if vault=>Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([19u8;32])),
        "CUSTOMER_ENVIRONMENT" if delivery || signing || vault=>Some("local".into()),
        "CUSTOMER_SIGNING_BACKEND" if signing=>Some("local_dev".into()),
        "CUSTOMER_SIGNING_ENCRYPTION_KEY" if signing=>Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([5u8;32])),
        "CUSTOMER_MAIL_TRANSPORT" if delivery=>Some("smtp".into()),
        "CUSTOMER_CHALLENGE_KEY" if delivery=>Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([3u8;32])),
        "CUSTOMER_DELIVERY_ENCRYPTION_KEY" if delivery=>Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4u8;32])),
        "CUSTOMER_SMTP_HOST" if delivery=>Some("127.0.0.1".into()),
        "CUSTOMER_SMTP_SECURITY" if delivery=>Some("local_fixture".into()),
        "CUSTOMER_SMTP_PORT" if delivery=>Some("2525".into()),
        "CUSTOMER_SMTP_FROM" if delivery=>Some("identity@example.test".into()),
        "CUSTOMER_AUTH_UI_ORIGIN" if vault=>Some("https://identity.example.test".into()),
        "CUSTOMER_AUTH_UI_ORIGIN" if delivery=>Some("http://127.0.0.1:3000".into()),
        _=>None,
    }).unwrap();
    let probe = PostgresProbe::initialize(&config, measurements())
        .await
        .unwrap();
    let state = customer_identity_adapters::business_http::BusinessState::initialize_with_vault(
        probe.pool(),
        config.authentication.as_ref().unwrap(),
        config.delivery.as_ref(),
        config.signing.as_ref(),
        config.vault.as_ref(),
        measurements(),
    )
    .await
    .unwrap();
    let state = state
        .configure_passkeys(config.passkeys.as_ref())
        .await
        .unwrap();
    (
        probe,
        customer_identity_adapters::business_http::router(state),
    )
}
/// Exercises forced rotation, profile concurrency, directory lifecycle and session ownership.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn administrator_http_rotation_and_directory_lifecycle() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let (status, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":" OWNER@example.test ","password":" correct café "}),
    )
    .await;
    assert_eq!(status, 200, "{login}");
    let token = login["access_token"].as_str().unwrap();
    assert_eq!(
        business_request(&router, "GET", "/v1/admin/me", Some(token), json!(null))
            .await
            .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/identity-directories",
            Some(token),
            json!({"name":"Forbidden before rotation"})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            Some(token),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", "/v1/admin/me", Some(token), json!(null))
            .await
            .0,
        401
    );
    let (status, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    assert_eq!(status, 200, "{login}");
    let token = login["access_token"].as_str().unwrap();
    let (status, profile) =
        business_request(&router, "GET", "/v1/admin/me", Some(token), json!(null)).await;
    assert_eq!(status, 200, "{profile}");
    let revision = profile["revision"].as_u64().unwrap();
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            "/v1/admin/me",
            Some(token),
            json!({"expected_revision":revision,"display_name":"Changed"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            "/v1/admin/me",
            Some(token),
            json!({"expected_revision":revision,"display_name":"Stale"})
        )
        .await
        .0,
        409
    );
    let (status, directory) = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"Customers"}),
    )
    .await;
    assert_eq!(status, 200, "{directory}");
    let id = directory["id"].as_str().unwrap();
    let path = format!("/v1/admin/identity-directories/{id}");
    let issuer = directory["issuer"].clone();
    assert_eq!(business_request(&router,"PATCH",&path,Some(token),json!({"expected_revision":1,"name":"Customers","signup_policy":"open","issuer":"https://attacker.test"})).await.0,400);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/disable"),
            Some(token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/enable"),
            Some(token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/enable"),
            Some(token),
            json!({"expected_revision":2})
        )
        .await
        .0,
        200
    );
    let (status, retired) = business_request(
        &router,
        "POST",
        &format!("{path}/retire"),
        Some(token),
        json!({"expected_revision":3}),
    )
    .await;
    assert_eq!(status, 200, "{retired}");
    assert_eq!(retired["issuer"], issuer);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/enable"),
            Some(token),
            json!({"expected_revision":4})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &format!("/v1/admin/me/sessions/{}", Uuid::new_v4()),
            Some(token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/logout",
            Some(token),
            json!(null)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", "/v1/admin/me", Some(token), json!(null))
            .await
            .0,
        401
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Equal emails in two directories remain unrelated and sessions never cross planes.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn customer_http_isolation_and_online_revocation() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let controller = fixture.control().await;
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let user_a = Uuid::new_v4();
    let user_b = Uuid::new_v4();
    for (directory, user) in [(a, user_a), (b, user_b)] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES ($1,'Customers',$2,'active','closed')").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&controller).await.unwrap();
        sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES ($1,$2,'Customer','active')").bind(directory).bind(user).execute(&controller).await.unwrap();
        sqlx::query("INSERT INTO customer_user_identifiers(identity_directory_id,user_id,normalized_identifier,verified) VALUES ($1,$2,'same@example.test',true)").bind(directory).bind(user).execute(&controller).await.unwrap();
        sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES ($1,$2,$3)").bind(directory).bind(user).bind("$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q").execute(&controller).await.unwrap();
    }
    assert!(sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES ($1,$2,'foreign')").bind(a).bind(user_b).execute(&controller).await.is_err());
    let prefix = |id| format!("/v1/identity-directories/{id}");
    let (status, login_a) = business_request(
        &router,
        "POST",
        &format!("{}/auth/login", prefix(a)),
        None,
        json!({"identifier":"SAME@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(status, 200, "{login_a}");
    let unknown = business_request(
        &router,
        "POST",
        &format!("{}/auth/login", prefix(a)),
        None,
        json!({"identifier":"unknown@example.test","password":"wrong password"}),
    )
    .await;
    let wrong = business_request(
        &router,
        "POST",
        &format!("{}/auth/login", prefix(a)),
        None,
        json!({"identifier":"same@example.test","password":"wrong password"}),
    )
    .await;
    assert_eq!(unknown, wrong);
    assert_eq!(wrong.0, 401);
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/login",
            None,
            json!({"identifier":"same@example.test","password":" correct café "})
        )
        .await
        .0,
        401
    );
    let token_a = login_a["access_token"].as_str().unwrap();
    let (status, login_b) = business_request(
        &router,
        "POST",
        &format!("{}/auth/login", prefix(b)),
        None,
        json!({"identifier":"same@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(status, 200, "{login_b}");
    let token_b = login_b["access_token"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{}/me", prefix(b)),
            Some(token_a),
            json!(null)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(&router, "GET", "/v1/admin/me", Some(token_a), json!(null))
            .await
            .0,
        401
    );
    let (status, admin) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{}/me", prefix(a)),
            admin["access_token"].as_str(),
            json!(null)
        )
        .await
        .0,
        401
    );
    let (status, profile) = business_request(
        &router,
        "GET",
        &format!("{}/me", prefix(a)),
        Some(token_a),
        json!(null),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(profile["id"], user_a.to_string());
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{}/me", prefix(b)),
            Some(token_b),
            json!(null)
        )
        .await
        .1["id"],
        user_b.to_string()
    );
    let foreign_session = token_b.split('.').next().unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &format!("{}/me/sessions/{foreign_session}", prefix(a)),
            Some(token_a),
            json!({"expected_revision":1})
        )
        .await
        .0,
        404
    );
    sqlx::query(
        "UPDATE identity_directories SET status='disabled',revision=revision+1 WHERE id=$1",
    )
    .bind(a)
    .execute(&controller)
    .await
    .unwrap();
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{}/me/session", prefix(a)),
            Some(token_a),
            json!(null)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{}/me/session", prefix(b)),
            Some(token_b),
            json!(null)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{}/me/password", prefix(b)),
            Some(token_b),
            json!({"current_password":" correct café ","new_password":"new customer secret"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{}/me", prefix(b)),
            Some(token_b),
            json!(null)
        )
        .await
        .0,
        401
    );
    let persisted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM customer_user_sessions WHERE octet_length(token_verifier)=32",
    )
    .fetch_one(&controller)
    .await
    .unwrap();
    assert_eq!(persisted, 2);
    probe.close().await;
    controller.close().await;
    fixture.cleanup().await;
}

/// Replicas share identifier/source/global admission counters in PostgreSQL.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn replica_wide_attempt_limiting_and_issuance_rechecks() {
    use identity_core_application::{
        authentication::input::{AttemptSource, LoginIdentifier, Password},
        ports::authentication::{
            AttemptLimiter, CredentialReader, IssueError, IssueSession, SessionIssuer,
        },
    };
    use identity_core_domain::{
        identity::IdentityScope,
        session::{Session, SessionId},
    };
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let first = customer_identity_adapters::identity_store::PgIdentityStore::new(
        probe.pool(),
        &[1; 32],
        &[2; 32],
    );
    let second = first.clone();
    let login = LoginIdentifier::new("OWNER@example.test".into()).unwrap();
    let source = AttemptSource::new("192.0.2.1".into()).unwrap();
    for index in 0..10 {
        let store = if index % 2 == 0 { &first } else { &second };
        assert!(
            store
                .consume(IdentityScope::Management, &login, &source)
                .await
                .is_ok()
        );
    }
    assert!(
        second
            .consume(
                IdentityScope::Management,
                &LoginIdentifier::new(" owner@example.test ".into()).unwrap(),
                &source
            )
            .await
            .is_err()
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/login",
            None,
            serde_json::json!({"identifier":"owner@example.test","password":" correct café "})
        )
        .await
        .0,
        429
    );
    let snapshot = first
        .find_password(IdentityScope::Management, &login)
        .await
        .unwrap()
        .unwrap();
    let now = jiff::Timestamp::now();
    let session = Session::new(
        SessionId::from_uuid(Uuid::new_v4()),
        snapshot.identity.identity,
        now,
        now.checked_add(jiff::SignedDuration::from_secs(3600))
            .unwrap(),
    )
    .unwrap();
    let controller = fixture.control().await;
    sqlx::query("UPDATE customer_administrator_credentials SET revision=revision+1")
        .execute(&controller)
        .await
        .unwrap();
    let token = identity_core_application::session::token::SessionToken::new(
        "never-persist-this-token".into(),
    )
    .unwrap();
    let result = first
        .issue(IssueSession {
            session: &session,
            token: &token,
            credential_id: snapshot.credential.id(),
            credential_revision: snapshot.credential_revision,
            security_revision: snapshot.identity.security_revision,
            policy_revision: snapshot.policy_revision,
        })
        .await;
    assert_eq!(result, Err(IssueError::Rejected));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_administrator_sessions")
            .fetch_one(&controller)
            .await
            .unwrap(),
        0
    );
    // Keep password inputs out of diagnostics even when testing failed authentication.
    assert!(
        !format!("{:?}", Password::new("secret-canary".into()).unwrap()).contains("secret-canary")
    );
    probe.close().await;
    controller.close().await;
    fixture.cleanup().await;
}

/// Scoped administrator grants cannot expose or mutate another directory, even with a valid session.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn directory_permissions_foreign_denial_and_audit_rollback() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let controller = fixture.control().await;
    let (_, initial) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    let token = initial["access_token"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            Some(token),
            json!({"current_password":" correct café ","new_password":"a secure changed password"})
        )
        .await
        .0,
        200
    );
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a secure changed password"}),
    )
    .await;
    let token = login["access_token"].as_str().unwrap();
    let (_, a) = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"A"}),
    )
    .await;
    let (_, b) = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"B"}),
    )
    .await;
    let a = Uuid::parse_str(a["id"].as_str().unwrap()).unwrap();
    let b = b["id"].as_str().unwrap();
    let admin: Uuid = sqlx::query_scalar("SELECT id FROM customer_administrators")
        .fetch_one(&controller)
        .await
        .unwrap();
    sqlx::query("DELETE FROM customer_administrator_grants")
        .execute(&controller)
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,permissions) VALUES ($1,$2,$3,ARRAY['directory.read','directory.write'])").bind(Uuid::new_v4()).bind(admin).bind(a).execute(&controller).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/admin/identity-directories/{b}"),
            Some(token),
            json!(null)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("/v1/admin/identity-directories/{b}/disable"),
            Some(token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            "/v1/admin/identity-directories/secret-canary",
            Some(token),
            json!(null)
        )
        .await,
        (400, json!({"error":"invalid_path"}))
    );
    let (status, page) = business_request(
        &router,
        "GET",
        "/v1/admin/identity-directories",
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    sqlx::raw_sql("CREATE FUNCTION fail_directory_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'secret-canary'; END; $$; CREATE TRIGGER fail_directory_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION fail_directory_audit();").execute(&controller).await.unwrap();
    let (status, error) = business_request(
        &router,
        "POST",
        &format!("/v1/admin/identity-directories/{a}/disable"),
        Some(token),
        json!({"expected_revision":1}),
    )
    .await;
    assert_eq!(status, 503);
    assert!(!error.to_string().contains("secret-canary"));
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM identity_directories WHERE id=$1")
            .bind(a)
            .fetch_one(&controller)
            .await
            .unwrap(),
        "active"
    );
    probe.close().await;
    controller.close().await;
    fixture.cleanup().await;
}

/// Session issuance and its audit cannot commit independently.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn login_audit_failure_never_returns_or_persists_session() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let controller = fixture.control().await;
    sqlx::raw_sql("CREATE FUNCTION fail_session_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'secret-canary'; END; $$; CREATE TRIGGER fail_session_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION fail_session_audit();").execute(&controller).await.unwrap();
    let (status, body) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(status, 503);
    assert!(body.get("access_token").is_none());
    assert!(!body.to_string().contains("secret-canary"));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_administrator_sessions")
            .fetch_one(&controller)
            .await
            .unwrap(),
        0
    );
    probe.close().await;
    controller.close().await;
    fixture.cleanup().await;
}

/// Administrator customer lifecycle preserves verification, isolation and atomic session invalidation.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn administrator_customer_lifecycle_is_scoped_and_atomic() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let controller = fixture.control().await;
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(login.0, 200);
    let rotation = business_request(
        &router,
        "POST",
        "/v1/admin/me/password",
        login.1["access_token"].as_str(),
        json!({"current_password":" correct café ","new_password":"a new secure password"}),
    )
    .await;
    assert_eq!(rotation.0, 200);
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let token = login.1["access_token"].as_str().unwrap();
    let mut directories = Vec::new();
    for name in ["First", "Second"] {
        let result = business_request(
            &router,
            "POST",
            "/v1/admin/identity-directories",
            Some(token),
            json!({"name":name}),
        )
        .await;
        assert_eq!(result.0, 200, "{}", result.1);
        directories.push(result.1["id"].as_str().unwrap().to_string());
    }
    let base = format!("/v1/admin/identity-directories/{}/users", directories[0]);
    let other = format!("/v1/admin/identity-directories/{}/users", directories[1]);
    let first = business_request(
        &router,
        "POST",
        &base,
        Some(token),
        json!({"identifier":" Same@Example.test ","display_name":"First"}),
    )
    .await;
    assert_eq!(first.0, 200, "{}", first.1);
    assert_eq!(first.1["status"], "pending");
    assert_eq!(first.1["verified"], false);
    assert_eq!(first.1["identifier"], "same@example.test");
    let id = first.1["id"].as_str().unwrap();
    let path = format!("{base}/{id}");
    assert_eq!(
        business_request(
            &router,
            "POST",
            &base,
            Some(token),
            json!({"identifier":"same@example.test","display_name":"Duplicate"})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &other,
            Some(token),
            json!({"identifier":"same@example.test","display_name":"Independent"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &base,
            Some(token),
            json!({"identifier":"unsafe@example.test","display_name":"Unsafe","verified":true})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{other}/{id}"),
            Some(token),
            json!(null)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/suspend"),
            Some(token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    let pending = business_request(
        &router,
        "POST",
        &format!("{path}/reactivate"),
        Some(token),
        json!({"expected_revision":2}),
    )
    .await;
    assert_eq!(pending.0, 200);
    assert_eq!(pending.1["status"], "pending");
    let (a, b) = tokio::join!(
        business_request(
            &router,
            "PATCH",
            &path,
            Some(token),
            json!({"expected_revision":3,"display_name":"Winner A"})
        ),
        business_request(
            &router,
            "PATCH",
            &path,
            Some(token),
            json!({"expected_revision":3,"display_name":"Winner B"})
        )
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    let page = business_request(
        &router,
        "GET",
        &format!("{base}?limit=1"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(page.0, 200);
    assert_eq!(page.1["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{base}?limit=101"),
            Some(token),
            json!(null)
        )
        .await
        .0,
        400
    );

    // Fixture-only verification and credential setup stand in for the separately required activation workflow.
    let directory = Uuid::parse_str(&directories[0]).unwrap();
    let user = Uuid::parse_str(id).unwrap();
    sqlx::query("UPDATE customer_user_identifiers SET verified=true WHERE identity_directory_id=$1 AND user_id=$2").bind(directory).bind(user).execute(&controller).await.unwrap();
    sqlx::query(
        "UPDATE customer_users SET status='active' WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(directory)
    .bind(user)
    .execute(&controller)
    .await
    .unwrap();
    sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES($1,$2,$3)").bind(directory).bind(user).bind("$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q").execute(&controller).await.unwrap();
    let public = format!("/v1/identity-directories/{directory}");
    let customer = business_request(
        &router,
        "POST",
        &format!("{public}/auth/login"),
        None,
        json!({"identifier":"same@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(customer.0, 200);
    let customer_token = customer.1["access_token"].as_str().unwrap();
    assert_eq!(
        business_request(&router, "GET", &base, Some(customer_token), json!(null))
            .await
            .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/suspend"),
            Some(token),
            json!({"expected_revision":4})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{public}/me"),
            Some(customer_token),
            json!(null)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/auth/login"),
            None,
            json!({"identifier":"same@example.test","password":" correct café "})
        )
        .await
        .0,
        401
    );
    let activated = business_request(
        &router,
        "POST",
        &format!("{path}/reactivate"),
        Some(token),
        json!({"expected_revision":5}),
    )
    .await;
    assert_eq!(activated.1["status"], "active");
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{public}/me"),
            Some(customer_token),
            json!(null)
        )
        .await
        .0,
        401
    );
    let customer = business_request(
        &router,
        "POST",
        &format!("{public}/auth/login"),
        None,
        json!({"identifier":"same@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(customer.0, 200);
    let customer_token = customer.1["access_token"].as_str().unwrap();
    // Audit failure must roll back both security revision and revocation flags.
    sqlx::query("CREATE FUNCTION test_customer_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='customer.sessions_revoked' THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END $$").execute(&controller).await.unwrap();
    sqlx::query("CREATE TRIGGER test_customer_audit_failure BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION test_customer_audit_failure()").execute(&controller).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/sessions/revoke"),
            Some(token),
            json!({"expected_revision":6})
        )
        .await
        .0,
        503
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{public}/me"),
            Some(customer_token),
            json!(null)
        )
        .await
        .0,
        200
    );
    sqlx::query("DROP TRIGGER test_customer_audit_failure ON customer_administration_audit")
        .execute(&controller)
        .await
        .unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/sessions/revoke"),
            Some(token),
            json!({"expected_revision":6})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{public}/me"),
            Some(customer_token),
            json!(null)
        )
        .await
        .0,
        401
    );
    // Replace the fixture owner's grants to test actual scoped read-only permission decisions.
    sqlx::query("DELETE FROM customer_administrator_grants")
        .execute(&controller)
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,deployment_owner,permissions) SELECT $1,id,$2,false,ARRAY['users.read'] FROM customer_administrators").bind(Uuid::new_v4()).bind(directory).execute(&controller).await.unwrap();
    assert_eq!(
        business_request(&router, "GET", &base, Some(token), json!(null))
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &other, Some(token), json!(null))
            .await
            .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &path,
            Some(token),
            json!({"expected_revision":7,"display_name":"Denied"})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &other,
            Some(token),
            json!({"identifier":"foreign@example.test","display_name":"Denied"})
        )
        .await
        .0,
        404
    );
    controller.close().await;
    probe.close().await;
    fixture.cleanup().await;
}

/// Challenge proofs are single-use, context-bound and atomic with credential changes and audit.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn customer_challenge_envelopes_resend_consumption_and_rollback() {
    use customer_identity_adapters::{
        challenge_store::{ChallengeDelivery, PgChallengeStore, challenge_context},
        identity_store::PgIdentityStore,
    };
    use customer_identity_application::{
        administration::AdministratorContext,
        challenge::{CompleteChallenge, CustomerChallenges},
    };
    use customer_identity_domain::challenge::ChallengePurpose;
    use identity_core_adapters::{envelope::LocalSecretEnvelope, password::Argon2PasswordVerifier};
    use identity_core_application::{
        authentication::input::PasswordHash, ports::envelope::SecretEnvelope,
        session::token::SessionToken,
    };
    use identity_core_domain::{
        identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope},
        session::SessionId,
    };
    use serde_json::json;
    use std::sync::Arc;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let controller = fixture.control().await;
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let token = login.1["access_token"].as_str().unwrap();
    let (admin, security): (Uuid, i64) =
        sqlx::query_as("SELECT id,security_revision FROM customer_administrators")
            .fetch_one(&controller)
            .await
            .unwrap();
    let actor = AdministratorContext {
        actor: IdentityRef::new(IdentityId::from_uuid(admin), IdentityScope::Management),
        session_id: SessionId::from_uuid(
            Uuid::parse_str(token.split('.').next().unwrap()).unwrap(),
        ),
        security_revision: security as u64,
    };
    let directory = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"Challenges"}),
    )
    .await;
    let directory = IdentityDirectoryId::from_uuid(
        Uuid::parse_str(directory.1["id"].as_str().unwrap()).unwrap(),
    );
    let base = format!(
        "/v1/admin/identity-directories/{}/users",
        directory.as_uuid()
    );
    let user = business_request(
        &router,
        "POST",
        &base,
        Some(token),
        json!({"identifier":"invite@example.test","display_name":"Invite"}),
    )
    .await;
    let user = IdentityId::from_uuid(Uuid::parse_str(user.1["id"].as_str().unwrap()).unwrap());
    let store = PgChallengeStore::new(
        PgIdentityStore::new(probe.pool(), &[1; 32], &[2; 32]),
        &[3; 32],
        LocalSecretEnvelope::new(&[4; 32]).unwrap(),
        Arc::new(
            Argon2PasswordVerifier::new(Default::default())
                .await
                .unwrap(),
        ),
    );
    let purpose = ChallengePurpose::Invitation;
    let first = store
        .issue(actor, directory, user, 1, purpose)
        .await
        .unwrap();
    let encrypted:Vec<u8>=sqlx::query_scalar("SELECT encrypted_payload FROM customer_delivery_outbox WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(first.id.as_uuid()).fetch_one(&controller).await.unwrap();
    let envelope = LocalSecretEnvelope::new(&[4; 32]).unwrap();
    let payload: ChallengeDelivery = serde_json::from_slice(
        &envelope
            .open(
                challenge_context(directory, user, purpose, first.id),
                &encrypted,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(payload.recipient, "invite@example.test");
    assert!(
        !encrypted
            .windows(payload.token.len())
            .any(|v| v == payload.token.as_bytes())
    );
    assert!(
        envelope
            .open(
                challenge_context(directory, user, ChallengePurpose::Recovery, first.id),
                &encrypted
            )
            .await
            .is_err()
    );
    assert!(
        envelope
            .open(
                challenge_context(
                    IdentityDirectoryId::from_uuid(Uuid::new_v4()),
                    user,
                    purpose,
                    first.id
                ),
                &encrypted
            )
            .await
            .is_err()
    );
    let second = store
        .issue(actor, directory, user, 1, purpose)
        .await
        .unwrap();
    let purged:bool=sqlx::query_scalar("SELECT encrypted_payload IS NULL AND status='expired' FROM customer_delivery_outbox WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(first.id.as_uuid()).fetch_one(&controller).await.unwrap();
    assert!(purged);
    let input = |directory, purpose, token: String| {
        CompleteChallenge{directory,purpose,token:SessionToken::new(token).unwrap(),password:Some(PasswordHash::new("$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q".into()).unwrap())}
    };
    assert!(
        store
            .complete(input(directory, purpose, payload.token))
            .await
            .is_err()
    );
    let encrypted:Vec<u8>=sqlx::query_scalar("SELECT encrypted_payload FROM customer_delivery_outbox WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(second.id.as_uuid()).fetch_one(&controller).await.unwrap();
    let payload: ChallengeDelivery = serde_json::from_slice(
        &envelope
            .open(
                challenge_context(directory, user, purpose, second.id),
                &encrypted,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        store
            .complete(input(
                directory,
                ChallengePurpose::Recovery,
                payload.token.clone()
            ))
            .await
            .is_err()
    );
    assert!(
        store
            .complete(input(
                IdentityDirectoryId::from_uuid(Uuid::new_v4()),
                purpose,
                payload.token.clone()
            ))
            .await
            .is_err()
    );
    sqlx::query("UPDATE customer_user_challenges SET expires_at_seconds=0 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(second.id.as_uuid()).execute(&controller).await.unwrap();
    assert!(
        store
            .complete(input(directory, purpose, payload.token.clone()))
            .await
            .is_err()
    );
    sqlx::query("UPDATE customer_user_challenges SET expires_at_seconds=$3 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(second.id.as_uuid()).bind(second.expires_at_seconds).execute(&controller).await.unwrap();
    sqlx::query("CREATE FUNCTION test_challenge_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture failure'; END $$").execute(&controller).await.unwrap();
    sqlx::query("CREATE TRIGGER test_challenge_audit_failure BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION test_challenge_audit_failure()").execute(&controller).await.unwrap();
    assert!(
        store
            .complete(input(directory, purpose, payload.token.clone()))
            .await
            .is_err()
    );
    let unconsumed:bool=sqlx::query_scalar("SELECT NOT consumed FROM customer_user_challenges WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(second.id.as_uuid()).fetch_one(&controller).await.unwrap();
    assert!(unconsumed);
    let credentials:i64=sqlx::query_scalar("SELECT count(*) FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2").bind(directory.as_uuid()).bind(user.as_uuid()).fetch_one(&controller).await.unwrap();
    assert_eq!(credentials, 0);
    sqlx::query("DROP TRIGGER test_challenge_audit_failure ON customer_identity_audit")
        .execute(&controller)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        store.complete(input(directory, purpose, payload.token.clone())),
        store.complete(input(directory, purpose, payload.token.clone()))
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert!(
        store
            .complete(input(directory, purpose, payload.token))
            .await
            .is_err()
    );
    let account:(String,bool)=sqlx::query_as("SELECT u.status,i.verified FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE u.identity_directory_id=$1 AND u.id=$2").bind(directory.as_uuid()).bind(user.as_uuid()).fetch_one(&controller).await.unwrap();
    assert_eq!(account, ("active".into(), true));
    let purged: bool = sqlx::query_scalar(
        "SELECT bool_and(encrypted_payload IS NULL) FROM customer_delivery_outbox",
    )
    .fetch_one(&controller)
    .await
    .unwrap();
    assert!(purged);
    // Composite ownership prevents swapping outbox attribution even when IDs are known.
    assert!(sqlx::query("UPDATE customer_delivery_outbox SET user_id=$3 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(second.id.as_uuid()).bind(Uuid::new_v4()).execute(&controller).await.is_err());
    controller.close().await;
    probe.close().await;
    fixture.cleanup().await;
}

/// Replica claims, stale acknowledgments, retries, expiry and delivery purging use real PostgreSQL.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn delivery_leases_retries_and_purging() {
    use customer_identity_adapters::{
        challenge_store::{ChallengeDelivery, challenge_context},
        delivery_store::PgDeliveryQueue,
        identity_store::PgIdentityStore,
        mail::{EncryptedMailDelivery, LocalMailCapture},
    };
    use customer_identity_application::delivery::{
        DeliveryQueue, DeliveryUnavailable, DeliveryWorker, MailMessage, MailTransport,
    };
    use customer_identity_domain::challenge::ChallengePurpose;
    use identity_core_adapters::envelope::LocalSecretEnvelope;
    use identity_core_application::ports::envelope::SecretEnvelope;
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
    let fixture = Fixture::new().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let pool = probe.pool();
    let directory = IdentityDirectoryId::from_uuid(Uuid::new_v4());
    let user = IdentityId::from_uuid(Uuid::new_v4());
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Delivery','https://example.test/issuer','active','closed')").bind(directory.as_uuid()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'Customer','pending')").bind(directory.as_uuid()).bind(user.as_uuid()).execute(&pool).await.unwrap();
    let purpose = ChallengePurpose::Invitation;
    let envelope = LocalSecretEnvelope::new(&[4; 32]).unwrap();
    let mut records = Vec::new();
    for _ in 0..4 {
        let id = IdentityId::from_uuid(Uuid::new_v4());
        records.push(id);
        let payload = serde_json::to_vec(&ChallengeDelivery {
            recipient: "delivery@example.test".into(),
            token: format!("{}.secret-canary", id.as_uuid()),
            purpose: purpose.as_str().into(),
        })
        .unwrap();
        let encrypted = envelope
            .seal(challenge_context(directory, user, purpose, id), &payload)
            .await
            .unwrap();
        sqlx::query("INSERT INTO customer_user_challenges(identity_directory_id,id,user_id,purpose,token_verifier,security_revision,expires_at_seconds) VALUES($1,$2,$3,'invitation',$4,1,extract(epoch FROM now())::bigint+3600)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user.as_uuid()).bind(vec![0u8;32]).execute(&pool).await.unwrap();
        // Keep later jobs unavailable until the relevant test stage.
        sqlx::query("INSERT INTO customer_delivery_outbox(identity_directory_id,id,user_id,purpose,encrypted_payload,available_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'invitation',$4,extract(epoch FROM now())::bigint+1800,extract(epoch FROM now())::bigint+3600)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user.as_uuid()).bind(encrypted).execute(&pool).await.unwrap();
    }
    let queue = PgDeliveryQueue::new(PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]));
    sqlx::query("UPDATE customer_delivery_outbox SET available_at_seconds=0 WHERE id=$1")
        .bind(records[0].as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let replica = queue.clone();
    let (a, b) = tokio::join!(queue.claim(), replica.claim());
    let a = a.unwrap();
    let b = b.unwrap();
    assert_ne!(a.is_some(), b.is_some());
    let stale = a.or(b).unwrap();
    sqlx::query("UPDATE customer_delivery_outbox SET lease_expires_at_seconds=0 WHERE id=$1")
        .bind(stale.id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let current = replica.claim().await.unwrap().unwrap();
    assert_ne!(stale.lease, current.lease);
    queue.finish(&stale, true).await.unwrap();
    let leased:bool=sqlx::query_scalar("SELECT status='leased' AND encrypted_payload IS NOT NULL AND lease_id=$2 FROM customer_delivery_outbox WHERE id=$1").bind(current.id.as_uuid()).bind(current.lease.as_uuid()).fetch_one(&pool).await.unwrap();
    assert!(leased);
    queue.finish(&current, true).await.unwrap();
    let purged:bool=sqlx::query_scalar("SELECT status='delivered' AND encrypted_payload IS NULL FROM customer_delivery_outbox WHERE id=$1").bind(current.id.as_uuid()).fetch_one(&pool).await.unwrap();
    assert!(purged);
    /// A temporary provider failure never changes identity state or emits payloads.
    struct UnavailableMail;
    impl MailTransport for UnavailableMail {
        /// Fails safely before external delivery.
        async fn send(&self, _message: MailMessage) -> Result<(), DeliveryUnavailable> {
            Err(DeliveryUnavailable)
        }
    }
    sqlx::query("UPDATE customer_delivery_outbox SET available_at_seconds=0 WHERE id=$1")
        .bind(records[1].as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let failing = DeliveryWorker::new(
        queue.clone(),
        EncryptedMailDelivery::new(LocalSecretEnvelope::new(&[4; 32]).unwrap(), UnavailableMail),
    );
    let progress = failing.run_batch().await.unwrap();
    assert_eq!(progress.failed, 1);
    assert_eq!(progress.delivered, 0);
    assert!(queue.claim().await.unwrap().is_none());
    sqlx::query("UPDATE customer_delivery_outbox SET available_at_seconds=0 WHERE id=$1")
        .bind(records[1].as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let capture = LocalMailCapture::default();
    let worker = DeliveryWorker::new(
        queue.clone(),
        EncryptedMailDelivery::new(LocalSecretEnvelope::new(&[4; 32]).unwrap(), capture.clone()),
    );
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    assert_eq!(capture.take().unwrap().len(), 1);
    assert_eq!(worker.run_batch().await.unwrap().delivered, 0);
    let identities: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(identities, 1);
    sqlx::query("UPDATE customer_delivery_outbox SET expires_at_seconds=0 WHERE id=$1")
        .bind(records[2].as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE customer_delivery_outbox SET attempts=8 WHERE id=$1")
        .bind(records[3].as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    assert!(queue.claim().await.unwrap().is_none());
    let purged:bool=sqlx::query_scalar("SELECT bool_and(encrypted_payload IS NULL AND status IN ('delivered','expired')) FROM customer_delivery_outbox").fetch_one(&pool).await.unwrap();
    assert!(purged);
    probe.close().await;
    fixture.cleanup().await;
}

/// A loopback-only SMTP fixture accepting probe and delivery connections until aborted.
async fn running_smtp_fixture() -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::Receiver<()>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (sent, received) = tokio::sync::mpsc::channel(8);
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let sent = sent.clone();
            tokio::spawn(async move {
                socket
                    .write_all(b"220 localhost fixture\r\n")
                    .await
                    .unwrap();
                let (read, mut write) = socket.split();
                let mut reader = BufReader::new(read);
                let mut data = false;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let response = if data {
                        if line == ".\r\n" {
                            data = false;
                            let _ = sent.try_send(());
                            Some("250 accepted\r\n")
                        } else {
                            None
                        }
                    } else if line.starts_with("EHLO") {
                        Some("250-localhost\r\n250 8BITMIME\r\n")
                    } else if line.starts_with("DATA") {
                        data = true;
                        Some("354 send\r\n")
                    } else if line.starts_with("QUIT") {
                        let _ = write.write_all(b"221 bye\r\n").await;
                        break;
                    } else {
                        Some("250 ok\r\n")
                    };
                    if let Some(response) = response
                        && write.write_all(response.as_bytes()).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (address, task, received)
}

/// Configured runtime resumes durable jobs, exposes dependency health and stops cleanly.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn delivery_runtime_health_and_shutdown() {
    use customer_identity_adapters::{
        auth_config::AuthenticationConfig,
        challenge_store::{ChallengeDelivery, challenge_context},
        delivery_config::DeliveryConfig,
        delivery_runtime::DeliveryRuntime,
        mail::{SmtpSecurity, SmtpSettings},
    };
    use customer_identity_domain::challenge::ChallengePurpose;
    use identity_core_adapters::envelope::LocalSecretEnvelope;
    use identity_core_application::ports::envelope::SecretEnvelope;
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
    let fixture = Fixture::new().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let pool = probe.pool();
    let directory = IdentityDirectoryId::from_uuid(Uuid::new_v4());
    let user = IdentityId::from_uuid(Uuid::new_v4());
    let id = IdentityId::from_uuid(Uuid::new_v4());
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Delivery','https://example.test/issuer','active','closed')").bind(directory.as_uuid()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'Customer','pending')").bind(directory.as_uuid()).bind(user.as_uuid()).execute(&pool).await.unwrap();
    let payload = serde_json::to_vec(&ChallengeDelivery {
        recipient: "runtime@example.test".into(),
        token: format!("{}.secret-canary", id.as_uuid()),
        purpose: "invitation".into(),
    })
    .unwrap();
    let encrypted = LocalSecretEnvelope::new(&[4; 32])
        .unwrap()
        .seal(
            challenge_context(directory, user, ChallengePurpose::Invitation, id),
            &payload,
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_user_challenges(identity_directory_id,id,user_id,purpose,token_verifier,security_revision,expires_at_seconds) VALUES($1,$2,$3,'invitation',$4,1,extract(epoch FROM now())::bigint+3600)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user.as_uuid()).bind(vec![0u8;32]).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_delivery_outbox(identity_directory_id,id,user_id,purpose,encrypted_payload,available_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'invitation',$4,0,extract(epoch FROM now())::bigint+3600)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(user.as_uuid()).bind(encrypted).execute(&pool).await.unwrap();
    let (address, smtp, mut delivered) = running_smtp_fixture().await;
    let config = DeliveryConfig {
        challenge_key: [3; 32],
        encryption_key: [4; 32],
        transport: customer_identity_adapters::relay_mail::MailSettings::Smtp(SmtpSettings {
            host: address.ip().to_string(),
            port: address.port(),
            security: SmtpSecurity::LocalFixture(address),
            credentials: None,
            from: "identity@example.test".into(),
            ui_origin: "http://127.0.0.1:3000".into(),
        }),
    };
    let authentication = AuthenticationConfig {
        admin_key: [1; 32],
        user_key: [2; 32],
        public_origin: "https://identity.example.test".into(),
        trusted_proxies: vec![],
    };
    let runtime = DeliveryRuntime::start(config, &authentication, pool.clone()).unwrap();
    let readiness = runtime.readiness(probe.clone());
    tokio::time::timeout(std::time::Duration::from_secs(5), delivered.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while readiness.check().await.is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let purged:bool=sqlx::query_scalar("SELECT encrypted_payload IS NULL AND status='delivered' FROM customer_delivery_outbox WHERE id=$1").bind(id.as_uuid()).fetch_one(&pool).await.unwrap();
    assert!(purged);
    // Expiry cleanup must run even while the SMTP probe is failing.
    sqlx::query("UPDATE customer_delivery_outbox SET status='pending',encrypted_payload=$2,expires_at_seconds=0 WHERE id=$1").bind(id.as_uuid()).bind(vec![0u8;29]).execute(&pool).await.unwrap();
    smtp.abort();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while readiness.check().await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let expired:bool=sqlx::query_scalar("SELECT encrypted_payload IS NULL AND status='expired' FROM customer_delivery_outbox WHERE id=$1").bind(id.as_uuid()).fetch_one(&pool).await.unwrap();
    assert!(expired);
    runtime.shutdown().await;
    assert!(readiness.check().await.is_err());
    probe.close().await;
    fixture.cleanup().await;
}

/// Public signup/verification/recovery and closed-directory invitations work through real HTTP and outbox delivery.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn customer_onboarding_http_journey() {
    use customer_identity_adapters::{
        delivery_store::PgDeliveryQueue,
        identity_store::PgIdentityStore,
        mail::{EncryptedMailDelivery, LocalMailCapture},
    };
    use customer_identity_application::delivery::DeliveryWorker;
    use customer_identity_domain::challenge::ChallengePurpose;
    use identity_core_adapters::envelope::LocalSecretEnvelope;
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_configured(&fixture, true).await;
    let pool = probe.pool();
    let capture = LocalMailCapture::default();
    let worker = DeliveryWorker::new(
        PgDeliveryQueue::new(PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32])),
        EncryptedMailDelivery::new(LocalSecretEnvelope::new(&[4; 32]).unwrap(), capture.clone()),
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let mut dirs = vec![];
    for name in ["Open", "Closed"] {
        let result = business_request(
            &router,
            "POST",
            "/v1/admin/identity-directories",
            Some(admin),
            json!({"name":name}),
        )
        .await;
        assert_eq!(result.0, 200);
        dirs.push(result.1["id"].as_str().unwrap().to_string());
    }
    let public = format!("/v1/identity-directories/{}/auth", dirs[0]);
    let closed = format!("/v1/identity-directories/{}/auth", dirs[1]);
    let signup = json!({"identifier":"signup@example.test","display_name":"Signup","password":"a customer password"});
    let denied = business_request(
        &router,
        "POST",
        &format!("{public}/signup"),
        None,
        signup.clone(),
    )
    .await;
    assert_eq!(denied.0, 200);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(
        business_request(
            &router,
            "PUT",
            &format!("/v1/admin/identity-directories/{}/settings", dirs[0]),
            Some(admin),
            json!({"expected_revision":1,"signup_policy":"open"})
        )
        .await
        .0,
        200
    );
    let accepted = business_request(
        &router,
        "POST",
        &format!("{public}/signup"),
        None,
        signup.clone(),
    )
    .await;
    assert_eq!(accepted, denied);
    assert_eq!(business_request(&router,"POST",&format!("{public}/signup"),None,json!({"identifier":"SIGNUP@example.test","display_name":"Overwrite","password":"an attacker password"})).await,accepted);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/login"),
            None,
            json!({"identifier":"signup@example.test","password":"a customer password"})
        )
        .await
        .0,
        401
    );
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let activation = capture.take().unwrap().pop().unwrap();
    assert_eq!(
        activation.purpose,
        customer_identity_application::delivery::DeliveryPurpose::Customer(
            ChallengePurpose::Activation
        )
    );
    // Current policy, not the policy at issuance, governs public activation.
    assert_eq!(
        business_request(
            &router,
            "PUT",
            &format!("/v1/admin/identity-directories/{}/settings", dirs[0]),
            Some(admin),
            json!({"expected_revision":2,"signup_policy":"closed"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/activation"),
            None,
            json!({"token":activation.token.expose_secret()})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "PUT",
            &format!("/v1/admin/identity-directories/{}/settings", dirs[0]),
            Some(admin),
            json!({"expected_revision":3,"signup_policy":"open"})
        )
        .await
        .0,
        200
    );
    let pending_id:Uuid=sqlx::query_scalar("SELECT user_id FROM customer_user_identifiers WHERE normalized_identifier='signup@example.test'").fetch_one(&pool).await.unwrap();
    let resend_path = format!(
        "/v1/admin/identity-directories/{}/users/{pending_id}/activation/resend",
        dirs[0]
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &resend_path,
            Some(admin),
            json!({"expected_revision":99})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &resend_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!(
                "/v1/admin/identity-directories/{}/users/{pending_id}/activation/resend",
                dirs[1]
            ),
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "PUT",
            &format!("/v1/admin/identity-directories/{}/settings", dirs[1]),
            Some(admin),
            json!({"expected_revision":1,"signup_policy":"invite_only"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{closed}/signup"),
            None,
            signup.clone()
        )
        .await,
        accepted
    );
    assert_eq!(
        business_request(
            &router,
            "PUT",
            &format!("/v1/admin/identity-directories/{}/settings", dirs[1]),
            Some(admin),
            json!({"expected_revision":2,"signup_policy":"closed"})
        )
        .await
        .0,
        200
    );

    let resend = business_request(
        &router,
        "POST",
        &format!("{public}/verification/resend"),
        None,
        json!({"identifier":"signup@example.test"}),
    )
    .await;
    assert_eq!(
        resend,
        business_request(
            &router,
            "POST",
            &format!("{public}/verification/resend"),
            None,
            json!({"identifier":"unknown@example.test"})
        )
        .await
    );
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let verification = capture.take().unwrap().pop().unwrap();
    assert_eq!(
        verification.purpose,
        customer_identity_application::delivery::DeliveryPurpose::Customer(
            ChallengePurpose::Verification
        )
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/activation"),
            None,
            json!({"token":activation.token.expose_secret()})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{closed}/verification"),
            None,
            json!({"token":verification.token.expose_secret()})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/activation"),
            None,
            json!({"token":verification.token.expose_secret()})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/verification"),
            None,
            json!({"token":verification.token.expose_secret()})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/verification"),
            None,
            json!({"token":verification.token.expose_secret()})
        )
        .await
        .0,
        401
    );
    let login = business_request(
        &router,
        "POST",
        &format!("{public}/login"),
        None,
        json!({"identifier":"signup@example.test","password":"a customer password"}),
    )
    .await;
    assert_eq!(login.0, 200, "{}", login.1);
    let customer = login.1["access_token"].as_str().unwrap();
    let recovery = business_request(
        &router,
        "POST",
        &format!("{public}/recovery"),
        None,
        json!({"identifier":"signup@example.test"}),
    )
    .await;
    assert_eq!(
        recovery,
        business_request(
            &router,
            "POST",
            &format!("{public}/recovery"),
            None,
            json!({"identifier":"unknown@example.test"})
        )
        .await
    );
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let recovery = capture.take().unwrap().pop().unwrap();
    assert_eq!(
        recovery.purpose,
        customer_identity_application::delivery::DeliveryPurpose::Customer(
            ChallengePurpose::Recovery
        )
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/invitations/accept"),
            None,
            json!({"token":recovery.token.expose_secret(),"password":"a recovered password"})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/recovery/complete"),
            None,
            json!({"token":recovery.token.expose_secret(),"new_password":"a recovered password"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{}/me", dirs[0]),
            Some(customer),
            json!(null)
        )
        .await
        .0,
        401
    );
    // Reset only fixture limiter counters so this long journey does not hit its intentionally low account bound.
    sqlx::query("DELETE FROM customer_authentication_attempts")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/login"),
            None,
            json!({"identifier":"signup@example.test","password":"a customer password"})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/login"),
            None,
            json!({"identifier":"signup@example.test","password":"a recovered password"})
        )
        .await
        .0,
        200
    );
    let invitations = format!(
        "/v1/admin/identity-directories/{}/users/invitations",
        dirs[1]
    );
    let invite = business_request(
        &router,
        "POST",
        &invitations,
        Some(admin),
        json!({"identifier":"invite@example.test","display_name":"Invited"}),
    )
    .await;
    assert_eq!(invite.0, 200, "{}", invite.1);
    assert!(invite.1.get("token").is_none());
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let invitation = capture.take().unwrap().pop().unwrap();
    assert_eq!(
        invitation.purpose,
        customer_identity_application::delivery::DeliveryPurpose::Customer(
            ChallengePurpose::Invitation
        )
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{closed}/invitations/accept"),
            None,
            json!({"token":invitation.token.expose_secret(),"password":"an invited password"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{closed}/invitations/accept"),
            None,
            json!({"token":invitation.token.expose_secret(),"password":"an invited password"})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{closed}/login"),
            None,
            json!({"identifier":"invite@example.test","password":"an invited password"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &invitations,
            Some(admin),
            json!({"identifier":"invite@example.test","display_name":"Overwrite"})
        )
        .await
        .0,
        409
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
    sqlx::query("CREATE FUNCTION test_invite_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='customer.invited' THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER test_invite_audit_failure BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION test_invite_audit_failure()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &invitations,
            Some(admin),
            json!({"identifier":"rollback@example.test","display_name":"Rollback"})
        )
        .await
        .0,
        503
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(worker.run_batch().await.unwrap().delivered, 0);
    probe.close().await;
    fixture.cleanup().await;
}

/// Groups preserve contextual ownership, eligibility, optimistic revisions and atomic audit.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn groups_and_memberships_are_scoped_revisioned_and_audited() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let pool = probe.pool();
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let user_a = Uuid::new_v4();
    let user_b = Uuid::new_v4();
    for (directory, user) in [(a, user_a), (b, user_b)] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Groups',$2,'active','closed')").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'Member','active')").bind(directory).bind(user).execute(&pool).await.unwrap();
    }
    let base = format!("/v1/admin/identity-directories/{a}/groups");
    let other = format!("/v1/admin/identity-directories/{b}/groups");
    let created = business_request(
        &router,
        "POST",
        &base,
        Some(admin),
        json!({"name":"Engineers"}),
    )
    .await;
    assert_eq!(created.0, 200, "{}", created.1);
    let id = created.1["id"].as_str().unwrap();
    let group = Uuid::parse_str(id).unwrap();
    let path = format!("{base}/{id}");
    let members = format!("{path}/members");
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{other}/{id}"),
            Some(admin),
            json!(null)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &members,
            Some(admin),
            json!({"user_id":user_b})
        )
        .await
        .0,
        404
    );
    assert!(sqlx::query("INSERT INTO customer_group_memberships(identity_directory_id,id,group_id,user_id) VALUES($1,$2,$3,$4)").bind(a).bind(Uuid::new_v4()).bind(group).bind(user_b).execute(&pool).await.is_err());
    let added = business_request(
        &router,
        "POST",
        &members,
        Some(admin),
        json!({"user_id":user_a}),
    )
    .await;
    assert_eq!(added.0, 200, "{}", added.1);
    assert_eq!(added.1["eligible"], true);
    let member = added.1["id"].as_str().unwrap();
    let member_path = format!("{members}/{member}");
    assert_eq!(
        business_request(
            &router,
            "POST",
            &members,
            Some(admin),
            json!({"user_id":user_a})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &path,
            Some(admin),
            json!({"expected_revision":1,"name":"Engineers","status":"disabled"})
        )
        .await
        .0,
        200
    );
    let page = business_request(&router, "GET", &members, Some(admin), json!(null)).await;
    assert_eq!(page.1["items"][0]["eligible"], false);
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &path,
            Some(admin),
            json!({"expected_revision":1,"name":"Stale","status":"active"})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &path,
            Some(admin),
            json!({"expected_revision":2,"name":"Engineers","status":"active"})
        )
        .await
        .0,
        200
    );
    sqlx::query("UPDATE customer_users SET status='suspended',security_revision=security_revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(a).bind(user_a).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(&router, "GET", &members, Some(admin), json!(null))
            .await
            .1["items"][0]["eligible"],
        false
    );
    sqlx::query(
        "UPDATE customer_users SET status='active' WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(a)
    .bind(user_a)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &member_path,
            Some(admin),
            json!({"expected_revision":99})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &member_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    let page = business_request(&router, "GET", &members, Some(admin), json!(null)).await;
    assert_eq!(page.1["items"][0]["active"], false);
    assert_eq!(page.1["items"][0]["eligible"], false);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &members,
            Some(admin),
            json!({"user_id":user_a})
        )
        .await
        .0,
        409
    );
    let readded = business_request(
        &router,
        "POST",
        &members,
        Some(admin),
        json!({"user_id":user_a,"expected_revision":2}),
    )
    .await;
    assert_eq!(readded.0, 200);
    assert_eq!(readded.1["id"], member);
    assert_eq!(readded.1["revision"], 3);
    sqlx::query("CREATE FUNCTION test_group_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action LIKE 'group.%' THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER test_group_audit_failure BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION test_group_audit_failure()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &member_path,
            Some(admin),
            json!({"expected_revision":3})
        )
        .await
        .0,
        503
    );
    assert_eq!(
        business_request(&router, "GET", &members, Some(admin), json!(null))
            .await
            .1["items"][0]["active"],
        true
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &path,
            Some(admin),
            json!({"expected_revision":3})
        )
        .await
        .0,
        503
    );
    assert_eq!(
        business_request(&router, "GET", &path, Some(admin), json!(null))
            .await
            .0,
        200
    );
    sqlx::query("DROP TRIGGER test_group_audit_failure ON customer_administration_audit")
        .execute(&pool)
        .await
        .unwrap();
    // Two concurrent updates with the same revision cannot both commit.
    let (first, second) = tokio::join!(
        business_request(
            &router,
            "PATCH",
            &path,
            Some(admin),
            json!({"expected_revision":3,"name":"First","status":"active"})
        ),
        business_request(
            &router,
            "PATCH",
            &path,
            Some(admin),
            json!({"expected_revision":3,"name":"Second","status":"active"})
        )
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    sqlx::query("DELETE FROM customer_administrator_grants")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,deployment_owner,permissions) SELECT $1,id,$2,false,ARRAY['groups.read'] FROM customer_administrators").bind(Uuid::new_v4()).bind(a).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(&router, "GET", &base, Some(admin), json!(null))
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &other, Some(admin), json!(null))
            .await
            .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &path,
            Some(admin),
            json!({"expected_revision":4})
        )
        .await
        .0,
        403
    );
    sqlx::query(
        "UPDATE customer_administrator_grants SET permissions=ARRAY['groups.read','groups.write']",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &path,
            Some(admin),
            json!({"expected_revision":4})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &path, Some(admin), json!(null))
            .await
            .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &members,
            Some(admin),
            json!({"user_id":user_a})
        )
        .await
        .0,
        404
    );
    assert!(
        business_request(&router, "GET", &base, Some(admin), json!(null))
            .await
            .1["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Resource names are reusable only with new IDs; current scope eligibility is contextual.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn resource_scopes_preserve_identity_isolation_and_revisions() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let pool = probe.pool();
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    for directory in [a, b] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Resources',$2,'active','closed')").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
    }
    let base = format!("/v1/admin/identity-directories/{a}/resource-servers");
    let other = format!("/v1/admin/identity-directories/{b}/resource-servers");
    let create = json!({"slug":"orders","name":"Orders","audience":"https://orders.example.test","enabled":true});
    let created = business_request(&router, "POST", &base, Some(admin), create.clone()).await;
    assert_eq!(created.0, 200, "{}", created.1);
    let id = created.1["id"].as_str().unwrap();
    let path = format!("{base}/{id}");
    let scopes = format!("{path}/scopes");
    assert_eq!(
        business_request(&router, "POST", &base, Some(admin), create.clone())
            .await
            .0,
        409
    );
    assert_eq!(
        business_request(&router, "POST", &other, Some(admin), create.clone())
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{other}/{id}"),
            Some(admin),
            json!(null)
        )
        .await
        .0,
        404
    );
    for audience in [
        "http://example.test",
        "https://user:pass@example.test",
        "https://example.test/#fragment",
        "file:///tmp/a",
        "https://example.test/\nsecret",
    ] {
        let mut value = create.clone();
        value["slug"] = json!("invalid");
        value["audience"] = json!(audience);
        assert_eq!(
            business_request(&router, "POST", &base, Some(admin), value)
                .await
                .0,
            400
        );
    }
    let scope = business_request(
        &router,
        "POST",
        &scopes,
        Some(admin),
        json!({"name":"Read:all","description":"Read orders"}),
    )
    .await;
    assert_eq!(scope.0, 200, "{}", scope.1);
    assert_eq!(scope.1["qualified_name"], "orders:Read:all");
    assert_eq!(scope.1["eligible"], true);
    let sid = scope.1["id"].as_str().unwrap();
    let scope_path = format!("{scopes}/{sid}");
    assert_eq!(
        business_request(
            &router,
            "POST",
            &scopes,
            Some(admin),
            json!({"name":"Read:all","description":"Duplicate"})
        )
        .await
        .0,
        409
    );
    assert!(sqlx::query("INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name) VALUES($1,$2,$3,'foreign')").bind(b).bind(Uuid::new_v4()).bind(Uuid::parse_str(id).unwrap()).execute(&pool).await.is_err());
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    let update = json!({"expected_revision":1,"name":"Orders","audience":"https://orders.example.test","enabled":false});
    let (first, second) = tokio::join!(
        business_request(&router, "PATCH", &path, Some(admin), update.clone()),
        business_request(&router, "PATCH", &path, Some(admin), update)
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    let catalog = format!("/v1/admin/identity-directories/{a}/scope-catalog");
    let page = business_request(&router, "GET", &catalog, Some(admin), json!(null)).await;
    assert_eq!(page.0, 200);
    assert_eq!(page.1["items"][0]["eligible"], false);
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &scope_path,
            Some(admin),
            json!({"expected_revision":1,"description":"Updated","enabled":false})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &scope_path,
            Some(admin),
            json!({"expected_revision":1,"description":"Stale","enabled":true})
        )
        .await
        .0,
        409
    );
    sqlx::query("CREATE FUNCTION resource_reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER resource_reject_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION resource_reject_audit()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &scope_path,
            Some(admin),
            json!({"expected_revision":2})
        )
        .await
        .0,
        503
    );
    let retained:bool=sqlx::query_scalar("SELECT NOT retired AND revision=2 FROM customer_resource_scopes WHERE identity_directory_id=$1 AND id=$2").bind(a).bind(Uuid::parse_str(sid).unwrap()).fetch_one(&pool).await.unwrap();
    assert!(retained);
    sqlx::query("DROP TRIGGER resource_reject_audit ON customer_administration_audit")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &scope_path,
            Some(admin),
            json!({"expected_revision":2})
        )
        .await
        .0,
        200
    );
    let replacement = business_request(
        &router,
        "POST",
        &scopes,
        Some(admin),
        json!({"name":"Read:all","description":"New identity"}),
    )
    .await;
    assert_eq!(replacement.0, 200);
    assert_ne!(replacement.1["id"], scope.1["id"]);
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &scope_path,
            Some(admin),
            json!({"expected_revision":3,"description":"Restore old","enabled":true})
        )
        .await
        .0,
        404
    );
    let replacement_path = format!("{scopes}/{}", replacement.1["id"].as_str().unwrap());
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &replacement_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &path,
            Some(admin),
            json!({"expected_revision":2})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &path, Some(admin), json!(null))
            .await
            .0,
        404
    );
    let replacement = business_request(&router, "POST", &base, Some(admin), create).await;
    assert_eq!(replacement.0, 200);
    assert_ne!(replacement.1["id"], created.1["id"]);
    probe.close().await;
    fixture.cleanup().await;
}

/// Client registration, scope dependencies, one-time secret custody and audit commit together.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn clients_and_live_scope_grants_are_atomic_and_isolated() {
    use identity_core_adapters::opaque_token::HmacTokenProtector;
    use identity_core_application::{
        ports::opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
        session::token::SessionToken,
    };
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let pool = probe.pool();
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    for directory in [a, b] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Clients',$2,'active','closed')").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
    }
    let base = format!("/v1/admin/identity-directories/{a}/clients");
    let other = format!("/v1/admin/identity-directories/{b}/clients");
    let resources = format!("/v1/admin/identity-directories/{a}/resource-servers");
    let resource=business_request(&router,"POST",&resources,Some(admin),json!({"slug":"orders","name":"Orders","audience":"https://orders.example.test","enabled":true})).await;
    let resource_path = format!("{resources}/{}", resource.1["id"].as_str().unwrap());
    let scopes = format!("{resource_path}/scopes");
    let scope = business_request(
        &router,
        "POST",
        &scopes,
        Some(admin),
        json!({"name":"read","description":"Read orders"}),
    )
    .await;
    assert_eq!(scope.0, 200);
    let sid = scope.1["id"].as_str().unwrap();
    let scope_path = format!("{scopes}/{sid}");
    let mut config = json!({"name":"Web","enabled":true,"token_endpoint_auth_method":"none","authorization_code":true,"refresh_token":true,"client_credentials":false,"require_pkce":true,"require_dpop":false,"redirect_uris":["https://app.example.test/callback?exact=1"],"post_logout_redirect_uris":["https://app.example.test/logout"],"oidc_scopes":["openid","email"],"scope_ids":[sid]});
    let created = business_request(&router, "POST", &base, Some(admin), config.clone()).await;
    assert_eq!(created.0, 200, "{}", created.1);
    let id = created.1["id"].as_str().unwrap();
    let path = format!("{base}/{id}");
    let secret_path = format!("{path}/secret");
    assert_eq!(created.1["client_type"], "public");
    assert_eq!(created.1["has_secret"], false);
    assert!(created.1.get("client_secret").is_none());
    assert_eq!(created.1["redirect_uris"], config["redirect_uris"]);
    assert_eq!(created.1["admission"], "assigned_only");
    let mut admission_config = config.clone();
    admission_config["name"] = json!("Self service");
    admission_config["scope_ids"] = json!([]);
    let self_service = business_request(
        &router,
        "POST",
        &base,
        Some(admin),
        admission_config.clone(),
    )
    .await;
    assert_eq!(self_service.0, 200);
    assert_eq!(self_service.1["admission"], "assigned_only");
    let admission_path = format!("{base}/{}", self_service.1["id"].as_str().unwrap());
    admission_config["expected_revision"] = json!(1);
    admission_config["admission"] = json!("verified_directory_members");
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &admission_path,
            Some(admin),
            admission_config.clone()
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &admission_path,
            Some(admin),
            admission_config.clone()
        )
        .await
        .0,
        409
    );
    admission_config["expected_revision"] = json!(2);
    let mut invalid_admission = admission_config.clone();
    invalid_admission["scope_ids"] = json!([sid]);
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &admission_path,
            Some(admin),
            invalid_admission
        )
        .await
        .0,
        400
    );

    assert_eq!(
        business_request(
            &router,
            "POST",
            &secret_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &scope_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{other}/{id}"),
            Some(admin),
            json!(null)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(&router, "POST", &other, Some(admin), config.clone())
            .await
            .0,
        404
    );
    let foreign: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM customer_clients WHERE identity_directory_id=$1)",
    )
    .bind(b)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!foreign);
    assert!(sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) VALUES($1,$2,$3)").bind(b).bind(Uuid::parse_str(id).unwrap()).bind(Uuid::parse_str(sid).unwrap()).execute(&pool).await.is_err());
    let mut duplicate = config.clone();
    duplicate["scope_ids"] = json!([sid, sid]);
    assert_eq!(
        business_request(&router, "POST", &base, Some(admin), duplicate)
            .await
            .0,
        400
    );
    let mut invalid = config.clone();
    invalid["redirect_uris"] = json!(["https://app.example.test/*"]);
    assert_eq!(
        business_request(&router, "POST", &base, Some(admin), invalid)
            .await
            .0,
        400
    );
    let mut invalid = config.clone();
    invalid["token_endpoint_auth_method"] = json!("private_key_jwt");
    assert_eq!(
        business_request(&router, "POST", &base, Some(admin), invalid)
            .await
            .0,
        400
    );
    let grant_created: String = sqlx::query_scalar("SELECT created_at::text FROM customer_client_scopes WHERE identity_directory_id=$1 AND client_id=$2 AND scope_id=$3").bind(a).bind(Uuid::parse_str(id).unwrap()).bind(Uuid::parse_str(sid).unwrap()).fetch_one(&pool).await.unwrap();
    config["enabled"] = json!(false);
    config["token_endpoint_auth_method"] = json!("client_secret_basic");
    config["expected_revision"] = json!(1);
    assert_eq!(
        business_request(&router, "PATCH", &path, Some(admin), config.clone())
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(&router, "PATCH", &path, Some(admin), config.clone())
            .await
            .0,
        409
    );
    let retained_created: String = sqlx::query_scalar("SELECT created_at::text FROM customer_client_scopes WHERE identity_directory_id=$1 AND client_id=$2 AND scope_id=$3").bind(a).bind(Uuid::parse_str(id).unwrap()).bind(Uuid::parse_str(sid).unwrap()).fetch_one(&pool).await.unwrap();
    assert_eq!(grant_created, retained_created);
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &scope_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    let machine = json!({"name":"Worker","enabled":true,"token_endpoint_auth_method":"client_secret_basic","authorization_code":false,"refresh_token":false,"client_credentials":true,"require_pkce":true,"require_dpop":true,"redirect_uris":[],"post_logout_redirect_uris":[],"oidc_scopes":[],"scope_ids":[]});
    let machine = business_request(&router, "POST", &base, Some(admin), machine).await;
    assert_eq!(machine.0, 200, "{}", machine.1);
    assert_eq!(machine.1["client_type"], "confidential");
    let issued = business_request(
        &router,
        "POST",
        &secret_path,
        Some(admin),
        json!({"expected_revision":2}),
    )
    .await;
    assert_eq!(issued.0, 200, "{}", issued.1);
    let first_secret = issued.1["client_secret"].as_str().unwrap();
    let saved: Vec<u8> = sqlx::query_scalar(
        "SELECT secret_verifier FROM customer_clients WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(a)
    .bind(Uuid::parse_str(id).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(saved.len(), 32);
    assert_ne!(saved.as_slice(), first_secret.as_bytes());
    let context = TokenContext {
        scope: IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(a),
        },
        subject: IdentityId::from_uuid(Uuid::parse_str(id).unwrap()),
        purpose: TokenPurpose::ClientSecret,
    };
    let protector = HmacTokenProtector::new(&[2; 32]);
    let verifier = TokenVerifier::from_bytes(saved.clone().try_into().unwrap());
    let token = SessionToken::new(first_secret.into()).unwrap();
    assert!(protector.verify(context, &token, &verifier));
    assert!(!protector.verify(
        TokenContext {
            purpose: TokenPurpose::Session,
            ..context
        },
        &token,
        &verifier
    ));
    assert!(!protector.verify(
        TokenContext {
            scope: IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(b)
            },
            ..context
        },
        &token,
        &verifier
    ));
    let read = business_request(&router, "GET", &path, Some(admin), json!(null)).await;
    assert_eq!(read.1["has_secret"], true);
    assert!(!read.1.to_string().contains(first_secret));
    assert!(read.1.get("secret_verifier").is_none());
    sqlx::query("CREATE FUNCTION reject_client_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_client_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION reject_client_audit()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &secret_path,
            Some(admin),
            json!({"expected_revision":3})
        )
        .await
        .0,
        503
    );
    admission_config["admission"] = json!("assigned_only");
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &admission_path,
            Some(admin),
            admission_config.clone()
        )
        .await
        .0,
        503
    );
    let unchanged =
        business_request(&router, "GET", &admission_path, Some(admin), json!(null)).await;
    assert_eq!(unchanged.1["admission"], "verified_directory_members");
    assert_eq!(unchanged.1["revision"], 2);
    config["expected_revision"] = json!(3);
    config["scope_ids"] = json!([]);
    assert_eq!(
        business_request(&router, "PATCH", &path, Some(admin), config.clone())
            .await
            .0,
        503
    );
    let retained:Vec<u8>=sqlx::query_scalar("SELECT secret_verifier FROM customer_clients WHERE identity_directory_id=$1 AND id=$2 AND revision=3").bind(a).bind(Uuid::parse_str(id).unwrap()).fetch_one(&pool).await.unwrap();
    assert_eq!(retained, saved);
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &scope_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    sqlx::query("DROP TRIGGER reject_client_audit ON customer_administration_audit")
        .execute(&pool)
        .await
        .unwrap();
    let (first, second) = tokio::join!(
        business_request(
            &router,
            "POST",
            &secret_path,
            Some(admin),
            json!({"expected_revision":3})
        ),
        business_request(
            &router,
            "POST",
            &secret_path,
            Some(admin),
            json!({"expected_revision":3})
        )
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    let saved: Vec<u8> = sqlx::query_scalar(
        "SELECT secret_verifier FROM customer_clients WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(a)
    .bind(Uuid::parse_str(id).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!protector.verify(
        context,
        &token,
        &TokenVerifier::from_bytes(saved.try_into().unwrap())
    ));
    config["expected_revision"] = json!(4);
    config["token_endpoint_auth_method"] = json!("none");
    assert_eq!(
        business_request(&router, "PATCH", &path, Some(admin), config.clone())
            .await
            .0,
        409
    );
    config["token_endpoint_auth_method"] = json!("client_secret_basic");
    assert_eq!(
        business_request(&router, "PATCH", &path, Some(admin), config.clone())
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &scope_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    let replacement = business_request(
        &router,
        "POST",
        &scopes,
        Some(admin),
        json!({"name":"read","description":"Recreated"}),
    )
    .await;
    assert_ne!(replacement.1["id"], scope.1["id"]);
    config["expected_revision"] = json!(5);
    config["scope_ids"] = json!([sid]);
    assert_eq!(
        business_request(&router, "PATCH", &path, Some(admin), config.clone())
            .await
            .0,
        404
    );
    config["scope_ids"] = json!([replacement.1["id"]]);
    assert_eq!(
        business_request(&router, "PATCH", &path, Some(admin), config.clone())
            .await
            .0,
        200
    );
    sqlx::query("DELETE FROM customer_administrator_grants")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,deployment_owner,permissions) SELECT $1,id,$2,false,ARRAY['clients.read'] FROM customer_administrators").bind(Uuid::new_v4()).bind(a).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(&router, "GET", &base, Some(admin), json!(null))
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &other, Some(admin), json!(null))
            .await
            .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &secret_path,
            Some(admin),
            json!({"expected_revision":6})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &admission_path,
            Some(admin),
            admission_config.clone()
        )
        .await
        .0,
        403
    );
    sqlx::query("UPDATE customer_administrator_grants SET permissions=ARRAY['clients.read','clients.write','resources.write']").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &path,
            Some(admin),
            json!({"expected_revision":6})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &path, Some(admin), json!(null))
            .await
            .0,
        404
    );
    let replacement_path = format!("{scopes}/{}", replacement.1["id"].as_str().unwrap());
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &replacement_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &resource_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Scope-ID roles and typed mappings reject foreign ownership and preserve transactional audit.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn roles_and_mappings_are_scoped_revisioned_and_atomic() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let pool = probe.pool();
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let ua = Uuid::new_v4();
    let ub = Uuid::new_v4();
    let ga = Uuid::new_v4();
    let gb = Uuid::new_v4();
    for (directory, user, group) in [(a, ua, ga), (b, ub, gb)] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Roles',$2,'active','closed')").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'User','active')").bind(directory).bind(user).execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO customer_groups(identity_directory_id,id,name) VALUES($1,$2,'Group')",
        )
        .bind(directory)
        .bind(group)
        .execute(&pool)
        .await
        .unwrap();
    }
    let root = format!("/v1/admin/identity-directories/{a}");
    let base = format!("{root}/roles");
    let other = format!("/v1/admin/identity-directories/{b}/roles");
    let resource = business_request(
        &router,
        "POST",
        &format!("{root}/resource-servers"),
        Some(admin),
        json!({"slug":"api","name":"API","audience":"https://api.example.test","enabled":true}),
    )
    .await;
    let scopes = format!(
        "{root}/resource-servers/{}/scopes",
        resource.1["id"].as_str().unwrap()
    );
    let scope = business_request(
        &router,
        "POST",
        &scopes,
        Some(admin),
        json!({"name":"read","description":"Read"}),
    )
    .await;
    let sid = scope.1["id"].as_str().unwrap();
    let body = json!({"name":"Reader","enabled":true,"scope_ids":[sid]});
    assert_eq!(
        business_request(&router, "POST", &other, Some(admin), body.clone())
            .await
            .0,
        404
    );
    for bad in [
        json!({"name":"Reader","enabled":true,"scope_ids":[sid,sid]}),
        json!({"name":"Reader","enabled":true,"scope_ids":["openid"]}),
        json!({"name":"Reader","enabled":true,"scope_ids":[],"permissions":["users.write"]}),
    ] {
        assert_eq!(
            business_request(&router, "POST", &base, Some(admin), bad)
                .await
                .0,
            400
        );
    }
    let created = business_request(&router, "POST", &base, Some(admin), body.clone()).await;
    assert_eq!(created.0, 200, "{}", created.1);
    let id = created.1["id"].as_str().unwrap();
    let rid = Uuid::parse_str(id).unwrap();
    let path = format!("{base}/{id}");
    assert_eq!(
        business_request(&router, "POST", &base, Some(admin), body)
            .await
            .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{other}/{id}"),
            Some(admin),
            json!(null)
        )
        .await
        .0,
        404
    );
    let users = format!("{root}/users/{ua}/roles");
    let groups = format!("{root}/groups/{ga}/roles");
    let map = json!({"role_id":id});
    let direct = business_request(&router, "POST", &users, Some(admin), map.clone()).await;
    let group = business_request(&router, "POST", &groups, Some(admin), map.clone()).await;
    assert_eq!(direct.0, 200);
    assert_eq!(group.0, 200);
    assert_eq!(
        business_request(&router, "POST", &users, Some(admin), map.clone())
            .await
            .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{root}/users/{ub}/roles"),
            Some(admin),
            map.clone()
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{root}/groups/{gb}/roles"),
            Some(admin),
            map.clone()
        )
        .await
        .0,
        404
    );
    assert!(sqlx::query("INSERT INTO customer_role_mappings(identity_directory_id,id,role_id,user_id) VALUES($1,$2,$3,$4)").bind(a).bind(Uuid::new_v4()).bind(rid).bind(ub).execute(&pool).await.is_err());
    assert!(sqlx::query("INSERT INTO customer_role_scopes(identity_directory_id,role_id,scope_id) VALUES($1,$2,$3)").bind(b).bind(rid).bind(Uuid::parse_str(sid).unwrap()).execute(&pool).await.is_err());
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    let update = json!({"expected_revision":1,"name":"Reader","enabled":false,"scope_ids":[sid]});
    let (first, second) = tokio::join!(
        business_request(&router, "PATCH", &path, Some(admin), update.clone()),
        business_request(&router, "PATCH", &path, Some(admin), update)
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    let direct_path = format!("{users}/{}", direct.1["id"].as_str().unwrap());
    let group_path = format!("{groups}/{}", group.1["id"].as_str().unwrap());
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &direct_path,
            Some(admin),
            json!({"expected_revision":2})
        )
        .await
        .0,
        409
    );
    sqlx::query("CREATE FUNCTION reject_role_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_role_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION reject_role_audit()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &direct_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        503
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &path,
            Some(admin),
            json!({"expected_revision":2,"name":"Lost","enabled":true,"scope_ids":[]})
        )
        .await
        .0,
        503
    );
    let read = business_request(&router, "GET", &path, Some(admin), json!(null)).await;
    assert_eq!(read.1["revision"], 2);
    assert_eq!(read.1["scope_ids"], json!([sid]));
    assert_eq!(
        business_request(&router, "GET", &users, Some(admin), json!(null))
            .await
            .1["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    sqlx::query("DROP TRIGGER reject_role_audit ON customer_administration_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE customer_groups SET status='retired',revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(a).bind(ga).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(&router, "GET", &groups, Some(admin), json!(null))
            .await
            .1["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        business_request(&router, "POST", &groups, Some(admin), map.clone())
            .await
            .0,
        404
    );
    sqlx::query("DELETE FROM customer_administrator_grants")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,deployment_owner,permissions) SELECT $1,id,$2,false,ARRAY['roles.read'] FROM customer_administrators").bind(Uuid::new_v4()).bind(a).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(&router, "GET", &base, Some(admin), json!(null))
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &other, Some(admin), json!(null))
            .await
            .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &direct_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        403
    );
    sqlx::query(
        "UPDATE customer_administrator_grants SET permissions=ARRAY['roles.read','roles.write']",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &direct_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &group_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &path,
            Some(admin),
            json!({"expected_revision":2})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(&router, "POST", &users, Some(admin), map)
            .await
            .0,
        404
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Access assignment and scope entitlement respond to every current lifecycle gate.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn client_assignment_and_authority_preview_follow_current_state() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let pool = probe.pool();
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let ua = Uuid::new_v4();
    let ub = Uuid::new_v4();
    let ga = Uuid::new_v4();
    let gb = Uuid::new_v4();
    for (directory, user, group) in [(a, ua, ga), (b, ub, gb)] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Roles',$2,'active','closed')").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'User','active')").bind(directory).bind(user).execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO customer_groups(identity_directory_id,id,name) VALUES($1,$2,'Group')",
        )
        .bind(directory)
        .bind(group)
        .execute(&pool)
        .await
        .unwrap();
    }
    let root = format!("/v1/admin/identity-directories/{a}");
    let base = format!("{root}/roles");
    let resource = business_request(
        &router,
        "POST",
        &format!("{root}/resource-servers"),
        Some(admin),
        json!({"slug":"api","name":"API","audience":"https://api.example.test","enabled":true}),
    )
    .await;
    let scopes = format!(
        "{root}/resource-servers/{}/scopes",
        resource.1["id"].as_str().unwrap()
    );
    let scope = business_request(
        &router,
        "POST",
        &scopes,
        Some(admin),
        json!({"name":"read","description":"Read"}),
    )
    .await;
    let sid = scope.1["id"].as_str().unwrap();

    let write = business_request(
        &router,
        "POST",
        &scopes,
        Some(admin),
        json!({"name":"write","description":"Write"}),
    )
    .await;
    let wid = write.1["id"].as_str().unwrap();
    let role = business_request(
        &router,
        "POST",
        &base,
        Some(admin),
        json!({"name":"Reader","enabled":true,"scope_ids":[sid,wid]}),
    )
    .await;
    let rid = role.1["id"].as_str().unwrap();
    let user_roles = format!("{root}/users/{ua}/roles");
    let group_roles = format!("{root}/groups/{ga}/roles");
    let direct_role = business_request(
        &router,
        "POST",
        &user_roles,
        Some(admin),
        json!({"role_id":rid}),
    )
    .await;
    assert_eq!(direct_role.0, 200);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &group_roles,
            Some(admin),
            json!({"role_id":rid})
        )
        .await
        .0,
        200
    );
    sqlx::query("INSERT INTO customer_group_memberships(identity_directory_id,id,group_id,user_id) VALUES($1,$2,$3,$4)").bind(a).bind(Uuid::new_v4()).bind(ga).bind(ua).execute(&pool).await.unwrap();
    let clients = format!("{root}/clients");
    let client=business_request(&router,"POST",&clients,Some(admin),json!({"name":"App","enabled":true,"token_endpoint_auth_method":"none","authorization_code":true,"refresh_token":true,"client_credentials":false,"require_pkce":true,"require_dpop":false,"redirect_uris":["https://app.example.test/callback"],"post_logout_redirect_uris":[],"oidc_scopes":["openid"],"scope_ids":[sid]})).await;
    assert_eq!(client.0, 200, "{}", client.1);
    let cid = client.1["id"].as_str().unwrap();
    let client_path = format!("{clients}/{cid}");
    let preview = format!("{root}/users/{ua}/effective-authority?client_id={cid}");
    let before = business_request(&router, "GET", &preview, Some(admin), json!(null)).await;
    assert_eq!(before.0, 200, "{}", before.1);
    assert_eq!(before.1["eligible"], true);
    assert_eq!(before.1["assigned"], false);
    assert_eq!(before.1["role_ids"].as_array().unwrap().len(), 1);
    assert_eq!(before.1["scopes"].as_array().unwrap().len(), 2);
    assert!(
        before.1["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["permitted"] == false)
    );
    let user_assignments = format!("{client_path}/users");
    let group_assignments = format!("{client_path}/groups");
    let (one, two) = tokio::join!(
        business_request(
            &router,
            "POST",
            &user_assignments,
            Some(admin),
            json!({"subject_id":ua})
        ),
        business_request(
            &router,
            "POST",
            &user_assignments,
            Some(admin),
            json!({"subject_id":ua})
        )
    );
    let mut statuses = [one.0, two.0];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    let assignment = if one.0 == 200 { one.1 } else { two.1 };
    let direct_path = format!("{user_assignments}/{}", assignment["id"].as_str().unwrap());
    assert_eq!(
        business_request(
            &router,
            "POST",
            &user_assignments,
            Some(admin),
            json!({"subject_id":ub})
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &group_assignments,
            Some(admin),
            json!({"subject_id":gb})
        )
        .await
        .0,
        404
    );
    assert!(sqlx::query("INSERT INTO customer_client_assignments(identity_directory_id,id,client_id,user_id) VALUES($1,$2,$3,$4)").bind(a).bind(Uuid::new_v4()).bind(Uuid::parse_str(cid).unwrap()).bind(ub).execute(&pool).await.is_err());
    let current = business_request(&router, "GET", &preview, Some(admin), json!(null)).await;
    assert_eq!(current.1["assigned"], true);
    for scope in current.1["scopes"].as_array().unwrap() {
        assert_eq!(scope["permitted"], scope["id"] == sid);
    }
    let page = business_request(
        &router,
        "GET",
        &format!("{preview}&limit=1"),
        Some(admin),
        json!(null),
    )
    .await;
    assert_eq!(page.1["scopes"].as_array().unwrap().len(), 1);
    let cursor = page.1["next_cursor"].as_str().unwrap();
    let next = business_request(
        &router,
        "GET",
        &format!("{preview}&limit=1&cursor={cursor}"),
        Some(admin),
        json!(null),
    )
    .await;
    assert_eq!(next.1["scopes"].as_array().unwrap().len(), 1);
    assert_ne!(page.1["scopes"][0]["id"], next.1["scopes"][0]["id"]);
    let group_assignment = business_request(
        &router,
        "POST",
        &group_assignments,
        Some(admin),
        json!({"subject_id":ga}),
    )
    .await;
    assert_eq!(group_assignment.0, 200);
    let group_path = format!(
        "{group_assignments}/{}",
        group_assignment.1["id"].as_str().unwrap()
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &client_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &direct_path,
            Some(admin),
            json!({"expected_revision":2})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &direct_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &preview, Some(admin), json!(null))
            .await
            .1["assigned"],
        true
    );
    sqlx::query(
        "UPDATE customer_groups SET status='disabled' WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(a)
    .bind(ga)
    .execute(&pool)
    .await
    .unwrap();
    let disabled = business_request(&router, "GET", &preview, Some(admin), json!(null)).await;
    assert_eq!(disabled.1["assigned"], false);
    assert_eq!(disabled.1["role_ids"].as_array().unwrap().len(), 1);
    let direct_role_path = format!("{user_roles}/{}", direct_role.1["id"].as_str().unwrap());
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &direct_role_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert!(
        business_request(&router, "GET", &preview, Some(admin), json!(null))
            .await
            .1["role_ids"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    sqlx::query(
        "UPDATE customer_groups SET status='active' WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(a)
    .bind(ga)
    .execute(&pool)
    .await
    .unwrap();
    for (table, column, value, restored, id) in [
        ("customer_users", "status", "suspended", "active", ua),
        ("identity_directories", "status", "disabled", "active", a),
    ] {
        // Table/column/value inputs are fixed fixture literals, never request data.
        sqlx::query(&format!(
            "UPDATE {table} SET {column}='{value}' WHERE id=$1"
        ))
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        let response = business_request(&router, "GET", &preview, Some(admin), json!(null)).await;
        assert_eq!(response.1["eligible"], false);
        assert!(response.1["scopes"].as_array().unwrap().is_empty());
        sqlx::query(&format!(
            "UPDATE {table} SET {column}='{restored}' WHERE id=$1"
        ))
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }
    for (table, id) in [
        ("customer_clients", Uuid::parse_str(cid).unwrap()),
        ("customer_roles", Uuid::parse_str(rid).unwrap()),
        (
            "customer_resource_servers",
            Uuid::parse_str(resource.1["id"].as_str().unwrap()).unwrap(),
        ),
    ] {
        sqlx::query(&format!(
            "UPDATE {table} SET enabled=false WHERE identity_directory_id=$1 AND id=$2"
        ))
        .bind(a)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            business_request(&router, "GET", &preview, Some(admin), json!(null))
                .await
                .1["scopes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        sqlx::query(&format!(
            "UPDATE {table} SET enabled=true WHERE identity_directory_id=$1 AND id=$2"
        ))
        .bind(a)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE customer_resource_scopes SET enabled=false WHERE identity_directory_id=$1 AND id=$2").bind(a).bind(Uuid::parse_str(sid).unwrap()).execute(&pool).await.unwrap();
    let disabled = business_request(&router, "GET", &preview, Some(admin), json!(null)).await;
    assert_eq!(disabled.1["scopes"].as_array().unwrap().len(), 1);
    assert_eq!(disabled.1["scopes"][0]["permitted"], false);
    sqlx::query("UPDATE customer_group_memberships SET active=false WHERE identity_directory_id=$1 AND user_id=$2").bind(a).bind(ua).execute(&pool).await.unwrap();
    let removed = business_request(&router, "GET", &preview, Some(admin), json!(null)).await;
    assert_eq!(removed.1["assigned"], false);
    assert!(removed.1["role_ids"].as_array().unwrap().is_empty());
    sqlx::query("CREATE FUNCTION reject_assignment_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_assignment_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION reject_assignment_audit()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &group_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        503
    );
    assert_eq!(
        business_request(&router, "GET", &group_assignments, Some(admin), json!(null))
            .await
            .1["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    sqlx::query("DROP TRIGGER reject_assignment_audit ON customer_administration_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM customer_administrator_grants")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,deployment_owner,permissions) SELECT $1,id,$2,false,ARRAY['roles.read'] FROM customer_administrators").bind(Uuid::new_v4()).bind(a).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(&router, "GET", &preview, Some(admin), json!(null))
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(&router, "GET", &group_assignments, Some(admin), json!(null))
            .await
            .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!(
                "/v1/admin/identity-directories/{b}/users/{ub}/effective-authority?client_id={cid}"
            ),
            Some(admin),
            json!(null)
        )
        .await
        .0,
        404
    );
    sqlx::query("UPDATE customer_administrator_grants SET permissions=ARRAY['roles.read','clients.read','clients.write']").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &group_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &client_path,
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Keys preserve immutable ownership, safe public JWKS and serialized overlap transitions.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn signing_keys_rotation_custody_and_jwks_are_scoped() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_capabilities(&fixture, false, true).await;
    let pool = probe.pool();
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    for directory in [a, b] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Signing',$2,'active','closed')").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
    }
    let base = format!("/v1/admin/identity-directories/{a}/signing-keys");
    let jwks = format!("/directories/{a}/jwks");
    let first = business_request(&router, "POST", &base, Some(admin), json!({})).await;
    assert_eq!(first.0, 200, "{}", first.1);
    let one = first.1["id"].as_str().unwrap();
    let one_id = Uuid::parse_str(one).unwrap();
    let first_path = format!("{base}/{one}");
    assert_eq!(first.1["status"], "staged");
    assert!(first.1.get("protected_material").is_none());
    assert!(first.1["public_jwk"].get("d").is_none());
    assert!(
        business_request(&router, "GET", &jwks, None, json!(null))
            .await
            .1["keys"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/admin/identity-directories/{b}/signing-keys/{one}"),
            Some(admin),
            json!(null)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{first_path}/activate"),
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    let second = business_request(&router, "POST", &base, Some(admin), json!({})).await;
    let two = second.1["id"].as_str().unwrap();
    let second_path = format!("{base}/{two}");
    let activate = format!("{second_path}/activate");
    let (left, right) = tokio::join!(
        business_request(
            &router,
            "POST",
            &activate,
            Some(admin),
            json!({"expected_revision":1})
        ),
        business_request(
            &router,
            "POST",
            &activate,
            Some(admin),
            json!({"expected_revision":1})
        )
    );
    let mut statuses = [left.0, right.0];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    let active:i64=sqlx::query_scalar("SELECT count(*) FROM customer_signing_keys WHERE identity_directory_id=$1 AND status='active'").bind(a).fetch_one(&pool).await.unwrap();
    assert_eq!(active, 1);
    let public = business_request(&router, "GET", &jwks, None, json!(null)).await;
    assert_eq!(public.1["keys"].as_array().unwrap().len(), 2);
    for jwk in public.1["keys"].as_array().unwrap() {
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(jwk["x"].as_str().unwrap())
                .unwrap()
                .len(),
            32
        );
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(jwk["y"].as_str().unwrap())
                .unwrap()
                .len(),
            32
        );
        assert!(jwk.get("d").is_none());
    }
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{first_path}/retire"),
            Some(admin),
            json!({"expected_revision":3})
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{second_path}/retire"),
            Some(admin),
            json!({"expected_revision":2})
        )
        .await
        .0,
        409
    );
    assert!(sqlx::query("UPDATE customer_signing_keys SET identity_directory_id=$2 WHERE identity_directory_id=$1 AND id=$3").bind(a).bind(b).bind(one_id).execute(&pool).await.is_err());
    let third = business_request(&router, "POST", &base, Some(admin), json!({})).await;
    let three = third.1["id"].as_str().unwrap();
    let third_path = format!("{base}/{three}");
    let three_id = Uuid::parse_str(three).unwrap();
    let original:Vec<u8>=sqlx::query_scalar("SELECT protected_material FROM customer_signing_keys WHERE identity_directory_id=$1 AND id=$2").bind(a).bind(three_id).fetch_one(&pool).await.unwrap();
    sqlx::query("UPDATE customer_signing_keys SET protected_material=(SELECT protected_material FROM customer_signing_keys WHERE identity_directory_id=$1 AND id=$2) WHERE identity_directory_id=$1 AND id=$3").bind(a).bind(one_id).bind(three_id).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{third_path}/activate"),
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        503
    );
    sqlx::query("UPDATE customer_signing_keys SET protected_material=$3 WHERE identity_directory_id=$1 AND id=$2").bind(a).bind(three_id).bind(original).execute(&pool).await.unwrap();
    sqlx::query("CREATE FUNCTION reject_signing_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_signing_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION reject_signing_audit()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{third_path}/activate"),
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        503
    );
    assert_eq!(
        business_request(&router, "GET", &second_path, Some(admin), json!(null))
            .await
            .1["status"],
        "active"
    );
    sqlx::query("DROP TRIGGER reject_signing_audit ON customer_administration_audit")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{third_path}/retire"),
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    sqlx::query(
        "UPDATE customer_signing_keys SET retain_until=$3 WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(a)
    .bind(one_id)
    .bind(jiff::Timestamp::now().as_second() - 1)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{first_path}/retire"),
            Some(admin),
            json!({"expected_revision":3})
        )
        .await
        .0,
        200
    );
    let purged:bool=sqlx::query_scalar("SELECT protected_material IS NULL FROM customer_signing_keys WHERE identity_directory_id=$1 AND id=$2").bind(a).bind(one_id).fetch_one(&pool).await.unwrap();
    assert!(purged);
    assert_eq!(
        business_request(&router, "GET", &jwks, None, json!(null))
            .await
            .1["keys"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    sqlx::query("UPDATE identity_directories SET status='disabled' WHERE id=$1")
        .bind(a)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        business_request(&router, "GET", &jwks, None, json!(null))
            .await
            .0,
        404
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Protocol ownership is enforced by composite keys even when application checks are bypassed.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn protocol_storage_rejects_foreign_owners_and_refresh_successors() {
    let fixture = Fixture::new().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let pool = probe.pool();
    let directory = Uuid::new_v4();
    let foreign = Uuid::new_v4();
    let client = Uuid::new_v4();
    let user = Uuid::new_v4();
    let other = Uuid::new_v4();
    let session = Uuid::new_v4();
    for dir in [directory, foreign] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Protocol',$2,'active','closed')").bind(dir).bind(format!("https://identity.example.test/directories/{dir}")).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes) VALUES($1,$2,'RP','none',true,true,false,true,false,ARRAY['https://rp.example.test/callback'],'{}',ARRAY['openid'])").bind(dir).bind(client).execute(&pool).await.unwrap();
        for who in [user, other] {
            sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'User','active')").bind(dir).bind(who).execute(&pool).await.unwrap();
        }
    }
    sqlx::query("INSERT INTO customer_user_sessions(identity_directory_id,id,user_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,$4,1,100,200)").bind(directory).bind(session).bind(user).bind(vec![1u8;32]).execute(&pool).await.unwrap();
    for (dir, who, valid) in [
        (directory, user, true),
        (directory, other, false),
        (foreign, user, false),
    ] {
        let result=sqlx::query("INSERT INTO customer_oauth_interactions(identity_directory_id,id,client_id,binding_verifier,csrf_verifier,redirect_uri,pkce_challenge,scope_ids,oidc_scopes,user_id,session_id,expires_at_seconds) VALUES($1,$2,$3,$4,$4,'https://rp.example.test/callback',$5,'{}',ARRAY['openid'],$6,$7,200)").bind(dir).bind(Uuid::new_v4()).bind(client).bind(vec![2u8;32]).bind("a".repeat(43)).bind(who).bind(session).execute(&pool).await;
        assert_eq!(result.is_ok(), valid, "interaction owner constraint");
        let result=sqlx::query("INSERT INTO customer_oauth_grants(identity_directory_id,id,client_id,user_id,session_id,security_revision,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,1,ARRAY['openid'],200)").bind(dir).bind(Uuid::new_v4()).bind(client).bind(who).bind(session).execute(&pool).await;
        assert_eq!(result.is_ok(), valid, "grant owner constraint");
    }
    let families = [Uuid::new_v4(), Uuid::new_v4()];
    let tokens = [Uuid::new_v4(), Uuid::new_v4()];
    for (index, family) in families.iter().enumerate() {
        sqlx::query("INSERT INTO customer_oauth_grants(identity_directory_id,id,client_id,user_id,session_id,security_revision,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,1,ARRAY['openid'],200)").bind(directory).bind(family).bind(client).bind(user).bind(session).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_oauth_refresh_tokens(identity_directory_id,id,grant_id,client_id,verifier,scope_ids,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,'{}',ARRAY['openid'],200)").bind(directory).bind(tokens[index]).bind(family).bind(client).bind(vec![index as u8;32]).execute(&pool).await.unwrap();
    }
    assert!(sqlx::query("UPDATE customer_oauth_refresh_tokens SET consumed=true,successor_id=$3 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(tokens[0]).bind(tokens[1]).execute(&pool).await.is_err());
    let successor = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_oauth_refresh_tokens(identity_directory_id,id,grant_id,client_id,verifier,scope_ids,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,'{}',ARRAY['openid'],200)").bind(directory).bind(successor).bind(families[0]).bind(client).bind(vec![3u8;32]).execute(&pool).await.unwrap();
    sqlx::query("UPDATE customer_oauth_refresh_tokens SET consumed=true,successor_id=$3 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(tokens[0]).bind(successor).execute(&pool).await.unwrap();
    assert!(sqlx::query("UPDATE customer_oauth_grants SET expires_at_seconds=300 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(families[0]).execute(&pool).await.is_err());
    sqlx::query(
        "UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(directory)
    .bind(families[0])
    .execute(&pool)
    .await
    .unwrap();
    assert!(sqlx::query("UPDATE customer_oauth_grants SET revoked=false WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(families[0]).execute(&pool).await.is_err());
    probe.close().await;
    fixture.cleanup().await;
}

/// Sends bounded form requests and retains safe responses for protocol assertions.
async fn token_request(
    router: &axum::Router,
    directory: Uuid,
    client: Uuid,
    secret: &str,
    scope: &str,
    proof: Option<&str>,
) -> (u16, serde_json::Value) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("scope", scope)
        .finish();
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/directories/{directory}/oauth/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header(
            "authorization",
            format!("Basic {}", STANDARD.encode(format!("{client}:{secret}"))),
        );
    if let Some(proof) = proof {
        request = request.header("dpop", proof);
    }
    let response = router
        .clone()
        .oneshot(request.body(axum::body::Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status().as_u16();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}
/// Constructs a real signed proof using an independent ring key fixture.
fn proof_fixture(key: &ring::signature::EcdsaKeyPair, target: &str, jti: &str, iat: i64) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use ring::signature::KeyPair;
    let public = key.public_key().as_ref();
    let header=B64.encode(serde_json::json!({"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":B64.encode(&public[1..33]),"y":B64.encode(&public[33..])}}).to_string());
    let claims =
        B64.encode(serde_json::json!({"jti":jti,"iat":iat,"htu":target,"htm":"POST"}).to_string());
    let message = format!("{header}.{claims}");
    let signature = key
        .sign(&ring::rand::SystemRandom::new(), message.as_bytes())
        .unwrap();
    format!("{message}.{}", B64.encode(signature.as_ref()))
}
/// Machine issuance requires live grants, confidential authentication, proof freshness and audit commit.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn machine_tokens_are_signed_scoped_proof_bound_and_atomic() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use identity_core_application::{
        ports::opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
        session::token::SessionToken,
    };
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_capabilities(&fixture, false, true).await;
    let pool = probe.pool();
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"a new secure password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"a new secure password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let directory = Uuid::new_v4();
    let client = Uuid::new_v4();
    let resource = Uuid::new_v4();
    let scope = Uuid::new_v4();
    let issuer = format!("https://identity.example.test/directories/{directory}");
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Machine',$2,'active','closed')").bind(directory).bind(&issuer).execute(&pool).await.unwrap();
    let secret = "one-time-machine-secret";
    let verifier = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[2; 32]).derive(
        TokenContext {
            scope: IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(directory),
            },
            subject: IdentityId::from_uuid(client),
            purpose: TokenPurpose::ClientSecret,
        },
        &SessionToken::new(secret.into()).unwrap(),
    );
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes,secret_verifier) VALUES($1,$2,'Machine','client_secret_basic',false,false,true,true,false,'{}','{}','{}',$3)").bind(directory).bind(client).bind(verifier.expose_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_resource_servers(identity_directory_id,id,slug,name,audience) VALUES($1,$2,'orders','Orders','https://orders.example.test')").bind(directory).bind(resource).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name) VALUES($1,$2,$3,'read')").bind(directory).bind(scope).bind(resource).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) VALUES($1,$2,$3)").bind(directory).bind(client).bind(scope).execute(&pool).await.unwrap();
    assert_eq!(
        token_request(&router, directory, client, secret, "orders:read", None)
            .await
            .0,
        503
    );
    let keys = format!("/v1/admin/identity-directories/{directory}/signing-keys");
    let key = business_request(&router, "POST", &keys, Some(admin), json!({})).await;
    let key_id = key.1["id"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{keys}/{key_id}/activate"),
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        token_request(&router, directory, client, "wrong", "orders:read", None)
            .await
            .0,
        401
    );
    assert_eq!(
        token_request(&router, directory, client, secret, "orders:write", None)
            .await
            .0,
        400
    );
    assert_eq!(
        token_request(&router, Uuid::new_v4(), client, secret, "orders:read", None)
            .await
            .0,
        401
    );
    let issued = token_request(&router, directory, client, secret, "orders:read", None).await;
    assert_eq!(issued.0, 200, "{}", issued.1);
    assert_eq!(issued.1["token_type"], "Bearer");
    let token = issued.1["access_token"].as_str().unwrap();
    assert_runtime_token_denied(&probe.pool(), directory, token).await;
    let parts: Vec<_> = token.split('.').collect();
    let claims: serde_json::Value = serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["iss"], issuer);
    assert_eq!(claims["aud"], json!(["https://orders.example.test"]));
    assert_eq!(claims["sub"], client.to_string());
    assert_eq!(claims["scope"], "orders:read");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        900
    );
    let jwk = &key.1["public_jwk"];
    let mut public = vec![4];
    public.extend(B64.decode(jwk["x"].as_str().unwrap()).unwrap());
    public.extend(B64.decode(jwk["y"].as_str().unwrap()).unwrap());
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &public)
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &B64.decode(parts[2]).unwrap(),
        )
        .unwrap();
    let discovery = business_request(
        &router,
        "GET",
        &format!("/directories/{directory}/.well-known/openid-configuration"),
        None,
        json!(null),
    )
    .await;
    assert_eq!(discovery.0, 200);
    assert_eq!(
        discovery.1["grant_types_supported"],
        json!(["client_credentials"])
    );
    assert!(discovery.1.get("authorization_endpoint").is_none());
    assert_eq!(
        inspect_request(&router, directory, client, secret, token, false)
            .await
            .1["active"],
        true
    );
    assert_eq!(
        inspect_request(&router, directory, client, "wrong", token, false)
            .await
            .0,
        401
    );
    assert_eq!(
        inspect_request(&router, directory, client, secret, "unknown", false)
            .await
            .1,
        json!({"active":false})
    );
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        B64.encode(json!({"jti":claims["jti"],"client_id":client,"iss":issuer}).to_string()),
        parts[2]
    );
    assert_eq!(
        inspect_request(&router, directory, client, secret, &tampered, false)
            .await
            .1,
        json!({"active":false})
    );
    sqlx::query("UPDATE customer_resource_servers SET audience='https://changed.example.test' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(resource).execute(&pool).await.unwrap();
    assert_eq!(
        inspect_request(&router, directory, client, secret, token, false)
            .await
            .1,
        json!({"active":false})
    );
    sqlx::query("UPDATE customer_resource_servers SET audience='https://orders.example.test' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(resource).execute(&pool).await.unwrap();
    assert_eq!(
        inspect_request(&router, directory, client, secret, token, true)
            .await
            .0,
        200
    );
    assert_eq!(
        inspect_request(&router, directory, client, secret, token, false)
            .await
            .1,
        json!({"active":false})
    );
    assert_eq!(
        inspect_request(&router, directory, client, secret, token, true)
            .await
            .0,
        200
    );
    assert_eq!(
        inspect_request(&router, directory, client, secret, "unknown", true)
            .await
            .0,
        200
    );
    let rng = ring::rand::SystemRandom::new();
    let pkcs = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    let proof_key = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs.as_ref(),
        &rng,
    )
    .unwrap();
    let target = format!("{issuer}/oauth/token");
    let now = jiff::Timestamp::now().as_second();
    sqlx::query(
        "UPDATE customer_clients SET require_dpop=true WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(directory)
    .bind(client)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        token_request(&router, directory, client, secret, "orders:read", None)
            .await
            .0,
        400
    );
    let proof = proof_fixture(&proof_key, &target, "one", now);
    let issued = token_request(
        &router,
        directory,
        client,
        secret,
        "orders:read",
        Some(&proof),
    )
    .await;
    assert_eq!(issued.0, 200, "{}", issued.1);
    assert_eq!(issued.1["token_type"], "DPoP");
    assert_eq!(
        token_request(
            &router,
            directory,
            client,
            secret,
            "orders:read",
            Some(&proof)
        )
        .await
        .0,
        400
    );
    for (target, at) in [
        (target.as_str(), now - 120),
        ("https://wrong.example.test", now),
    ] {
        let proof = proof_fixture(&proof_key, target, "bad", at);
        assert_eq!(
            token_request(
                &router,
                directory,
                client,
                secret,
                "orders:read",
                Some(&proof)
            )
            .await
            .0,
            400
        );
    }
    sqlx::query("CREATE FUNCTION reject_protocol_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_protocol_audit BEFORE INSERT ON customer_protocol_audit FOR EACH ROW EXECUTE FUNCTION reject_protocol_audit()").execute(&pool).await.unwrap();
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_oauth_access_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    let retry = proof_fixture(&proof_key, &target, "retry", now);
    assert_eq!(
        token_request(
            &router,
            directory,
            client,
            secret,
            "orders:read",
            Some(&retry)
        )
        .await
        .0,
        503
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_oauth_access_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before, after);
    sqlx::query("DROP TRIGGER reject_protocol_audit ON customer_protocol_audit")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        token_request(
            &router,
            directory,
            client,
            secret,
            "orders:read",
            Some(&retry)
        )
        .await
        .0,
        200
    );
    sqlx::query("UPDATE customer_resource_servers SET enabled=false WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(resource).execute(&pool).await.unwrap();
    let proof = proof_fixture(&proof_key, &target, "disabled", now);
    assert_eq!(
        token_request(
            &router,
            directory,
            client,
            secret,
            "orders:read",
            Some(&proof)
        )
        .await
        .0,
        400
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Sends client-authenticated online token requests without printing credentials.
async fn inspect_request(
    router: &axum::Router,
    directory: Uuid,
    client: Uuid,
    secret: &str,
    token: &str,
    revoke: bool,
) -> (u16, serde_json::Value) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let operation = if revoke { "revoke" } else { "introspect" };
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", token)
        .finish();
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/directories/{directory}/oauth/{operation}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header(
            "authorization",
            format!("Basic {}", STANDARD.encode(format!("{client}:{secret}"))),
        )
        .body(axum::body::Body::from(body))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
    )
}

/// Sends explicit hosted UI proof and optional customer session; no ambient cookies are used.
async fn interaction_request(
    router: &axum::Router,
    path: &str,
    method: &str,
    handle: &str,
    session: Option<&str>,
    origin: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("origin", origin)
        .header("x-interaction-proof", handle)
        .header("content-type", "application/json");
    if let Some(session) = session {
        request = request.header("authorization", format!("Bearer {session}"));
    }
    let response = router
        .clone()
        .oneshot(
            request
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}
/// Authorization fixes the client, redirect, session and approved scope state before a one-use code.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn browser_interactions_bind_current_sessions_and_consume_once() {
    browser_protocol_journey(false, false, false, false).await;
}
/// Explicit organization bindings survive exchange and fail on current membership/lifecycle changes.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn organization_bound_protocol_preserves_membership_ceiling() {
    browser_protocol_journey(true, false, false, false).await;
}
/// Shared independent protocol journey exercises solo and explicitly organization-bound clients.
/// Proof-bound interactive grants rotate with the original key and protect UserInfo.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn interactive_dpop_code_refresh_and_userinfo() {
    browser_protocol_journey(false, true, false, false).await;
}
/// Persisted refresh ceilings reject new entitlements, name reuse and changed audiences.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn refresh_scope_identity_and_audience_ceilings() {
    browser_protocol_journey(false, false, true, false).await;
}
/// Proof-bound delegated invocation shares code/refresh/session validation.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn runtime_delegation_dpop_and_scope_ceiling() {
    browser_protocol_journey(false, true, true, false).await;
}
async fn browser_protocol_journey(
    organization_bound: bool,
    proof_bound: bool,
    resource_ceiling: bool,
    directory_admission: bool,
) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use identity_core_application::{
        ports::{
            envelope::EnvelopeContext,
            opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
            signing::Es256Signer,
        },
        session::token::SessionToken,
    };
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    let random = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &random,
    )
    .unwrap();
    let proof_key = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8.as_ref(),
        &random,
    )
    .unwrap();
    let proof = proof_bound.then_some(&proof_key);
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_capabilities(&fixture, true, true).await;
    let pool = probe.pool();
    let directory = Uuid::new_v4();
    let client = Uuid::new_v4();
    let user = Uuid::new_v4();
    let session = Uuid::new_v4();
    let key = Uuid::new_v4();
    let scope = IdentityScope::Application {
        directory_id: IdentityDirectoryId::from_uuid(directory),
    };
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Browser',$2,'active','closed')").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes) VALUES($1,$2,'RP','none',true,true,false,true,false,ARRAY['https://rp.example.test/callback'],'{}',ARRAY['openid','email'])").bind(directory).bind(client).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'User','active')").bind(directory).bind(user).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_user_identifiers(identity_directory_id,user_id,normalized_identifier,verified) VALUES($1,$2,'customer@example.test',true)").bind(directory).bind(user).execute(&pool).await.unwrap();
    let verifier = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[2; 32]).derive(
        TokenContext {
            scope,
            subject: IdentityId::from_uuid(user),
            purpose: TokenPurpose::Session,
        },
        &SessionToken::new("session-secret".into()).unwrap(),
    );
    let now = jiff::Timestamp::now().as_second();
    sqlx::query("INSERT INTO customer_user_sessions(identity_directory_id,id,user_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,$4,1,$5,$6)").bind(directory).bind(session).bind(user).bind(verifier.expose_bytes().as_slice()).bind(now-1).bind(now+3600).execute(&pool).await.unwrap();
    let bearer = format!("{session}.session-secret");
    if directory_admission {
        sqlx::query("UPDATE customer_clients SET admission='verified_directory_members' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).execute(&pool).await.unwrap();
    } else {
        sqlx::query("INSERT INTO customer_client_assignments(identity_directory_id,id,client_id,user_id) VALUES($1,$2,$3,$4)").bind(directory).bind(Uuid::new_v4()).bind(client).bind(user).execute(&pool).await.unwrap();
    }
    let resource = Uuid::new_v4();
    let resource_scope = Uuid::new_v4();
    let role = Uuid::new_v4();
    if resource_ceiling {
        sqlx::query("INSERT INTO customer_resource_servers(identity_directory_id,id,slug,name,audience) VALUES($1,$2,'orders','Orders','https://orders.example.test')").bind(directory).bind(resource).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name) VALUES($1,$2,$3,'read')").bind(directory).bind(resource_scope).bind(resource).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) VALUES($1,$2,$3)").bind(directory).bind(client).bind(resource_scope).execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO customer_roles(identity_directory_id,id,name) VALUES($1,$2,'Reader')",
        )
        .bind(directory)
        .bind(role)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO customer_role_scopes(identity_directory_id,role_id,scope_id) VALUES($1,$2,$3)").bind(directory).bind(role).bind(resource_scope).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_role_mappings(identity_directory_id,id,role_id,user_id) VALUES($1,$2,$3,$4)").bind(directory).bind(Uuid::new_v4()).bind(role).bind(user).execute(&pool).await.unwrap();
    }
    let signer = identity_core_adapters::signing::LocalEs256Signer::new(
        identity_core_adapters::envelope::LocalSecretEnvelope::new(&[5; 32]).unwrap(),
    );
    let key_id = IdentityId::from_uuid(key);
    let material = signer
        .provision(
            EnvelopeContext {
                token: TokenContext {
                    scope,
                    subject: key_id,
                    purpose: TokenPurpose::SigningKey,
                },
                record: key_id,
            },
            None,
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_signing_keys(identity_directory_id,id,backend,public_key,protected_material,status) VALUES($1,$2,'local_dev',$3,$4,'active')").bind(directory).bind(key).bind(material.public_key).bind(material.protected).execute(&pool).await.unwrap();
    let organization = Uuid::new_v4();
    if organization_bound {
        sqlx::query("INSERT INTO customer_organizations(identity_directory_id,id,name) VALUES($1,$2,'Bound organization')").bind(directory).bind(organization).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_organization_memberships(identity_directory_id,organization_id,user_id,role) VALUES($1,$2,$3,'owner')").bind(directory).bind(organization).bind(user).execute(&pool).await.unwrap();
        sqlx::query("UPDATE customer_clients SET require_organization=true WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).execute(&pool).await.unwrap();
    }
    let mut logout_hint = None;
    for approve in [true, false] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.to_string())
            .append_pair("redirect_uri", "https://rp.example.test/callback")
            .append_pair(
                "scope",
                if resource_ceiling {
                    "openid email orders:read"
                } else {
                    "openid email"
                },
            )
            .append_pair("state", "rp-state")
            .append_pair("nonce", "rp-nonce")
            .append_pair(
                "code_challenge",
                &B64.encode(Sha256::digest("V".repeat(43).as_bytes())),
            )
            .append_pair("code_challenge_method", "S256")
            .finish();
        let query = if organization_bound {
            format!("{query}&organization_id={organization}")
        } else {
            query
        };
        if organization_bound {
            let foreign_query =
                query.replace(&organization.to_string(), &Uuid::new_v4().to_string());
            let denied = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(format!(
                            "/directories/{directory}/oauth/authorize?{foreign_query}"
                        ))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(denied.status(), 400);
        }
        let request = axum::http::Request::builder()
            .uri(format!("/directories/{directory}/oauth/authorize?{query}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), 303);
        assert_eq!(response.headers()["referrer-policy"], "no-referrer");
        let location = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(
            location.origin().ascii_serialization(),
            "http://127.0.0.1:3000"
        );
        let handle = location
            .query_pairs()
            .find(|(key, _)| key == "interaction")
            .unwrap()
            .1
            .into_owned();
        let id = handle.split('.').next().unwrap();
        let path = format!("/v1/identity-directories/{directory}/interactions/{id}");
        assert_eq!(
            interaction_request(
                &router,
                &path,
                "GET",
                &handle,
                None,
                "https://evil.example.test",
                json!(null)
            )
            .await
            .0,
            403
        );
        assert_eq!(
            interaction_request(
                &router,
                &path,
                "GET",
                "wrong",
                None,
                "http://127.0.0.1:3000",
                json!(null)
            )
            .await
            .0,
            400
        );
        let view = interaction_request(
            &router,
            &path,
            "GET",
            &handle,
            None,
            "http://127.0.0.1:3000",
            json!(null),
        )
        .await;
        assert_eq!(view.0, 200);
        assert_eq!(view.1["authenticated"], false);
        assert_eq!(
            view.1["scopes"],
            if resource_ceiling {
                json!(["orders:read", "openid", "email"])
            } else {
                json!(["openid", "email"])
            }
        );
        assert!(view.1.get("session").is_none());
        assert_eq!(
            interaction_request(
                &router,
                &format!("{path}/consent"),
                "POST",
                &handle,
                Some(&bearer),
                "http://127.0.0.1:3000",
                json!({"approve":approve})
            )
            .await
            .0,
            400
        );
        assert_eq!(
            interaction_request(
                &router,
                &format!("{path}/authenticate"),
                "POST",
                &handle,
                Some(&bearer),
                "http://127.0.0.1:3000",
                json!(null)
            )
            .await
            .0,
            200
        );
        let consent = interaction_request(
            &router,
            &format!("{path}/consent"),
            "POST",
            &handle,
            Some(&bearer),
            "http://127.0.0.1:3000",
            json!({"approve":approve}),
        )
        .await;
        assert_eq!(consent.0, 200, "{}", consent.1);
        let target = url::Url::parse(consent.1["redirect_uri"].as_str().unwrap()).unwrap();
        assert_eq!(
            target.origin().ascii_serialization(),
            "https://rp.example.test"
        );
        assert!(
            target
                .query_pairs()
                .any(|(k, v)| k == "state" && v == "rp-state")
        );
        assert!(
            target
                .query_pairs()
                .any(|(k, _)| k == if approve { "code" } else { "error" })
        );
        if approve {
            let code = target
                .query_pairs()
                .find(|(k, _)| k == "code")
                .unwrap()
                .1
                .into_owned();
            let client_text = client.to_string();
            let verifier = "V".repeat(43);
            let wrong = "W".repeat(43);
            let mut fields = vec![
                ("grant_type", "authorization_code"),
                ("client_id", client_text.as_str()),
                ("code", code.as_str()),
                ("redirect_uri", "https://rp.example.test/callback"),
                ("code_verifier", wrong.as_str()),
            ];
            assert_eq!(
                proof_protocol_request(&router, directory, &fields, proof)
                    .await
                    .0,
                400
            );
            fields[4].1 = &verifier;
            sqlx::query("DELETE FROM customer_client_assignments WHERE identity_directory_id=$1 AND client_id=$2 AND user_id=$3").bind(directory).bind(client).bind(user).execute(&pool).await.unwrap();
            if directory_admission {
                sqlx::query("UPDATE customer_clients SET admission='assigned_only' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).execute(&pool).await.unwrap();
            }
            assert_eq!(
                proof_protocol_request(&router, directory, &fields, proof)
                    .await
                    .0,
                400
            );
            if directory_admission {
                sqlx::query("UPDATE customer_clients SET admission='verified_directory_members' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).execute(&pool).await.unwrap();
            } else {
                sqlx::query("INSERT INTO customer_client_assignments(identity_directory_id,id,client_id,user_id) VALUES($1,$2,$3,$4)").bind(directory).bind(Uuid::new_v4()).bind(client).bind(user).execute(&pool).await.unwrap();
            }
            sqlx::query("UPDATE customer_clients SET require_dpop=true WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).bind(proof_bound).execute(&pool).await.unwrap();
            assert_eq!(
                public_protocol_request(&router, directory, &fields).await.0,
                400
            );
            sqlx::query("UPDATE customer_clients SET require_dpop=$3 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).bind(proof_bound).execute(&pool).await.unwrap();
            sqlx::query("CREATE FUNCTION reject_code_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='code.exchanged' THEN RAISE EXCEPTION 'fixture'; END IF; RETURN NEW; END $$").execute(&pool).await.unwrap();
            sqlx::query("CREATE TRIGGER reject_code_audit BEFORE INSERT ON customer_protocol_audit FOR EACH ROW EXECUTE FUNCTION reject_code_audit()").execute(&pool).await.unwrap();
            assert_eq!(
                proof_protocol_request(&router, directory, &fields, proof)
                    .await
                    .0,
                503
            );
            let consumed:bool=sqlx::query_scalar("SELECT consumed FROM customer_oauth_codes WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(Uuid::parse_str(code.split('.').next().unwrap()).unwrap()).fetch_one(&pool).await.unwrap();
            assert!(!consumed);
            sqlx::query("DROP TRIGGER reject_code_audit ON customer_protocol_audit")
                .execute(&pool)
                .await
                .unwrap();
            if organization_bound {
                sqlx::query("UPDATE customer_organization_memberships SET active=false WHERE identity_directory_id=$1 AND organization_id=$2 AND user_id=$3").bind(directory).bind(organization).bind(user).execute(&pool).await.unwrap();
                assert_eq!(
                    proof_protocol_request(&router, directory, &fields, proof)
                        .await
                        .0,
                    400
                );
                sqlx::query("UPDATE customer_organization_memberships SET active=true WHERE identity_directory_id=$1 AND organization_id=$2 AND user_id=$3").bind(directory).bind(organization).bind(user).execute(&pool).await.unwrap();
            }
            let exchanged = proof_protocol_request(&router, directory, &fields, proof).await;
            assert_eq!(exchanged.0, 200, "{}", exchanged.1);
            assert!(exchanged.1["refresh_token"].as_str().is_some());
            let id_token = exchanged.1["id_token"].as_str().unwrap();
            assert_runtime_token_denied(&pool, directory, id_token).await;
            logout_hint = Some(id_token.to_owned());
            let parts: Vec<_> = id_token.split('.').collect();
            let claims: serde_json::Value =
                serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap();
            assert_eq!(claims["aud"], client_text);
            assert_eq!(claims["sub"], user.to_string());
            assert_eq!(claims["nonce"], "rp-nonce");
            if organization_bound {
                assert_eq!(claims["organization_id"], organization.to_string());
            } else {
                assert!(claims.get("organization_id").is_none());
            }
            assert_eq!(claims["email"], "customer@example.test");
            assert_eq!(claims["email_verified"], true);
            assert!(claims.get("name").is_none());
            let public:Vec<u8>=sqlx::query_scalar("SELECT public_key FROM customer_signing_keys WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(key).fetch_one(&pool).await.unwrap();
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_FIXED,
                &public,
            )
            .verify(
                format!("{}.{}", parts[0], parts[1]).as_bytes(),
                &B64.decode(parts[2]).unwrap(),
            )
            .unwrap();
            if resource_ceiling {
                runtime_authentication_journey(
                    &pool,
                    directory,
                    client,
                    user,
                    resource_scope,
                    exchanged.1["access_token"].as_str().unwrap(),
                    proof,
                )
                .await;
                // Preview is an independent HTTP consumer of the same current resolver used above.
                let initial = business_request(
                    &router,
                    "POST",
                    "/v1/admin/auth/login",
                    None,
                    json!({"identifier":"owner@example.test","password":" correct café "}),
                )
                .await;
                assert_eq!(business_request(&router,"POST","/v1/admin/me/password",initial.1["access_token"].as_str(),json!({"current_password":" correct café ","new_password":"preview owner password"})).await.0,200);
                let administrator = business_request(
                    &router,
                    "POST",
                    "/v1/admin/auth/login",
                    None,
                    json!({"identifier":"owner@example.test","password":"preview owner password"}),
                )
                .await;
                let preview=business_request(&router,"GET",&format!("/v1/admin/identity-directories/{directory}/users/{user}/effective-authority?client_id={client}"),administrator.1["access_token"].as_str(),json!(null)).await;
                assert_eq!(preview.0, 200);
                assert_eq!(preview.1["assigned"], true);
                let permitted: Vec<_> = preview.1["scopes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|scope| scope["permitted"] == true)
                    .map(|scope| scope["name"].as_str().unwrap())
                    .collect();
                assert_eq!(permitted, vec!["orders:read"]);
                assert!(
                    exchanged.1["scope"]
                        .as_str()
                        .unwrap()
                        .split_ascii_whitespace()
                        .any(|scope| scope == permitted[0])
                );
            }
            let access = exchanged.1["access_token"].as_str().unwrap();
            let info = if let Some(key) = proof {
                let resource_proof = userinfo_proof(key, directory, access, "resource-one");
                let result = dpop_userinfo(&router, directory, access, &resource_proof).await;
                assert_eq!(
                    dpop_userinfo(&router, directory, access, &resource_proof)
                        .await
                        .0,
                    401
                );
                let wrong = userinfo_proof(key, directory, "wrong access token", "wrong-ath");
                assert_eq!(
                    dpop_userinfo(&router, directory, access, &wrong).await.0,
                    401
                );
                result
            } else {
                business_request(
                    &router,
                    "GET",
                    &format!("/directories/{directory}/oidc/userinfo"),
                    Some(access),
                    json!(null),
                )
                .await
            };
            assert_eq!(info.0, 200, "{}", info.1);
            assert_eq!(info.1["sub"], user.to_string());
            assert_eq!(info.1["email"], "customer@example.test");
            assert!(info.1.get("name").is_none());
            let refresh = exchanged.1["refresh_token"].as_str().unwrap();
            if resource_ceiling {
                let original = [
                    ("grant_type", "refresh_token"),
                    ("client_id", client_text.as_str()),
                    ("refresh_token", refresh),
                ];
                // A resource's current audience must match its consent-time identity.
                sqlx::query("UPDATE customer_resource_servers SET audience='https://changed.example.test' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(resource).execute(&pool).await.unwrap();
                assert_eq!(
                    public_protocol_request(&router, directory, &original)
                        .await
                        .0,
                    400
                );
                sqlx::query("UPDATE customer_resource_servers SET audience='https://orders.example.test' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(resource).execute(&pool).await.unwrap();
                // A new role entitlement cannot expand a previously approved family.
                let new_scope = Uuid::new_v4();
                let new_role = Uuid::new_v4();
                sqlx::query("INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name) VALUES($1,$2,$3,'write')").bind(directory).bind(new_scope).bind(resource).execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) VALUES($1,$2,$3)").bind(directory).bind(client).bind(new_scope).execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO customer_roles(identity_directory_id,id,name) VALUES($1,$2,'Writer')").bind(directory).bind(new_role).execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO customer_role_scopes(identity_directory_id,role_id,scope_id) VALUES($1,$2,$3)").bind(directory).bind(new_role).bind(new_scope).execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO customer_role_mappings(identity_directory_id,id,role_id,user_id) VALUES($1,$2,$3,$4)").bind(directory).bind(Uuid::new_v4()).bind(new_role).bind(user).execute(&pool).await.unwrap();
                let mut expanded = original.to_vec();
                expanded.push(("scope", "openid orders:read orders:write"));
                assert_eq!(
                    public_protocol_request(&router, directory, &expanded)
                        .await
                        .0,
                    400
                );
                // Retiring an old identity and reusing its name never transfers approval.
                sqlx::query("UPDATE customer_resource_scopes SET enabled=false,retired=true WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(resource_scope).execute(&pool).await.unwrap();
                let replacement = Uuid::new_v4();
                sqlx::query("INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name) VALUES($1,$2,$3,'read')").bind(directory).bind(replacement).bind(resource).execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) VALUES($1,$2,$3)").bind(directory).bind(client).bind(replacement).execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO customer_role_scopes(identity_directory_id,role_id,scope_id) VALUES($1,$2,$3)").bind(directory).bind(role).bind(replacement).execute(&pool).await.unwrap();
                assert_eq!(
                    public_protocol_request(&router, directory, &original)
                        .await
                        .0,
                    400
                );
                // The subsequent explicit openid-only refresh may legitimately drop the dead resource.
            }
            let mut refresh_fields = vec![
                ("grant_type", "refresh_token"),
                ("client_id", client_text.as_str()),
                ("refresh_token", refresh),
                ("scope", "openid profile"),
            ];
            assert_eq!(
                proof_protocol_request(&router, directory, &refresh_fields, proof)
                    .await
                    .0,
                400
            );
            refresh_fields[3].1 = "openid";
            if organization_bound {
                sqlx::query("UPDATE customer_organizations SET enabled=false WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(organization).execute(&pool).await.unwrap();
                assert_eq!(
                    proof_protocol_request(&router, directory, &refresh_fields, proof)
                        .await
                        .0,
                    400
                );
                assert_eq!(
                    business_request(
                        &router,
                        "GET",
                        &format!("/directories/{directory}/oidc/userinfo"),
                        Some(access),
                        json!(null)
                    )
                    .await
                    .0,
                    401
                );
                sqlx::query("UPDATE customer_organizations SET enabled=true WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(organization).execute(&pool).await.unwrap();
                sqlx::query("UPDATE customer_organization_memberships SET revision=revision+1 WHERE identity_directory_id=$1 AND organization_id=$2 AND user_id=$3").bind(directory).bind(organization).bind(user).execute(&pool).await.unwrap();
                assert_eq!(
                    proof_protocol_request(&router, directory, &refresh_fields, proof)
                        .await
                        .0,
                    400
                );
                // Fixture restoration allows the remainder of the independent replay journey.
                sqlx::query("UPDATE customer_organization_memberships SET revision=revision-1 WHERE identity_directory_id=$1 AND organization_id=$2 AND user_id=$3").bind(directory).bind(organization).bind(user).execute(&pool).await.unwrap();
            }
            if proof_bound {
                assert_eq!(
                    public_protocol_request(&router, directory, &refresh_fields)
                        .await
                        .0,
                    400
                );
                let other_pkcs = ring::signature::EcdsaKeyPair::generate_pkcs8(
                    &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    &random,
                )
                .unwrap();
                let other = ring::signature::EcdsaKeyPair::from_pkcs8(
                    &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    other_pkcs.as_ref(),
                    &random,
                )
                .unwrap();
                assert_eq!(
                    proof_protocol_request(&router, directory, &refresh_fields, Some(&other))
                        .await
                        .0,
                    400
                );
            }
            if directory_admission {
                // Current verification and account/client eligibility invalidate
                // already-issued access without waiting for token expiry.
                for (deny, restore) in [
                    (
                        "UPDATE customer_user_identifiers SET verified=false WHERE identity_directory_id=$1",
                        "UPDATE customer_user_identifiers SET verified=true WHERE identity_directory_id=$1",
                    ),
                    (
                        "UPDATE customer_clients SET enabled=false WHERE identity_directory_id=$1",
                        "UPDATE customer_clients SET enabled=true WHERE identity_directory_id=$1",
                    ),
                ] {
                    sqlx::query(deny)
                        .bind(directory)
                        .execute(&pool)
                        .await
                        .unwrap();
                    assert_eq!(
                        business_request(
                            &router,
                            "GET",
                            &format!("/directories/{directory}/oidc/userinfo"),
                            Some(access),
                            json!(null)
                        )
                        .await
                        .0,
                        401
                    );
                    sqlx::query(restore)
                        .bind(directory)
                        .execute(&pool)
                        .await
                        .unwrap();
                }
            }
            if directory_admission {
                sqlx::query("UPDATE customer_clients SET admission='assigned_only' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).execute(&pool).await.unwrap();
                assert_eq!(
                    proof_protocol_request(&router, directory, &refresh_fields, proof)
                        .await
                        .0,
                    400
                );
                assert_eq!(
                    business_request(
                        &router,
                        "GET",
                        &format!("/directories/{directory}/oidc/userinfo"),
                        Some(access),
                        json!(null)
                    )
                    .await
                    .0,
                    401
                );
                sqlx::query("UPDATE customer_clients SET admission='verified_directory_members' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).execute(&pool).await.unwrap();
            }
            let rotated = proof_protocol_request(&router, directory, &refresh_fields, proof).await;
            assert_eq!(rotated.0, 200, "{}", rotated.1);
            assert_eq!(rotated.1["scope"], "openid");
            use customer_identity_application::maintenance::Cleanup;
            customer_identity_adapters::identity_store::PgIdentityStore::new(
                pool.clone(),
                &[1; 32],
                &[2; 32],
            )
            .cleanup()
            .await
            .unwrap();
            let retained:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_oauth_refresh_tokens WHERE identity_directory_id=$1 AND id=$2 AND consumed)").bind(directory).bind(Uuid::parse_str(refresh.split('.').next().unwrap()).unwrap()).fetch_one(&pool).await.unwrap();
            assert!(retained);
            let next = rotated.1["refresh_token"].as_str().unwrap();
            assert_ne!(next, refresh);
            refresh_fields[2].1 = next;
            refresh_fields[3].1 = "openid email";
            assert_eq!(
                proof_protocol_request(&router, directory, &refresh_fields, proof)
                    .await
                    .0,
                400
            );
            refresh_fields[3].1 = "openid";
            let (left, right) = tokio::join!(
                proof_protocol_request(&router, directory, &refresh_fields, proof),
                proof_protocol_request(&router, directory, &refresh_fields, proof)
            );
            let mut statuses = [left.0, right.0];
            statuses.sort();
            assert_eq!(statuses, [200, 400]);
            let winner = if left.0 == 200 { left } else { right };
            let descendant = winner.1["refresh_token"].as_str().unwrap();
            refresh_fields[2].1 = descendant;
            assert_eq!(
                proof_protocol_request(&router, directory, &refresh_fields, proof)
                    .await
                    .0,
                400
            );
            refresh_fields[2].1 = refresh;
            refresh_fields[3].1 = "openid";
            assert_eq!(
                proof_protocol_request(&router, directory, &refresh_fields, proof)
                    .await
                    .0,
                400
            );
            refresh_fields[2].1 = next;
            assert_eq!(
                proof_protocol_request(&router, directory, &refresh_fields, proof)
                    .await
                    .0,
                400
            );
            assert_eq!(
                business_request(
                    &router,
                    "GET",
                    &format!("/directories/{directory}/oidc/userinfo"),
                    Some(access),
                    json!(null)
                )
                .await
                .0,
                401
            );
            assert_eq!(
                proof_protocol_request(&router, directory, &fields, proof)
                    .await
                    .0,
                400
            );
            let active:i64=sqlx::query_scalar("SELECT count(*) FROM customer_oauth_grants WHERE identity_directory_id=$1 AND NOT revoked").bind(directory).fetch_one(&pool).await.unwrap();
            assert_eq!(active, 0);
        }
        assert_eq!(
            interaction_request(
                &router,
                &format!("{path}/consent"),
                "POST",
                &handle,
                Some(&bearer),
                "http://127.0.0.1:3000",
                json!({"approve":approve})
            )
            .await
            .0,
            400
        );
    }
    let discovery = business_request(
        &router,
        "GET",
        &format!("/directories/{directory}/.well-known/openid-configuration"),
        None,
        json!(null),
    )
    .await;
    assert_eq!(discovery.0, 200);
    assert_eq!(discovery.1["response_types_supported"], json!(["code"]));
    assert_eq!(
        discovery.1["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    let hint = logout_hint.unwrap();
    let fields = [
        ("id_token_hint", hint.as_str()),
        ("post_logout_redirect_uri", "https://evil.example.test"),
    ];
    assert_eq!(
        public_form_request(&router, directory, "oidc/logout", &fields)
            .await
            .0,
        400
    );
    let valid: bool = sqlx::query_scalar(
        "SELECT NOT revoked FROM customer_user_sessions WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(directory)
    .bind(session)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(valid);
    sqlx::query("UPDATE customer_clients SET post_logout_redirect_uris=ARRAY['https://rp.example.test/logout'] WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).execute(&pool).await.unwrap();
    let fields = [
        ("id_token_hint", hint.as_str()),
        ("post_logout_redirect_uri", "https://rp.example.test/logout"),
        ("state", "after-logout"),
    ];
    let logout = public_form_request(&router, directory, "oidc/logout", &fields).await;
    assert_eq!(logout.0, 200, "{}", logout.1);
    assert_eq!(
        logout.1["redirect_uri"],
        "https://rp.example.test/logout?state=after-logout"
    );
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked FROM customer_user_sessions WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(directory)
    .bind(session)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(revoked);
    assert_eq!(
        public_form_request(&router, directory, "oidc/logout", &fields)
            .await
            .0,
        200
    );
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_oauth_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(codes, 1);
    probe.close().await;
    fixture.cleanup().await;
}

/// Sends a public-client token request with explicit form fields.
async fn public_form_request(
    router: &axum::Router,
    directory: Uuid,
    endpoint: &str,
    fields: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish();
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/directories/{directory}/{endpoint}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(body))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Public token endpoint fixture wrapper.
async fn public_protocol_request(
    router: &axum::Router,
    directory: Uuid,
    fields: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    public_form_request(router, directory, "oauth/token", fields).await
}

/// Seeds an eligible customer/session fixture without exercising already-covered password hashing.
async fn seed_customer_session(
    pool: &PgPool,
    directory: Uuid,
    user: Uuid,
    identifier: &str,
) -> String {
    use identity_core_application::{
        ports::opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
        session::token::SessionToken,
    };
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
    sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,'User','active')").bind(directory).bind(user).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO customer_user_identifiers(identity_directory_id,user_id,normalized_identifier,verified) VALUES($1,$2,$3,true)").bind(directory).bind(user).bind(identifier).execute(pool).await.unwrap();
    let id = Uuid::new_v4();
    let secret = "customer-fixture-session";
    let scope = IdentityScope::Application {
        directory_id: IdentityDirectoryId::from_uuid(directory),
    };
    let verifier = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[2; 32]).derive(
        TokenContext {
            scope,
            subject: IdentityId::from_uuid(user),
            purpose: TokenPurpose::Session,
        },
        &SessionToken::new(secret.into()).unwrap(),
    );
    let now = jiff::Timestamp::now().as_second();
    sqlx::query("INSERT INTO customer_user_sessions(identity_directory_id,id,user_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,$4,1,$5,$6)").bind(directory).bind(id).bind(user).bind(verifier.expose_bytes().as_slice()).bind(now-1).bind(now+3600).execute(pool).await.unwrap();
    format!("{id}.{secret}")
}
/// Solo accounts, organization roles and ownership are independent of directory identity.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn organizations_are_scoped_and_preserve_the_last_owner() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let pool = probe.pool();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    for dir in [a, b] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Organizations',$2,'active','closed')").bind(dir).bind(format!("https://identity.example.test/directories/{dir}")).execute(&pool).await.unwrap();
    }
    let owner = Uuid::new_v4();
    let member = Uuid::new_v4();
    let admin = Uuid::new_v4();
    let owner_token = seed_customer_session(&pool, a, owner, "owner@example.test").await;
    let member_token = seed_customer_session(&pool, a, member, "member@example.test").await;
    let admin_token = seed_customer_session(&pool, a, admin, "admin@example.test").await;
    let foreign_token = seed_customer_session(&pool, b, owner, "owner@example.test").await;
    let base = format!("/v1/identity-directories/{a}/organizations");
    let solo = business_request(&router, "GET", &base, Some(&owner_token), json!(null)).await;
    assert_eq!(solo.0, 200);
    assert_eq!(solo.1["items"], json!([]));
    assert_eq!(
        business_request(
            &router,
            "POST",
            &base,
            Some(&owner_token),
            json!({"name":"Example"})
        )
        .await
        .0,
        403
    );
    sqlx::query("UPDATE identity_directories SET allow_organization_creation=true WHERE id=$1")
        .bind(a)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &base,
            Some(&owner_token),
            json!({"name":"Example","owner_id":member})
        )
        .await
        .0,
        403
    );
    let created = business_request(
        &router,
        "POST",
        &base,
        Some(&owner_token),
        json!({"name":"Example"}),
    )
    .await;
    assert_eq!(created.0, 200, "{}", created.1);
    let id = Uuid::parse_str(created.1["id"].as_str().unwrap()).unwrap();
    let path = format!("{base}/{id}");
    assert_eq!(
        business_request(&router, "GET", &path, Some(&member_token), json!(null))
            .await
            .0,
        404
    );
    assert_eq!(
        business_request(&router, "GET", &path, Some(&foreign_token), json!(null))
            .await
            .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{b}/organizations/{id}"),
            Some(&foreign_token),
            json!(null)
        )
        .await
        .0,
        404
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &format!("{path}/members/{owner}"),
            Some(&owner_token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        403
    );
    for (user, role) in [(member, "member"), (admin, "admin")] {
        sqlx::query("INSERT INTO customer_organization_memberships(identity_directory_id,organization_id,user_id,role) VALUES($1,$2,$3,$4)").bind(a).bind(id).bind(user).bind(role).execute(&pool).await.unwrap();
    }
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &format!("{path}/members/{member}"),
            Some(&member_token),
            json!({"expected_revision":1,"role":"admin"})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &format!("{path}/members/{admin}"),
            Some(&admin_token),
            json!({"expected_revision":1,"role":"owner"})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &format!("{path}/members/{owner}"),
            Some(&admin_token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        403
    );
    let transfer = format!("{path}/transfer-ownership");
    let (left, right) = tokio::join!(
        business_request(
            &router,
            "POST",
            &transfer,
            Some(&owner_token),
            json!({"expected_revision":1,"new_owner_id":member})
        ),
        business_request(
            &router,
            "POST",
            &transfer,
            Some(&owner_token),
            json!({"expected_revision":1,"new_owner_id":admin})
        )
    );
    assert_eq!([left.0, right.0].iter().filter(|s| **s == 200).count(), 1);
    assert!(
        [left.0, right.0]
            .iter()
            .all(|s| [200, 403, 409].contains(s))
    );
    let new_token = if left.0 == 200 {
        &member_token
    } else {
        &admin_token
    };
    let owners:i64=sqlx::query_scalar("SELECT count(*) FROM customer_organization_memberships WHERE identity_directory_id=$1 AND organization_id=$2 AND role='owner' AND active").bind(a).bind(id).fetch_one(&pool).await.unwrap();
    assert_eq!(owners, 1);
    sqlx::query("CREATE FUNCTION reject_organization_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='organization.updated' THEN RAISE EXCEPTION 'fixture'; END IF; RETURN NEW; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_organization_audit BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION reject_organization_audit()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &path,
            Some(new_token),
            json!({"expected_revision":2,"name":"Changed"})
        )
        .await
        .0,
        503
    );
    let current = business_request(&router, "GET", &path, Some(new_token), json!(null)).await;
    assert_eq!(current.1["name"], "Example");
    assert_eq!(current.1["revision"], 2);
    sqlx::query("DROP TRIGGER reject_organization_audit ON customer_identity_audit")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/disable"),
            Some(new_token),
            json!({"expected_revision":2})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{path}/enable"),
            Some(new_token),
            json!({"expected_revision":3})
        )
        .await
        .0,
        200
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Organization links are delivered, recipient-bound, revision-bound and single use.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn organization_invitations_require_current_recipient_and_inviter() {
    use customer_identity_adapters::{
        delivery_store::PgDeliveryQueue,
        identity_store::PgIdentityStore,
        mail::{EncryptedMailDelivery, LocalMailCapture},
    };
    use customer_identity_application::delivery::{DeliveryPurpose, DeliveryWorker};
    use identity_core_adapters::envelope::LocalSecretEnvelope;
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_configured(&fixture, true).await;
    let pool = probe.pool();
    let capture = LocalMailCapture::default();
    let worker = DeliveryWorker::new(
        PgDeliveryQueue::new(PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32])),
        EncryptedMailDelivery::new(LocalSecretEnvelope::new(&[4; 32]).unwrap(), capture.clone()),
    );
    let directory = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,allow_organization_creation) VALUES($1,'Invites',$2,'active','closed',true)").bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
    let owner = Uuid::new_v4();
    let recipient = Uuid::new_v4();
    let stranger = Uuid::new_v4();
    let owner_token = seed_customer_session(&pool, directory, owner, "owner@example.test").await;
    let recipient_token =
        seed_customer_session(&pool, directory, recipient, "recipient@example.test").await;
    let stranger_token =
        seed_customer_session(&pool, directory, stranger, "stranger@example.test").await;
    let base = format!("/v1/identity-directories/{directory}/organizations");
    let created = business_request(
        &router,
        "POST",
        &base,
        Some(&owner_token),
        json!({"name":"Team"}),
    )
    .await;
    assert_eq!(created.0, 200, "{}", created.1);
    let org = created.1["id"].as_str().unwrap();
    let invites = format!("{base}/{org}/invitations");
    assert_eq!(
        business_request(
            &router,
            "POST",
            &invites,
            Some(&owner_token),
            json!({"identifier":"recipient@example.test","role":"owner"})
        )
        .await
        .0,
        403
    );
    let invited = business_request(
        &router,
        "POST",
        &invites,
        Some(&owner_token),
        json!({"identifier":"RECIPIENT@example.test","role":"admin"}),
    )
    .await;
    assert_eq!(invited.0, 200, "{}", invited.1);
    assert!(invited.1.get("token").is_none());
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let old = capture.take().unwrap().pop().unwrap();
    assert_eq!(old.purpose, DeliveryPurpose::OrganizationInvitation);
    let resend = format!("{invites}/{}/resend", invited.1["id"].as_str().unwrap());
    assert_eq!(
        business_request(
            &router,
            "POST",
            &resend,
            Some(&owner_token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &resend,
            Some(&owner_token),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let new = capture.take().unwrap().pop().unwrap();
    let accept = format!("{base}/invitations/accept");
    assert_eq!(
        business_request(
            &router,
            "POST",
            &accept,
            Some(&recipient_token),
            json!({"token":old.token.expose_secret()})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &accept,
            Some(&stranger_token),
            json!({"token":new.token.expose_secret()})
        )
        .await
        .0,
        403
    );
    sqlx::query("CREATE FUNCTION reject_org_accept_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture audit unavailable'; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_org_accept_audit BEFORE INSERT ON customer_identity_audit FOR EACH ROW EXECUTE FUNCTION reject_org_accept_audit()").execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &accept,
            Some(&recipient_token),
            json!({"token":new.token.expose_secret()})
        )
        .await
        .0,
        503
    );
    let consumed:bool=sqlx::query_scalar("SELECT consumed FROM customer_organization_invitations WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(Uuid::parse_str(invited.1["id"].as_str().unwrap()).unwrap()).fetch_one(&pool).await.unwrap();
    assert!(!consumed);
    sqlx::query("DROP TRIGGER reject_org_accept_audit ON customer_identity_audit")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE customer_organization_invitations SET expires_at_seconds=1 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(Uuid::parse_str(invited.1["id"].as_str().unwrap()).unwrap()).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &accept,
            Some(&recipient_token),
            json!({"token":new.token.expose_secret()})
        )
        .await
        .0,
        401
    );
    // Restore fixture expiry to exercise successful consumption of the unchanged proof.
    sqlx::query("UPDATE customer_organization_invitations SET expires_at_seconds=$3 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(Uuid::parse_str(invited.1["id"].as_str().unwrap()).unwrap()).bind(jiff::Timestamp::now().as_second()+3600).execute(&pool).await.unwrap();
    let accepted = business_request(
        &router,
        "POST",
        &accept,
        Some(&recipient_token),
        json!({"token":new.token.expose_secret()}),
    )
    .await;
    assert_eq!(accepted.0, 200, "{}", accepted.1);
    assert_eq!(accepted.1["role"], "admin");
    assert_eq!(
        business_request(
            &router,
            "POST",
            &accept,
            Some(&recipient_token),
            json!({"token":new.token.expose_secret()})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &invites,
            Some(&recipient_token),
            json!({"identifier":"stranger@example.test","role":"admin"})
        )
        .await
        .0,
        403
    );
    let pending = business_request(
        &router,
        "POST",
        &invites,
        Some(&recipient_token),
        json!({"identifier":"stranger@example.test","role":"member"}),
    )
    .await;
    assert_eq!(pending.0, 200);
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let proof = capture.take().unwrap().pop().unwrap();
    sqlx::query("UPDATE customer_organization_memberships SET active=false WHERE identity_directory_id=$1 AND user_id=$2").bind(directory).bind(recipient).execute(&pool).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &accept,
            Some(&stranger_token),
            json!({"token":proof.token.expose_secret()})
        )
        .await
        .0,
        403
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Administrator delegation, recovery and last-owner safety remain in the management plane.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn administrator_invitations_grants_recovery_and_final_owner() {
    use customer_identity_adapters::{
        delivery_store::PgDeliveryQueue,
        identity_store::PgIdentityStore,
        mail::{EncryptedMailDelivery, LocalMailCapture},
    };
    use customer_identity_application::delivery::{DeliveryPurpose, DeliveryWorker};
    use identity_core_adapters::envelope::LocalSecretEnvelope;
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_configured(&fixture, true).await;
    let pool = probe.pool();
    let capture = LocalMailCapture::default();
    let worker = DeliveryWorker::new(
        PgDeliveryQueue::new(PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32])),
        EncryptedMailDelivery::new(LocalSecretEnvelope::new(&[4; 32]).unwrap(), capture.clone()),
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"new owner password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"new owner password"}),
    )
    .await;
    assert_eq!(login.0, 200, "post-rotation login: {}", login.1);
    let owner_token = login.1["access_token"].as_str().unwrap();
    let owner: Uuid = sqlx::query_scalar(
        "SELECT id FROM customer_administrators WHERE normalized_identifier='owner@example.test'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let owner_revision: i64 =
        sqlx::query_scalar("SELECT revision FROM customer_administrators WHERE id=$1")
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("/v1/admin/administrators/{owner}/suspend"),
            Some(owner_token),
            json!({"expected_revision":owner_revision})
        )
        .await
        .0,
        409
    );
    let invited = business_request(
        &router,
        "POST",
        "/v1/admin/administrators/invitations",
        Some(owner_token),
        json!({"identifier":"delegate@example.test","display_name":"Delegate"}),
    )
    .await;
    assert_eq!(invited.0, 200, "{}", invited.1);
    let delegate = Uuid::parse_str(invited.1["administrator_id"].as_str().unwrap()).unwrap();
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let proof = capture.take().unwrap().pop().unwrap();
    assert_eq!(proof.purpose, DeliveryPurpose::AdministratorInvitation);
    let accept = json!({"token":proof.token.expose_secret(),"password":"delegate secure password"});
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/invitations/accept",
            None,
            accept.clone()
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/invitations/accept",
            None,
            accept
        )
        .await
        .0,
        401
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"delegate@example.test","password":"delegate secure password"}),
    )
    .await;
    assert_eq!(login.0, 200);
    let delegate_token = login.1["access_token"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "GET",
            "/v1/admin/administrators",
            Some(delegate_token),
            json!(null)
        )
        .await
        .0,
        403
    );
    let dir = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(owner_token),
        json!({"name":"Delegated"}),
    )
    .await;
    let directory = Uuid::parse_str(dir.1["id"].as_str().unwrap()).unwrap();
    let grant = Uuid::new_v4();
    let grant_path = format!("/v1/admin/administrators/{delegate}/grants/{grant}");
    assert_eq!(business_request(&router,"PUT",&grant_path,Some(owner_token),json!({"expected_revision":0,"identity_directory_id":directory,"deployment_owner":false,"permissions":["directory.read"]})).await.0,200);
    assert_eq!(business_request(&router,"PUT",&grant_path,Some(delegate_token),json!({"expected_revision":1,"identity_directory_id":directory,"deployment_owner":false,"permissions":["directory.read","users.write"]})).await.0,403);
    let owner_grant = Uuid::new_v4();
    let owner_path = format!("/v1/admin/administrators/{delegate}/grants/{owner_grant}");
    assert_eq!(
        business_request(
            &router,
            "PUT",
            &owner_path,
            Some(delegate_token),
            json!({"expected_revision":0,"deployment_owner":true,"permissions":[]})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "PUT",
            &owner_path,
            Some(owner_token),
            json!({"expected_revision":0,"deployment_owner":true,"permissions":[]})
        )
        .await
        .0,
        200
    );
    let recovery = business_request(
        &router,
        "POST",
        "/v1/admin/auth/recovery",
        None,
        json!({"identifier":"delegate@example.test"}),
    )
    .await;
    assert_eq!(
        recovery,
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/recovery",
            None,
            json!({"identifier":"unknown@example.test"})
        )
        .await
    );
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let recovery_proof = capture.take().unwrap().pop().unwrap();
    assert_eq!(
        recovery_proof.purpose,
        DeliveryPurpose::AdministratorRecovery
    );
    assert_eq!(business_request(&router,"POST","/v1/admin/auth/recovery/complete",None,json!({"token":proof.token.expose_secret(),"new_password":"replacement secure password"})).await.0,401);
    sqlx::query("CREATE FUNCTION reject_admin_recovery() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='administrator.recovered' THEN RAISE EXCEPTION 'fixture'; END IF; RETURN NEW; END $$").execute(&pool).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_admin_recovery BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION reject_admin_recovery()").execute(&pool).await.unwrap();
    assert_eq!(business_request(&router,"POST","/v1/admin/auth/recovery/complete",None,json!({"token":recovery_proof.token.expose_secret(),"new_password":"replacement secure password"})).await.0,503);
    assert_eq!(
        business_request(
            &router,
            "GET",
            "/v1/admin/me",
            Some(delegate_token),
            json!(null)
        )
        .await
        .0,
        200
    );
    sqlx::query("DROP TRIGGER reject_admin_recovery ON customer_administration_audit")
        .execute(&pool)
        .await
        .unwrap();

    let completed=business_request(&router,"POST","/v1/admin/auth/recovery/complete",None,json!({"token":recovery_proof.token.expose_secret(),"new_password":"replacement secure password"})).await;
    assert_eq!(completed.0, 200, "{}", completed.1);
    assert_eq!(
        business_request(
            &router,
            "GET",
            "/v1/admin/me",
            Some(delegate_token),
            json!(null)
        )
        .await
        .0,
        401
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"delegate@example.test","password":"replacement secure password"}),
    )
    .await;
    assert_eq!(login.0, 200);
    let delegate_token = login.1["access_token"].as_str().unwrap();
    let rev: i64 = sqlx::query_scalar("SELECT revision FROM customer_administrators WHERE id=$1")
        .bind(delegate)
        .fetch_one(&pool)
        .await
        .unwrap();
    let first = format!("/v1/admin/administrators/{owner}/suspend");
    let second = format!("/v1/admin/administrators/{delegate}/suspend");
    let (a, b) = tokio::join!(
        business_request(
            &router,
            "POST",
            &first,
            Some(owner_token),
            json!({"expected_revision":owner_revision})
        ),
        business_request(
            &router,
            "POST",
            &second,
            Some(delegate_token),
            json!({"expected_revision":rev})
        )
    );
    assert!(
        (a.0 == 200 && b.0 == 409) || (a.0 == 409 && b.0 == 200),
        "{a:?} {b:?}"
    );
    let owners:i64=sqlx::query_scalar("SELECT count(*) FROM customer_administrators a JOIN customer_administrator_grants g ON g.administrator_id=a.id WHERE a.status='active' AND g.deployment_owner").fetch_one(&pool).await.unwrap();
    assert_eq!(owners, 1);
    let suspended: String = sqlx::query_scalar(
        "SELECT normalized_identifier FROM customer_administrators WHERE status='suspended'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let recovery_hash: String = sqlx::query_scalar(
        "SELECT password_hash FROM customer_administrator_credentials WHERE administrator_id=$1",
    )
    .bind(delegate)
    .fetch_one(&pool)
    .await
    .unwrap();
    let values = |key: &str| match key {
        "CUSTOMER_OPERATOR_RECOVERY_CONFIRM" => Some("restore-deployment-owner".to_string()),
        "CUSTOMER_OPERATOR_RECOVERY_IDENTIFIER" => Some(suspended.clone()),
        "CUSTOMER_OPERATOR_RECOVERY_PASSWORD_VERIFIER" => Some(recovery_hash.clone()),
        _ => None,
    };
    let config =
        customer_identity_adapters::operator_recovery::RecoveryConfig::parse(&values).unwrap();
    let store = PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]);
    customer_identity_adapters::operator_recovery::execute(config, &store)
        .await
        .unwrap();
    let recovered:(String,bool)=sqlx::query_as("SELECT status,must_rotate_credential FROM customer_administrators WHERE normalized_identifier=$1").bind(suspended).fetch_one(&pool).await.unwrap();
    assert_eq!(recovered, ("active".into(), true));
    let audit:i64=sqlx::query_scalar("SELECT count(*) FROM customer_administration_audit WHERE actor_kind='operator' AND action='operator.owner_recovered'").fetch_one(&pool).await.unwrap();
    assert_eq!(audit, 1);

    probe.close().await;
    fixture.cleanup().await;
}

mod support;
/// Requests a native external flow while preserving HttpOnly cookie metadata for assertions.
async fn external_request(
    router: &axum::Router,
    method: &str,
    path: &str,
    session: Option<&str>,
    cookie: Option<&str>,
    body: serde_json::Value,
) -> (u16, serde_json::Value, Option<String>) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(
            "127.0.0.1:4242".parse::<std::net::SocketAddr>().unwrap(),
        ));
    if let Some(value) = session {
        request = request.header("authorization", format!("Bearer {value}"));
    }
    if let Some(value) = cookie {
        request = request.header("cookie", value);
    }
    let response = router
        .clone()
        .oneshot(
            request
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let cookie = response
        .headers()
        .get("set-cookie")
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap(), cookie)
}
/// Starts a browser-bound provider flow and returns the callback plus its independent cookie.
async fn provider_callback(
    router: &axum::Router,
    provider: &support::provider::ProviderFixture,
    path: &str,
    session: Option<&str>,
) -> (String, String) {
    let start = external_request(router, "POST", path, session, None, serde_json::json!({})).await;
    assert_eq!(start.0, 200, "{}", start.1);
    let cookie = start.2.unwrap();
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax") && cookie.contains("Secure")
    );
    let callback = provider
        .authorize(start.1["authorization_url"].as_str().unwrap())
        .await;
    let path = format!("{}?{}", callback.path(), callback.query().unwrap());
    (path, cookie.split(';').next().unwrap().to_owned())
}
/// Real controlled OIDC verifies PKCE/signatures, isolation, no email merging and revocable evidence.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn external_only_login_linking_and_method_revocation() {
    use serde_json::json;
    let upstream = support::provider::ProviderFixture::start().await;
    let fixture = Fixture::new().await;
    let (probe, router) =
        business_router_provider(&fixture, true, true, Some(&upstream.origin)).await;
    let pool = probe.pool();
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login.1["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"new owner password"})
        )
        .await
        .0,
        200
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"new owner password"}),
    )
    .await;
    let admin = login.1["access_token"].as_str().unwrap();
    let created = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(admin),
        json!({"name":"External"}),
    )
    .await;
    let dir = created.1["id"].as_str().unwrap();
    let directory = Uuid::parse_str(dir).unwrap();
    assert_eq!(
        business_request(
            &router,
            "PUT",
            &format!("/v1/admin/identity-directories/{dir}/settings"),
            Some(admin),
            json!({"expected_revision":1,"signup_policy":"open","allow_organization_creation":true})
        )
        .await
        .0,
        200
    );
    let providers = format!("/v1/admin/identity-directories/{dir}/identity-providers");
    assert_eq!(business_request(&router,"POST",&providers,Some(admin),json!({"name":"Unsafe","kind":"oidc","issuer":"http://169.254.169.254","client_id":"fixture-client"})).await.0,400);
    let created=business_request(&router,"POST",&providers,Some(admin),json!({"name":"Fixture","kind":"oidc","issuer":upstream.origin,"client_id":"fixture-client"})).await;
    assert_eq!(created.0, 200, "{}", created.1);
    let id = created.1["id"].as_str().unwrap();
    let provider_path = format!("{providers}/{id}");
    let secret = business_request(
        &router,
        "POST",
        &format!("{provider_path}/secret"),
        Some(admin),
        json!({"expected_revision":1,"secret":"fixture-provider-secret"}),
    )
    .await;
    assert_eq!(secret.0, 200);
    assert!(!secret.1.to_string().contains("fixture-provider-secret"));
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &provider_path,
            Some(admin),
            json!({"expected_revision":2,"name":"Fixture","enabled":true})
        )
        .await
        .0,
        200
    );
    let start = format!("/v1/identity-directories/{dir}/auth/external/{id}/start");
    let (callback, cookie) = provider_callback(&router, &upstream, &start, None).await;
    assert_eq!(
        external_request(&router, "GET", &callback, None, None, json!(null))
            .await
            .0,
        401
    );
    let logged =
        external_request(&router, "GET", &callback, None, Some(&cookie), json!(null)).await;
    assert_eq!(logged.0, 200, "{}", logged.1);
    let session = logged.1["access_token"].as_str().unwrap();
    assert!(!logged.1.to_string().contains("upstream-access-secret"));
    assert_eq!(
        external_request(&router, "GET", &callback, None, Some(&cookie), json!(null))
            .await
            .0,
        401
    );
    let profile = business_request(
        &router,
        "GET",
        &format!("/v1/identity-directories/{dir}/me"),
        Some(session),
        json!(null),
    )
    .await;
    assert_eq!(profile.0, 200, "{}", profile.1);
    let credentials: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM customer_user_credentials WHERE identity_directory_id=$1",
    )
    .bind(directory)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(credentials, 0);
    // First-passkey enrollment needs an action-bound fresh upstream proof;
    // ordinary recent external sessions cannot silently authorize it.
    {
        use customer_identity_adapters::{
            challenge_store::PgChallengeStore, custody::Custody, identity_store::PgIdentityStore,
            passkey_enrollment::PgPasskeyExternalEnrollment,
            passkey_registration::PgPasskeyRegistration, provider_network::ProviderNetwork,
            provider_store::PgFederationStore,
        };
        use customer_identity_application::{
            federation::{ExternalCallback, ExternalIdentity},
            passkey::{CustomerPasskeyExternalEnrollment, CustomerPasskeyRegistration},
        };
        use identity_core_adapters::{
            envelope::LocalSecretEnvelope, passkey::WebauthnPasskeys,
            password::Argon2PasswordVerifier, signing::LocalEs256Signer,
        };
        use identity_core_application::authentication::input::AttemptSource;
        use std::sync::Arc;
        sqlx::query("UPDATE identity_directories SET passkeys_allowed=true WHERE id=$1")
            .bind(directory)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO customer_passkey_rp(singleton,rp_id,allowed_origins,proof_key_binding) VALUES(true,'id.example.test','[\"https://id.example.test\"]',decode(repeat('11',32),'hex'))").execute(&pool).await.unwrap();
        let identities = PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]);
        let passwords = Arc::new(
            Argon2PasswordVerifier::new(Default::default())
                .await
                .unwrap(),
        );
        let challenges = PgChallengeStore::new(
            identities.clone(),
            &[3; 32],
            LocalSecretEnvelope::new(&[4; 32]).unwrap(),
            passwords.clone(),
        );
        let custody = Arc::new(Custody::Local {
            signer: Box::new(LocalEs256Signer::new(
                LocalSecretEnvelope::new(&[5; 32]).unwrap(),
            )),
            envelope: Box::new(LocalSecretEnvelope::new(&[5; 32]).unwrap()),
        });
        let federation = PgFederationStore::new(
            identities,
            custody,
            ProviderNetwork::local_fixture(upstream.origin.clone()).unwrap(),
            "https://identity.example.test".into(),
            Some("http://127.0.0.1:3000".into()),
            passwords,
        );
        let directory_id =
            identity_core_domain::identity::IdentityDirectoryId::from_uuid(directory);
        let provider_id =
            identity_core_domain::identity::IdentityId::from_uuid(Uuid::parse_str(id).unwrap());
        let actor =
            identity_core_application::session::token::SessionToken::new(session.into()).unwrap();
        let browser = identity_core_application::session::token::SessionToken::new(
            "external-enrollment-browser".into(),
        )
        .unwrap();
        let source = AttemptSource::new("external-enrollment-fixture".into()).unwrap();
        let enroll = PgPasskeyExternalEnrollment {
            challenges: &challenges,
            federation: &federation,
            directory: directory_id,
            session: &actor,
            browser: &browser,
            source: &source,
            configuration_revision: 1,
        };
        let verifier = WebauthnPasskeys::new(
            "id.example.test",
            &["https://id.example.test".into()],
            false,
        )
        .unwrap();
        let deployment = sqlx::query_scalar("SELECT deployment_id FROM customer_installation")
            .fetch_one(&pool)
            .await
            .unwrap();
        for (age, subject, success) in [
            (None, "upstream-subject", false),
            (Some(600), "upstream-subject", false),
            (Some(0), "foreign-subject", false),
            (Some(0), "upstream-subject", true),
        ] {
            upstream.auth_age(age);
            upstream.subject(subject);
            let pending = enroll.start(provider_id).await.unwrap();
            let params: std::collections::HashMap<_, _> =
                url::Url::parse(&pending.redirect.authorization_url)
                    .unwrap()
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
            assert_eq!(params["max_age"], "0");
            assert_eq!(params["prompt"], "login");
            let register = PgPasskeyRegistration {
                challenges: &challenges,
                directory: directory_id,
                grant: &pending.grant.token,
                browser: &browser,
                source: &source,
                verifier: &verifier,
                deployment,
                configuration_revision: 1,
            };
            assert!(
                register
                    .begin(
                        customer_identity_domain::passkey::PasskeyName::new(
                            "External first passkey".into()
                        )
                        .unwrap()
                    )
                    .await
                    .is_err()
            );
            let callback = upstream
                .authorize(&pending.redirect.authorization_url)
                .await;
            let params: std::collections::HashMap<_, _> = callback
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let input = || ExternalCallback {
                directory: directory_id,
                provider: provider_id,
                state: &params["state"],
                browser_proof: &pending.redirect.browser_proof,
                code: &params["code"],
            };
            let result = federation.complete_external(input()).await;
            assert_eq!(result.is_ok(), success);
            if success {
                assert!(result.unwrap().session.is_none());
                register
                    .begin(
                        customer_identity_domain::passkey::PasskeyName::new(
                            "External first passkey".into(),
                        )
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                assert!(federation.complete_external(input()).await.is_err());
            }
        }
        upstream.subject("upstream-subject");
        upstream.auth_age(Some(0));
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM customer_user_credentials WHERE identity_directory_id=$1"
            )
            .bind(directory)
            .fetch_one(&pool)
            .await
            .unwrap(),
            0
        );
        // No enrollment confirmation occurred; existing external access survives.
        assert_eq!(
            business_request(
                &router,
                "GET",
                &format!("/v1/identity-directories/{dir}/me"),
                Some(session),
                json!(null)
            )
            .await
            .0,
            200
        );
    }
    let organization = business_request(
        &router,
        "POST",
        &format!("/v1/identity-directories/{dir}/organizations"),
        Some(session),
        json!({"name":"External founders"}),
    )
    .await;
    assert_eq!(organization.0, 200, "{}", organization.1);
    let links = format!("/v1/identity-directories/{dir}/me/linked-identities");
    let linked = business_request(&router, "GET", &links, Some(session), json!(null)).await;
    assert_eq!(linked.0, 200);
    let link = linked.1["items"][0]["id"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &format!("{links}/{link}"),
            Some(session),
            json!({"expected_revision":1})
        )
        .await
        .0,
        409
    );
    upstream.subject("other-subject-same-email");
    let (callback, cookie) = provider_callback(&router, &upstream, &start, None).await;
    assert_eq!(
        external_request(&router, "GET", &callback, None, Some(&cookie), json!(null))
            .await
            .0,
        401
    );
    upstream.subject("upstream-subject");
    upstream.bad_nonce(true);
    let (callback, cookie) = provider_callback(&router, &upstream, &start, None).await;
    assert_eq!(
        external_request(&router, "GET", &callback, None, Some(&cookie), json!(null))
            .await
            .0,
        401
    );
    upstream.bad_nonce(false);
    // Explicit linking proves both the current local session and a distinct upstream subject.
    upstream.subject("linked-second-subject");
    let (callback, cookie) = provider_callback(
        &router,
        &upstream,
        &format!("{links}/{id}/start"),
        Some(session),
    )
    .await;
    let linked_result =
        external_request(&router, "GET", &callback, None, Some(&cookie), json!(null)).await;
    assert_eq!(linked_result.0, 200, "{}", linked_result.1);
    assert!(linked_result.1["access_token"].is_null());
    // The externally authenticated customer completes organization-bound OAuth without a password.
    let keys = format!("/v1/admin/identity-directories/{dir}/signing-keys");
    let key = business_request(&router, "POST", &keys, Some(admin), json!({})).await;
    assert_eq!(key.0, 200);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{keys}/{}/activate", key.1["id"].as_str().unwrap()),
            Some(admin),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    let client = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,require_organization,redirect_uris,post_logout_redirect_uris,oidc_scopes) VALUES($1,$2,'External RP','client_secret_basic',true,true,false,true,false,true,ARRAY['https://rp.example.test/callback'],'{}',ARRAY['openid','email'])").bind(directory).bind(client).execute(&pool).await.unwrap();
    use identity_core_application::{
        ports::opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
        session::token::SessionToken,
    };
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
    let secret = "external-rp-secret";
    let verifier = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[2; 32]).derive(
        TokenContext {
            scope: IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(directory),
            },
            subject: IdentityId::from_uuid(client),
            purpose: TokenPurpose::ClientSecret,
        },
        &SessionToken::new(secret.into()).unwrap(),
    );
    sqlx::query(
        "UPDATE customer_clients SET secret_verifier=$3 WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(directory)
    .bind(client)
    .bind(verifier.expose_bytes().as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let user:Uuid=sqlx::query_scalar("SELECT user_id FROM customer_user_identifiers WHERE identity_directory_id=$1 AND normalized_identifier='external@example.test'").bind(directory).fetch_one(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_client_assignments(identity_directory_id,id,client_id,user_id) VALUES($1,$2,$3,$4)").bind(directory).bind(Uuid::new_v4()).bind(client).bind(user).execute(&pool).await.unwrap();
    let org = Uuid::parse_str(organization.1["id"].as_str().unwrap()).unwrap();
    let code = authorize_customer(&router, directory, client, session, org).await;
    let verifier = "V".repeat(43);
    let exchanged = confidential_form(
        &router,
        directory,
        client,
        secret,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "https://rp.example.test/callback"),
            ("code_verifier", &verifier),
        ],
    )
    .await;
    assert_eq!(exchanged.0, 200, "{}", exchanged.1);
    let access = exchanged.1["access_token"].as_str().unwrap();
    let refresh = exchanged.1["refresh_token"].as_str().unwrap();
    assert_eq!(
        inspect_request(&router, directory, client, secret, access, false)
            .await
            .1["active"],
        true
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/directories/{dir}/oidc/userinfo"),
            Some(access),
            json!(null)
        )
        .await
        .0,
        200
    );
    let rotated = confidential_form(
        &router,
        directory,
        client,
        secret,
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(rotated.0, 200, "{}", rotated.1);
    let refresh = rotated.1["refresh_token"].as_str().unwrap();
    let pending_code = authorize_customer(&router, directory, client, session, org).await;
    // Provider revision changes invalidate even an otherwise valid local session immediately.
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &provider_path,
            Some(admin),
            json!({"expected_revision":3,"name":"Fixture","enabled":false})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        inspect_request(&router, directory, client, secret, access, false)
            .await
            .1,
        json!({"active":false})
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/directories/{dir}/oidc/userinfo"),
            Some(access),
            json!(null)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        confidential_form(
            &router,
            directory,
            client,
            secret,
            &[("grant_type", "refresh_token"), ("refresh_token", refresh)]
        )
        .await
        .0,
        400
    );
    assert_eq!(
        confidential_form(
            &router,
            directory,
            client,
            secret,
            &[
                ("grant_type", "authorization_code"),
                ("code", &pending_code),
                ("redirect_uri", "https://rp.example.test/callback"),
                ("code_verifier", &verifier)
            ]
        )
        .await
        .0,
        400
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{dir}/me/session"),
            Some(session),
            json!(null)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{dir}/organizations"),
            Some(session),
            json!(null)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &provider_path,
            Some(admin),
            json!({"expected_revision":4,"name":"Fixture","enabled":true})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{dir}/me"),
            Some(session),
            json!(null)
        )
        .await
        .0,
        401
    );
    let (callback, cookie) = provider_callback(&router, &upstream, &start, None).await;
    let login = external_request(&router, "GET", &callback, None, Some(&cookie), json!(null)).await;
    assert_eq!(login.0, 200);
    let session = login.1["access_token"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("/v1/identity-directories/{dir}/me/password/enroll"),
            Some(session),
            json!({"password":"new external password"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{dir}/me"),
            Some(session),
            json!(null)
        )
        .await
        .0,
        401
    );
    let password = business_request(
        &router,
        "POST",
        &format!("/v1/identity-directories/{dir}/auth/login"),
        None,
        json!({"identifier":"external@example.test","password":"new external password"}),
    )
    .await;
    assert_eq!(password.0, 200);
    let bearer = password.1["access_token"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &format!("{links}/{link}"),
            Some(bearer),
            json!({"expected_revision":1})
        )
        .await
        .0,
        200
    );
    let audit = business_request(
        &router,
        "GET",
        &format!("/v1/admin/identity-directories/{dir}/audit-events"),
        Some(admin),
        json!(null),
    )
    .await;
    assert_eq!(audit.0, 200, "{}", audit.1);
    assert!(
        audit.1["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["plane"] == "federation")
    );
    assert!(
        !audit.1.to_string().contains("fixture-provider-secret")
            && !audit.1.to_string().contains("upstream-access-secret")
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/admin/identity-directories/{dir}/audit-events"),
            Some(bearer),
            json!(null)
        )
        .await
        .0,
        401
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Confidential RP token requests for independent external-session protocol checks.
async fn confidential_form(
    router: &axum::Router,
    directory: Uuid,
    client: Uuid,
    secret: &str,
    fields: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    use base64::Engine;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut body = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        body.append_pair(k, v);
    }
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/directories/{directory}/oauth/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header(
            "authorization",
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{client}:{secret}"))
            ),
        )
        .body(axum::body::Body::from(body.finish()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}
/// Obtains a real code through the hosted-UI API while retaining server-side interaction proof.
async fn authorize_customer(
    router: &axum::Router,
    directory: Uuid,
    client: Uuid,
    session: &str,
    organization: Uuid,
) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client.to_string())
        .append_pair("redirect_uri", "https://rp.example.test/callback")
        .append_pair("scope", "openid email")
        .append_pair("organization_id", &organization.to_string())
        .append_pair("nonce", "external-rp-nonce")
        .append_pair(
            "code_challenge",
            &B64.encode(Sha256::digest("V".repeat(43).as_bytes())),
        )
        .append_pair("code_challenge_method", "S256")
        .finish();
    let response = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/directories/{directory}/oauth/authorize?{query}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 303);
    let location = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let handle = location
        .query_pairs()
        .find(|(k, _)| k == "interaction")
        .unwrap()
        .1
        .into_owned();
    let id = handle.split('.').next().unwrap();
    let path = format!("/v1/identity-directories/{directory}/interactions/{id}");
    assert_eq!(
        interaction_request(
            router,
            &format!("{path}/authenticate"),
            "POST",
            &handle,
            Some(session),
            "http://127.0.0.1:3000",
            serde_json::json!({})
        )
        .await
        .0,
        200
    );
    let consent = interaction_request(
        router,
        &format!("{path}/consent"),
        "POST",
        &handle,
        Some(session),
        "http://127.0.0.1:3000",
        serde_json::json!({"approve":true}),
    )
    .await;
    assert_eq!(consent.0, 200, "{}", consent.1);
    url::Url::parse(consent.1["redirect_uri"].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned()
}

/// Cleanup makes bounded progress and readiness reflects the required worker lifecycle.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn cleanup_bounds_retention_and_worker_readiness() {
    use customer_identity_adapters::{cleanup::CleanupRuntime, identity_store::PgIdentityStore};
    use customer_identity_application::{ReadinessProbe, maintenance::Cleanup};
    let fixture = Fixture::new().await;
    let (probe, _) = business_router(&fixture).await;
    let pool = probe.pool();
    let dir = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Cleanup',$2,'active','closed')").bind(dir).bind(format!("https://identity.example.test/directories/{dir}")).execute(&pool).await.unwrap();
    for i in 0..250i64 {
        let mut digest = vec![0u8; 32];
        digest[..8].copy_from_slice(&i.to_be_bytes());
        sqlx::query("INSERT INTO customer_dpop_replays(identity_directory_id,proof_digest,expires_at_seconds) VALUES($1,$2,1)").bind(dir).bind(digest).execute(&pool).await.unwrap();
    }
    // Attempt windows use epoch minutes; maintenance must not reset live limits.
    sqlx::query("INSERT INTO customer_authentication_attempts(bucket,window_start,attempts) VALUES($1,floor(extract(epoch FROM clock_timestamp())/60)::bigint,10),($2,1,10)")
        .bind(vec![255u8; 32]).bind(vec![254u8; 32]).execute(&pool).await.unwrap();
    let store = PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]);
    store.cleanup().await.unwrap();
    let attempts: Vec<(Vec<u8>, i32)> =
        sqlx::query_as("SELECT bucket,attempts FROM customer_authentication_attempts")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(attempts, vec![(vec![255u8; 32], 10)]);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_dpop_replays")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 150);
    let worker = CleanupRuntime::start(store);
    let readiness = worker.readiness(probe.clone());
    for _ in 0..100 {
        if readiness.check().await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(readiness.check().await.is_ok());
    worker.shutdown().await;
    assert!(readiness.check().await.is_err());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_dpop_replays")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 50);
    probe.close().await;
    fixture.cleanup().await;
}

/// Public protocol request with a fresh independently signed proof when selected.
async fn proof_protocol_request(
    router: &axum::Router,
    directory: Uuid,
    fields: &[(&str, &str)],
    key: Option<&ring::signature::EcdsaKeyPair>,
) -> (u16, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let Some(key) = key else {
        return public_protocol_request(router, directory, fields).await;
    };
    let proof = proof_fixture(
        key,
        &format!("https://identity.example.test/directories/{directory}/oauth/token"),
        &Uuid::new_v4().to_string(),
        jiff::Timestamp::now().as_second(),
    );
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish();
    let response = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/directories/{directory}/oauth/token"))
                .header("content-type", "application/x-www-form-urlencoded")
                .header("dpop", proof)
                .body(axum::body::Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    (
        status,
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap(),
    )
}
/// Independent resource proof includes the access-token hash and GET method.
fn userinfo_proof(
    key: &ring::signature::EcdsaKeyPair,
    directory: Uuid,
    access: &str,
    jti: &str,
) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use sha2::{Digest, Sha256};
    let original = proof_fixture(key, "unused", jti, jiff::Timestamp::now().as_second());
    let header = original.split('.').next().unwrap();
    let claims=B64.encode(serde_json::json!({"jti":jti,"iat":jiff::Timestamp::now().as_second(),"htm":"GET","htu":format!("https://identity.example.test/directories/{directory}/oidc/userinfo"),"ath":B64.encode(Sha256::digest(access.as_bytes()))}).to_string());
    let message = format!("{header}.{claims}");
    let signature = key
        .sign(&ring::rand::SystemRandom::new(), message.as_bytes())
        .unwrap();
    format!("{message}.{}", B64.encode(signature.as_ref()))
}
/// Resource request using the required DPoP authorization scheme.
async fn dpop_userinfo(
    router: &axum::Router,
    directory: Uuid,
    access: &str,
    proof: &str,
) -> (u16, serde_json::Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let response = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/directories/{directory}/oidc/userinfo"))
                .header("authorization", format!("DPoP {access}"))
                .header("dpop", proof)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    (
        status,
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap(),
    )
}

/// UI read models expose only current own authority and never bypass forced rotation.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn ui_presentation_rotation_and_directory_isolation() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router(&fixture).await;
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    let token = login["access_token"].as_str().unwrap();
    let (status, view) = business_request(
        &router,
        "GET",
        "/v1/admin/me/authorization",
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        view,
        json!({"must_rotate_credential":true,"deployment_owner":false,"grants":[]})
    );
    assert_eq!(
        business_request(&router, "GET", "/v1/admin/me", Some(token), json!(null))
            .await
            .0,
        403
    );
    assert_eq!(business_request(&router,"POST","/v1/admin/me/password",Some(token),json!({"current_password":" correct café ","new_password":"presentation fixture password"})).await.0,200);
    assert_eq!(
        business_request(
            &router,
            "GET",
            "/v1/admin/me/authorization",
            Some(token),
            json!(null)
        )
        .await
        .0,
        401
    );
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"presentation fixture password"}),
    )
    .await;
    let token = login["access_token"].as_str().unwrap();
    let (_, view) = business_request(
        &router,
        "GET",
        "/v1/admin/me/authorization",
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(view["deployment_owner"], true);
    let (_, directory) = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"Public methods"}),
    )
    .await;
    let id = directory["id"].as_str().unwrap();
    let (status, options) = business_request(
        &router,
        "GET",
        &format!("/v1/identity-directories/{id}/auth/options"),
        None,
        json!(null),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        options,
        json!({"name":"Public methods","signup_policy":"closed","allow_organization_creation":false,"passwords_allowed":true,"passkeys_allowed":false,"passkey_required":false,"providers":[]})
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("/v1/identity-directories/{id}/me/security"),
            Some(token),
            json!(null)
        )
        .await
        .0,
        401
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Use real administrator authentication and lifecycle policy in race fixtures.
async fn delete_fixture_connector(router: &axum::Router, directory: Uuid, connector: Uuid) {
    use serde_json::json;
    let (_, login) = business_request(
        router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            router,
            "POST",
            "/v1/admin/me/password",
            login["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"fixture lifecycle password"})
        )
        .await
        .0,
        200
    );
    let (_, login) = business_request(
        router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"fixture lifecycle password"}),
    )
    .await;
    let token = login["access_token"].as_str().unwrap();
    let path = format!("/v1/admin/identity-directories/{directory}/connectors/{connector}");
    let (status, preview) = business_request(
        router,
        "GET",
        &format!("{path}/deletion-preview"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(status, 200);
    let (status, deleted) = business_request(
        router,
        "DELETE",
        &path,
        Some(token),
        json!({"expected_revision":preview["revision"],"snapshot":preview["snapshot"]}),
    )
    .await;
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["retired"], true);
}

/// Scoped vault fences survive replica races; uncertainty and disconnect never replay secrets.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn vault_refresh_fencing_disconnect_and_owner_isolation() {
    use customer_identity_adapters::{identity_store::PgIdentityStore, vault_store::PgVaultStore};
    use identity_core_adapters::{
        envelope::LocalSecretEnvelope,
        vault_envelope::{ConnectionSecretKind, VaultEnvelope},
    };
    use identity_core_application::vault::*;
    use identity_core_domain::{
        delegation::{ConnectionId, DelegationContext},
        identity::*,
    };
    let fixture = Fixture::new().await;
    let (probe, lifecycle_router) = business_router(&fixture).await;
    let pool = probe.pool();
    let directory = Uuid::new_v4();
    let user = Uuid::new_v4();
    let connector = Uuid::new_v4();
    let connection = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,allow_agent_delegation) VALUES($1,'Vault',$2,'active','closed',true)").bind(directory).bind(format!("https://test.invalid/{directory}")).execute(&pool).await.unwrap();
    let owner_token =
        seed_customer_session(&pool, directory, user, "vault-owner@example.test").await;
    let scope = IdentityScope::Application {
        directory_id: IdentityDirectoryId::from_uuid(directory),
    };
    let envelope = LocalSecretEnvelope::new(&[19; 32]).unwrap();
    let secret = VaultEnvelope::new(envelope)
        .seal(
            VaultContext {
                owner: DelegationContext {
                    product: Uuid::from_u128(0x617574683336302d637573746f6d6572),
                    deployment: Uuid::from_u128(20),
                    owner: IdentityRef::new(IdentityId::from_uuid(connector), scope),
                },
                connection: ConnectionId::from_uuid(connector),
                generation: 1,
            },
            ConnectionSecretKind::Connector,
            b"connector-secret-canary",
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,secret_ciphertext,enabled) VALUES($1,$2,'Calendar','google_calendar','client',$3,true)").bind(directory).bind(connector).bind(secret).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,status) VALUES($1,$2,$3,$4,'subject',ARRAY['calendar.freebusy'],'ready')").bind(directory).bind(connection).bind(user).bind(connector).execute(&pool).await.unwrap();
    use customer_identity_application::connection::Connections;
    use identity_core_application::session::token::SessionToken;
    let identity_store = PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]);
    let owner_session = SessionToken::new(owner_token).unwrap();
    let own = identity_store
        .connections(
            IdentityDirectoryId::from_uuid(directory),
            &owner_session,
            None,
            25,
        )
        .await
        .unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(*own[0].id.as_uuid(), connection);
    assert_eq!(own[0].scopes, vec!["calendar.freebusy".to_owned()]);
    let other_token =
        seed_customer_session(&pool, directory, Uuid::new_v4(), "vault-other@example.test").await;
    let other_session = SessionToken::new(other_token).unwrap();
    assert!(
        identity_store
            .connections(
                IdentityDirectoryId::from_uuid(directory),
                &other_session,
                None,
                25
            )
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        identity_store
            .connection(
                IdentityDirectoryId::from_uuid(directory),
                &other_session,
                IdentityId::from_uuid(connection)
            )
            .await,
        Err(customer_identity_application::administration::AdministrationError::NotFound)
    ));
    let context = VaultContext {
        owner: DelegationContext {
            product: Uuid::from_u128(0x617574683336302d637573746f6d6572),
            deployment: Uuid::from_u128(20),
            owner: IdentityRef::new(IdentityId::from_uuid(user), scope),
        },
        connection: ConnectionId::from_uuid(connection),
        generation: 1,
    };
    let vault = VaultEnvelope::new(LocalSecretEnvelope::new(&[19; 32]).unwrap());
    let access = vault
        .seal(context, ConnectionSecretKind::Access, b"access-canary")
        .await
        .unwrap();
    let refresh = vault
        .seal(context, ConnectionSecretKind::Refresh, b"refresh-canary")
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_connection_credentials(identity_directory_id,connection_id,user_id,generation,access_ciphertext,refresh_ciphertext,expires_at_seconds,state) VALUES($1,$2,$3,1,$4,$5,1,'ready')").bind(directory).bind(connection).bind(user).bind(access).bind(refresh).execute(&pool).await.unwrap();
    let make_store = || {
        PgVaultStore::new(
            PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]),
            LocalSecretEnvelope::new(&[19; 32]).unwrap(),
            context.owner.product,
            context.owner.deployment,
        )
    };
    let a = make_store();
    let b = make_store();
    let (first, second) = tokio::join!(a.claim_refresh(context), b.claim_refresh(context));
    let fence = match (first.unwrap(), second.unwrap()) {
        (RefreshClaim::Claimed(f, r), RefreshClaim::Status(RefreshStatus::Busy))
        | (RefreshClaim::Status(RefreshStatus::Busy), RefreshClaim::Claimed(f, r)) => {
            assert_eq!(r.refresh_token.expose(), "refresh-canary");
            f
        }
        _ => panic!("one worker must own refresh"),
    };
    let mut foreign = context;
    foreign.owner.product = Uuid::from_u128(99);
    assert!(a.claim_refresh(foreign).await.is_err());
    let foreign_owner = Uuid::new_v4();
    assert!(sqlx::query("UPDATE customer_connection_credentials SET user_id=$3 WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).bind(foreign_owner).execute(&pool).await.is_err());
    use customer_identity_application::maintenance::Cleanup;
    sqlx::query("UPDATE customer_connection_credentials SET refresh_started_at=clock_timestamp()-interval '2 minutes' WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).execute(&pool).await.unwrap();
    identity_store.cleanup().await.unwrap();
    let state:String=sqlx::query_scalar("SELECT state FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(state, "outcome_unknown");
    delete_fixture_connector(&lifecycle_router, directory, connector).await;
    a.disconnect(context).await.unwrap();
    a.disconnect(context).await.unwrap();
    let retained:i64=sqlx::query_scalar("SELECT count(*) FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(retained, 0);

    assert!(
        b.finish_refresh(
            fence,
            RefreshResult::Credentials(RefreshedCredentials {
                scopes: None,
                access_token: ProviderSecret::new("late".into()).unwrap(),
                refresh_token: Some(ProviderSecret::new("late-refresh-canary".into()).unwrap()),
                expires_in: 3600
            })
        )
        .await
        .is_err()
    );
    assert!(matches!(
        a.claim_refresh(context).await.unwrap(),
        RefreshClaim::Status(RefreshStatus::Disconnected)
    ));
    let job:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connection_revocations WHERE identity_directory_id=$1 AND connection_id=$2)").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert!(job);
    let cipher:Vec<u8>=sqlx::query_scalar("SELECT credential_ciphertext FROM customer_connection_revocations WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(
        vault
            .open(context, ConnectionSecretKind::Refresh, &cipher)
            .await
            .unwrap(),
        b"late-refresh-canary"
    );
    struct Revoker(bool);
    impl ConnectionProvider for Revoker {
        async fn connect(
            &self,
            _: ConnectExchange,
        ) -> Result<ConnectedCredentials, identity_core_application::ports::error::DependencyError>
        {
            panic!("revocation never connects")
        }
        async fn revoke(
            &self,
            token: &ProviderSecret,
        ) -> Result<(), identity_core_application::ports::error::DependencyError> {
            assert_eq!(token.expose(), "late-refresh-canary");
            if self.0 {
                Ok(())
            } else {
                Err(identity_core_application::ports::error::DependencyError::Unavailable)
            }
        }
    }
    // Age only this disposable fixture's retry timestamp without waiting a minute.
    async fn age(pool: &PgPool, directory: Uuid, connection: Uuid) {
        sqlx::query("ALTER TABLE customer_connection_revocations DISABLE TRIGGER customer_connection_revocations_timestamps").execute(pool).await.unwrap();
        sqlx::query("UPDATE customer_connection_revocations SET updated_at=now()-interval '2 minutes' WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).execute(pool).await.unwrap();
        sqlx::query("ALTER TABLE customer_connection_revocations ENABLE TRIGGER customer_connection_revocations_timestamps").execute(pool).await.unwrap();
    }
    age(&pool, directory, connection).await;
    let envelope = LocalSecretEnvelope::new(&[19; 32]).unwrap();
    assert!(
        customer_identity_adapters::connection_revocation::revoke_one(
            &pool,
            &envelope,
            &Revoker(false),
            context.owner.deployment
        )
        .await
        .is_err()
    );
    assert!(
        !customer_identity_adapters::connection_revocation::revoke_one(
            &pool,
            &envelope,
            &Revoker(true),
            context.owner.deployment
        )
        .await
        .unwrap()
    );
    age(&pool, directory, connection).await;
    assert!(
        customer_identity_adapters::connection_revocation::revoke_one(
            &pool,
            &envelope,
            &Revoker(true),
            context.owner.deployment
        )
        .await
        .unwrap()
    );
    let status:(String,String)=sqlx::query_as("SELECT status,upstream_revocation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(status, ("disconnected".into(), "confirmed".into()));
    let remaining:i64=sqlx::query_scalar("SELECT count(*) FROM customer_connection_revocations WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(remaining, 0);
    // An unsupported provider is explicit, and expired custody is purged without a success claim.
    let config = serde_json::json!({"authorization_url":"https://service.example.test/authorize","token_url":"https://service.example.test/token","identity_url":"https://service.example.test/me","subject_pointer":"/id","revocation_url":null,"scopes":["read"],"read_url":"https://service.example.test/data","response_fields":["/name"],"authentication":"client_secret_post"}).to_string();
    sqlx::query("INSERT INTO customer_connection_revocations(identity_directory_id,connection_id,user_id,generation,credential_ciphertext,purge_after) VALUES($1,$2,$3,1,$4,now()+interval '1 hour')").bind(directory).bind(connection).bind(user).bind(&cipher).execute(&pool).await.unwrap();
    // Override only this fixture's captured route; no network request should occur.
    sqlx::query("UPDATE customer_connection_revocations SET provider_configuration=$3 WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).bind(config).execute(&pool).await.unwrap();
    age(&pool, directory, connection).await;
    assert!(
        customer_identity_adapters::connection_revocation::revoke_configured_one(
            &pool,
            &envelope,
            context.owner.deployment
        )
        .await
        .unwrap()
    );
    let status:String=sqlx::query_scalar("SELECT upstream_revocation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(status, "unsupported");
    sqlx::query("UPDATE customer_connections SET upstream_revocation='pending' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connection).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connection_revocations(identity_directory_id,connection_id,user_id,generation,credential_ciphertext,purge_after) VALUES($1,$2,$3,1,$4,now()-interval '1 second')").bind(directory).bind(connection).bind(user).bind(&cipher).execute(&pool).await.unwrap();
    identity_store.cleanup().await.unwrap();
    let status:String=sqlx::query_scalar("SELECT upstream_revocation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(status, "unconfirmed");
    let remaining:i64=sqlx::query_scalar("SELECT count(*) FROM customer_connection_revocations WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(remaining, 0);
    pool.close().await;
    probe.close().await;
    fixture.cleanup().await;
}

/// Connected-app configuration is directory-scoped and secrets remain write-only.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn connector_http_secret_replacement_and_directory_isolation() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_options(&fixture, false, true, None, true, false).await;
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"connector owner password"})
        )
        .await
        .0,
        200
    );
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"connector owner password"}),
    )
    .await;
    let token = login["access_token"].as_str().unwrap();
    let (_, dir) = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"Connector directory"}),
    )
    .await;
    let directory = dir["id"].as_str().unwrap();
    let path = format!("/v1/admin/identity-directories/{directory}/connectors");
    let (status,created)=business_request(&router,"POST",&path,Some(token),json!({"name":"Calendar","client_id":"fixture-client","client_secret":"connector-secret-canary","enabled":false})).await;
    assert_eq!(status, 200, "{created}");
    assert_eq!(created["has_secret"], true);
    assert!(!created.to_string().contains("connector-secret-canary"));
    let id = created["id"].as_str().unwrap();
    let detail = format!("{path}/{id}");
    assert_eq!(
        created["callback_url"],
        format!(
            "https://identity.example.test/v1/identity-directories/{directory}/connections/{id}/callback"
        )
    );
    let update = json!({"name":"Calendar","client_id":"fixture-client","enabled":true,"expected_revision":1});
    assert_eq!(
        business_request(&router, "PATCH", &detail, Some(token), update.clone())
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(&router, "PATCH", &detail, Some(token), update)
            .await
            .0,
        409
    );
    let (_, view) = business_request(&router, "GET", &detail, Some(token), json!(null)).await;
    assert_eq!(view["enabled"], true);
    assert!(view.get("client_secret").is_none());
    let (_, other) = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"Other directory"}),
    )
    .await;
    let foreign = format!(
        "/v1/admin/identity-directories/{}/connectors/{id}",
        other["id"].as_str().unwrap()
    );
    assert_eq!(
        business_request(&router, "GET", &foreign, Some(token), json!(null))
            .await
            .0,
        404
    );
    assert_eq!(business_request(&router,"PATCH",&foreign,Some(token),json!({"name":"Other","client_id":"fixture-client","enabled":false,"expected_revision":2})).await.0,404);
    let cipher:Vec<u8>=sqlx::query_scalar("SELECT secret_ciphertext FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(Uuid::parse_str(directory).unwrap()).bind(Uuid::parse_str(id).unwrap()).fetch_one(&probe.pool()).await.unwrap();
    assert!(!String::from_utf8_lossy(&cipher).contains("connector-secret-canary"));
    // Connector creation provisions linked scopes and supports atomic multi-service actor setup.
    assert!(created.get("resource_server_id").is_none());
    assert!(created.get("action").is_none());
    let (_, second)=business_request(&router,"POST",&path,Some(token),json!({"name":"Second Calendar","client_id":"second-client","client_secret":"second-secret","enabled":true})).await;
    let provision = format!("/v1/admin/identity-directories/{directory}/agents/provision");
    let setup = json!({"name":"First-class assistant","redirect_uris":["https://agent.example.test/callback"],"providers":[{"connector_id":id,"scopes":["openid","https://www.googleapis.com/auth/calendar.freebusy"]},{"connector_id":second["id"],"scopes":["openid","https://www.googleapis.com/auth/calendar.freebusy"]}]});
    let (status, issued) =
        business_request(&router, "POST", &provision, Some(token), setup.clone()).await;
    assert_eq!(status, 200, "{issued}");
    assert!(issued["client_secret"].as_str().unwrap().len() >= 32);
    let actor_id = issued["agent"]["id"].as_str().unwrap();
    let client_id = Uuid::parse_str(issued["agent"]["client_id"].as_str().unwrap()).unwrap();
    let (_, bindings) = business_request(
        &router,
        "GET",
        &format!("/v1/admin/identity-directories/{directory}/agents/{actor_id}/bindings"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(bindings["items"].as_array().unwrap().len(), 2);
    let (_, actor_read) = business_request(
        &router,
        "GET",
        &format!("/v1/admin/identity-directories/{directory}/agents/{actor_id}"),
        Some(token),
        json!(null),
    )
    .await;
    assert!(
        !actor_read
            .to_string()
            .contains(issued["client_secret"].as_str().unwrap())
    );
    let configured:bool=sqlx::query_scalar("SELECT authorization_code AND refresh_token AND require_pkce AND NOT client_credentials AND authentication='client_secret_basic' AND octet_length(secret_verifier)=32 FROM customer_clients WHERE id=$1").bind(client_id).fetch_one(&probe.pool()).await.unwrap();
    assert!(configured);
    let allowed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM customer_client_scopes WHERE client_id=$1")
            .bind(client_id)
            .fetch_one(&probe.pool())
            .await
            .unwrap();
    assert_eq!(allowed, 0);
    let assignments: i64 =
        sqlx::query_scalar("SELECT count(*) FROM customer_client_assignments WHERE client_id=$1")
            .bind(client_id)
            .fetch_one(&probe.pool())
            .await
            .unwrap();
    assert_eq!(assignments, 0);
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_clients")
        .fetch_one(&probe.pool())
        .await
        .unwrap();
    let mut invalid = setup.clone();
    invalid["redirect_uris"] = json!(["https://agent.example.test/*"]);
    assert_eq!(
        business_request(&router, "POST", &provision, Some(token), invalid)
            .await
            .0,
        400
    );
    let mut invalid = setup.clone();
    invalid["providers"][1]["connector_id"] = json!(Uuid::new_v4());
    assert_eq!(
        business_request(&router, "POST", &provision, Some(token), invalid)
            .await
            .0,
        400
    );
    let mut invalid = setup.clone();
    invalid["providers"][1] = invalid["providers"][0].clone();
    assert_eq!(
        business_request(&router, "POST", &provision, Some(token), invalid)
            .await
            .0,
        400
    );
    let mut invalid = setup.clone();
    invalid["providers"][0]["scopes"] = json!(["unsupported.provider.scope"]);
    assert_eq!(
        business_request(&router, "POST", &provision, Some(token), invalid)
            .await
            .0,
        400
    );
    assert_eq!(
        business_request(&router, "POST", &provision, None, setup.clone())
            .await
            .0,
        401
    );
    let foreign_provision = format!(
        "/v1/admin/identity-directories/{}/agents/provision",
        other["id"].as_str().unwrap()
    );
    assert_eq!(
        business_request(&router, "POST", &foreign_provision, Some(token), setup)
            .await
            .0,
        400
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_clients")
        .fetch_one(&probe.pool())
        .await
        .unwrap();
    assert_eq!(before, after);
    // Audit failure rolls back the newly created client, scope allowances and actor together.
    sqlx::raw_sql("CREATE FUNCTION reject_actor_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='agent.provisioned' THEN RAISE EXCEPTION 'fixture audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_actor_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION reject_actor_audit();").execute(&probe.pool()).await.unwrap();
    let failed = json!({"name":"Must roll back","redirect_uris":["https://agent.example.test/callback"],"providers":[{"connector_id":id,"scopes":["openid","https://www.googleapis.com/auth/calendar.freebusy"]}]});
    assert_eq!(
        business_request(&router, "POST", &provision, Some(token), failed)
            .await
            .0,
        503
    );
    sqlx::query("DROP TRIGGER reject_actor_audit ON customer_administration_audit")
        .execute(&probe.pool())
        .await
        .unwrap();
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_clients")
        .fetch_one(&probe.pool())
        .await
        .unwrap();
    assert_eq!(before, after);
    // Additional service also derives its scope; no manually linked resource identifier.
    let (_, third)=business_request(&router,"POST",&path,Some(token),json!({"name":"Third Calendar","client_id":"third-client","client_secret":"third-secret","enabled":true})).await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("/v1/admin/identity-directories/{directory}/agents/{actor_id}/bindings"),
            Some(token),
            json!({"connector_id":third["id"],"scopes":["openid"]})
        )
        .await
        .0,
        200
    );
    let bindings_path =
        format!("/v1/admin/identity-directories/{directory}/agents/{actor_id}/bindings");
    let duration_update = json!({"connector_id":third["id"],"scopes":["openid"],"authorization_duration_seconds":600,"expected_revision":1});
    assert_eq!(
        business_request(
            &router,
            "POST",
            &bindings_path,
            Some(token),
            duration_update.clone()
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &bindings_path,
            Some(token),
            duration_update
        )
        .await
        .0,
        409
    );
    for invalid_duration in [
        json!(0),
        json!(-1),
        json!(1.5),
        json!(86401),
        json!(4294967296_u64),
        json!("600"),
    ] {
        let invalid = json!({"connector_id":third["id"],"scopes":["openid"],"authorization_duration_seconds":invalid_duration,"expected_revision":2});
        assert_eq!(
            business_request(&router, "POST", &bindings_path, Some(token), invalid)
                .await
                .0,
            400
        );
    }
    let bindings = business_request(&router, "GET", &bindings_path, Some(token), json!(null)).await;
    assert_eq!(bindings.0, 200);
    let configured = bindings.1["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["connector_id"] == third["id"])
        .unwrap();
    assert_eq!(configured["authorization_duration_seconds"], 600);
    assert_eq!(configured["revision"], 2);
    let duration_history = business_request(
        &router,
        "GET",
        &format!(
            "/v1/admin/identity-directories/{directory}/access-history?outcome=duration_configured"
        ),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(duration_history.0, 200, "{duration_history:?}");
    assert!(
        duration_history.1["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["authorization_duration_seconds"] == 600)
    );
    assert_eq!(business_request(&router,"POST",&bindings_path,None,json!({"connector_id":third["id"],"scopes":["openid"],"authorization_duration_seconds":86400,"expected_revision":2})).await.0,401);
    // Agent registration requires pre-existing interactive-client scope configuration.
    let dir_id = Uuid::parse_str(directory).unwrap();
    let client = Uuid::new_v4();
    let resource = Uuid::new_v4();
    let scope = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes,secret_verifier) VALUES($1,$2,'Agent app','client_secret_basic',true,false,false,true,false,ARRAY['https://agent.example.test/callback'],ARRAY[]::text[],ARRAY['openid'], $3)").bind(dir_id).bind(client).bind(vec![7u8;32]).execute(&probe.pool()).await.unwrap();
    sqlx::query("INSERT INTO customer_resource_servers(identity_directory_id,id,slug,name,audience) VALUES($1,$2,'agent','Agent actions','https://executor.example.test')").bind(dir_id).bind(resource).execute(&probe.pool()).await.unwrap();
    sqlx::query("INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name) VALUES($1,$2,$3,'availability')").bind(dir_id).bind(scope).bind(resource).execute(&probe.pool()).await.unwrap();
    let agents = format!("/v1/admin/identity-directories/{directory}/agents");
    let input = json!({"name":"Meeting assistant","client_id":client,"providers":[{"connector_id":id,"scopes":["openid"]}],"enabled":true});
    let (status, agent) =
        business_request(&router, "POST", &agents, Some(token), input.clone()).await;
    assert_eq!(status, 200, "{agent}");
    assert!(agent.get("audience").is_none());
    assert_eq!(
        business_request(&router, "POST", &agents, Some(token), input.clone())
            .await
            .0,
        409
    );
    let grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM customer_agent_grants WHERE identity_directory_id=$1",
    )
    .bind(dir_id)
    .fetch_one(&probe.pool())
    .await
    .unwrap();
    assert_eq!(grants, 0);
    sqlx::query("UPDATE customer_connector_registrations SET enabled=false WHERE identity_directory_id=$1 AND id=$2").bind(dir_id).bind(Uuid::parse_str(id).unwrap()).execute(&probe.pool()).await.unwrap();
    let mut disable = json!({"name":"Meeting assistant"});
    disable["enabled"] = json!(false);
    disable["expected_revision"] = json!(1);
    let agent_path = format!("{agents}/{}", agent["id"].as_str().unwrap());
    assert_eq!(
        business_request(&router, "PATCH", &agent_path, Some(token), disable.clone())
            .await
            .0,
        200
    );
    assert_eq!(
        business_request(&router, "PATCH", &agent_path, Some(token), disable)
            .await
            .0,
        409
    );
    // A connected customer produces durable protected cleanup on connector deletion.
    let cleanup_owner = Uuid::new_v4();
    seed_customer_session(&probe.pool(), dir_id, cleanup_owner, "cleanup@example.test").await;
    let cleanup_connection = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,status) VALUES($1,$2,$3,$4,'subject',ARRAY['scope'],'ready')").bind(dir_id).bind(cleanup_connection).bind(cleanup_owner).bind(Uuid::parse_str(third["id"].as_str().unwrap()).unwrap()).execute(&probe.pool()).await.unwrap();
    sqlx::query("INSERT INTO customer_connection_credentials(identity_directory_id,connection_id,user_id,generation,access_ciphertext,refresh_ciphertext,expires_at_seconds,state) VALUES($1,$2,$3,1,$4,$4,9999999999,'ready')").bind(dir_id).bind(cleanup_connection).bind(cleanup_owner).bind(vec![41u8;40]).execute(&probe.pool()).await.unwrap();
    // Permanent lifecycle: stale confirmation, atomic rollback, connector isolation and owned client retirement.
    let actor_detail = format!("/v1/admin/identity-directories/{directory}/agents/{actor_id}");
    let third_detail = format!("{path}/{}", third["id"].as_str().unwrap());
    let (status, preview) = business_request(
        &router,
        "GET",
        &format!("{third_detail}/deletion-preview"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["owns_dependency"], false);
    // Temporary disable retains dependencies and rejects stale deletion confirmation.
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{third_detail}/disable"),
            Some(token),
            json!({"expected_revision":preview["revision"]})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &third_detail,
            Some(token),
            json!({"expected_revision":preview["revision"],"snapshot":preview["snapshot"]})
        )
        .await
        .0,
        409
    );
    let (_, preview) = business_request(
        &router,
        "GET",
        &format!("{third_detail}/deletion-preview"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(preview["retired"], false);
    assert_eq!(preview["connections"], 1);
    let confirmation =
        json!({"expected_revision":preview["revision"],"snapshot":preview["snapshot"]});
    assert_eq!(
        business_request(&router, "DELETE", &third_detail, None, confirmation.clone())
            .await
            .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &third_detail,
            Some(token),
            json!({"expected_revision":0,"snapshot":"stale"})
        )
        .await
        .0,
        409
    );
    sqlx::raw_sql("CREATE FUNCTION reject_delete_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='connector.deleted' THEN RAISE EXCEPTION 'fixture failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_delete_audit BEFORE INSERT ON customer_administration_audit FOR EACH ROW EXECUTE FUNCTION reject_delete_audit();").execute(&probe.pool()).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &third_detail,
            Some(token),
            confirmation.clone()
        )
        .await
        .0,
        503
    );
    sqlx::query("DROP TRIGGER reject_delete_audit ON customer_administration_audit")
        .execute(&probe.pool())
        .await
        .unwrap();
    let (status, deleted) = business_request(
        &router,
        "DELETE",
        &third_detail,
        Some(token),
        confirmation.clone(),
    )
    .await;
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["retired"], true);
    assert_eq!(deleted["cleanup_pending"], 1);
    let queued:bool=sqlx::query_scalar("SELECT provider_snapshot AND credential_ciphertext=$3 FROM customer_connection_revocations WHERE identity_directory_id=$1 AND connection_id=$2").bind(dir_id).bind(cleanup_connection).bind(vec![41u8;40]).fetch_one(&probe.pool()).await.unwrap();
    assert!(queued);
    let live:i64=sqlx::query_scalar("SELECT count(*) FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(dir_id).bind(cleanup_connection).fetch_one(&probe.pool()).await.unwrap();
    assert_eq!(live, 0);

    assert_eq!(
        business_request(&router, "DELETE", &third_detail, Some(token), confirmation)
            .await
            .0,
        200
    );
    let remaining:i64=sqlx::query_scalar("SELECT count(*) FROM customer_provider_bindings WHERE identity_directory_id=$1 AND client_id=(SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) AND enabled").bind(dir_id).bind(Uuid::parse_str(actor_id).unwrap()).fetch_one(&probe.pool()).await.unwrap();
    assert_eq!(remaining, 2);
    let (_, preview) = business_request(
        &router,
        "GET",
        &format!("{actor_detail}/deletion-preview"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{actor_detail}/disable"),
            Some(token),
            json!({"expected_revision":preview["revision"]})
        )
        .await
        .0,
        200
    );
    let (_, preview) = business_request(
        &router,
        "GET",
        &format!("{actor_detail}/deletion-preview"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(preview["retired"], false);
    let (status, deleted) = business_request(
        &router,
        "DELETE",
        &actor_detail,
        Some(token),
        json!({"expected_revision":preview["revision"],"snapshot":preview["snapshot"]}),
    )
    .await;
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["retired"], true);
    let retired:bool=sqlx::query_scalar("SELECT retired AND NOT enabled AND secret_verifier IS NULL FROM customer_clients WHERE identity_directory_id=$1 AND id=$2").bind(dir_id).bind(client_id).fetch_one(&probe.pool()).await.unwrap();
    assert!(retired);
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{foreign}/deletion-preview"),
            Some(token),
            json!(null)
        )
        .await
        .0,
        404
    );
    // Legacy actors preserve their pre-existing client.
    let (_, preview) = business_request(
        &router,
        "GET",
        &format!("{agent_path}/deletion-preview"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(preview["owns_dependency"], false);
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &agent_path,
            Some(token),
            json!({"expected_revision":preview["revision"],"snapshot":preview["snapshot"]})
        )
        .await
        .0,
        200
    );
    let legacy_retired: bool = sqlx::query_scalar(
        "SELECT retired FROM customer_clients WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(dir_id)
    .bind(client)
    .fetch_one(&probe.pool())
    .await
    .unwrap();
    assert!(!legacy_retired);
    // A valid session without lifecycle authority cannot inspect impact or delete.
    sqlx::query("UPDATE customer_administrator_grants SET deployment_owner=false,identity_directory_id=$1,permissions=ARRAY['connectors.read'] WHERE deployment_owner").bind(dir_id).execute(&probe.pool()).await.unwrap();
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{detail}/deletion-preview"),
            Some(token),
            json!(null)
        )
        .await
        .0,
        403
    );
    assert_eq!(
        business_request(
            &router,
            "DELETE",
            &detail,
            Some(token),
            json!({"expected_revision":1,"snapshot":"unauthorized"})
        )
        .await
        .0,
        403
    );
    probe.close().await;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL CREATEDB role"]
async fn personal_connection_callback_is_owned_one_use_and_generation_bound() {
    use customer_identity_adapters::{
        connection_authorization::PgConnectionAuthorization, identity_store::PgIdentityStore,
    };
    use customer_identity_application::connection::{
        ConnectionAuthorization, ConnectionCallback, Connections,
    };
    use identity_core_adapters::{
        envelope::LocalSecretEnvelope,
        vault_envelope::{ConnectionSecretKind, VaultEnvelope},
    };
    use identity_core_application::{
        ports::error::DependencyError, session::token::SessionToken, vault::*,
    };
    use identity_core_domain::{delegation::*, identity::*};
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    struct Provider {
        calls: AtomicUsize,
        subject: Mutex<String>,
        missing_refresh: AtomicBool,
        missing_scope: AtomicBool,
        combined_scope: AtomicBool,
        salesforce_scope: AtomicBool,
    }
    impl ConnectionProvider for Provider {
        fn reconnect_scopes_match(&self, requested: &[String], actual: &[String]) -> bool {
            if self.salesforce_scope.load(Ordering::SeqCst) {
                identity_core_adapters::oauth_connector::OAuthConnector::new(Some(
                    identity_core_adapters::oauth_connector::OAuthConfiguration::salesforce(
                        "https://fixture.my.salesforce.com",
                    )
                    .unwrap(),
                ))
                .unwrap()
                .reconnect_scopes_match(requested, actual)
            } else {
                requested == actual
            }
        }
        async fn connect(
            &self,
            request: ConnectExchange,
        ) -> Result<ConnectedCredentials, DependencyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(request.client_secret.expose(), "connector-canary");
            assert!(
                request
                    .callback
                    .starts_with("https://ui.example.test/v1/identity-directories/")
            );
            assert!(!request.verifier.expose().is_empty());
            assert!(!request.nonce.is_empty());
            Ok(ConnectedCredentials {
                account_email: (!self.combined_scope.load(Ordering::SeqCst))
                    .then(|| "provider@example.test".into()),
                subject: self.subject.lock().unwrap().clone(),
                scopes: if self.salesforce_scope.load(Ordering::SeqCst) {
                    vec!["id".into(), "openid".into(), "refresh_token".into()]
                } else if self.missing_scope.load(Ordering::SeqCst) {
                    vec!["openid".into()]
                } else if self.combined_scope.load(Ordering::SeqCst) {
                    vec![
                        "openid".into(),
                        identity_core_adapters::google_calendar::FREEBUSY_SCOPE.into(),
                        "https://www.googleapis.com/auth/calendar.readonly".into(),
                    ]
                } else {
                    vec![
                        "openid".into(),
                        identity_core_adapters::google_calendar::FREEBUSY_SCOPE.into(),
                    ]
                },
                credentials: RefreshedCredentials {
                    scopes: None,
                    access_token: ProviderSecret::new("access-canary".into()).unwrap(),
                    refresh_token: if self.missing_refresh.load(Ordering::SeqCst) {
                        None
                    } else {
                        Some(ProviderSecret::new("refresh-canary".into()).unwrap())
                    },
                    expires_in: 3600,
                },
            })
        }
        async fn revoke(&self, _: &ProviderSecret) -> Result<(), DependencyError> {
            Ok(())
        }
    }
    let fixture = Fixture::new().await;
    let (probe, lifecycle_router) = business_router(&fixture).await;
    let pool = probe.pool();
    let dir = Uuid::new_v4();
    let connector = Uuid::new_v4();
    let owner = Uuid::new_v4();
    let deployment = Uuid::new_v4();
    let directory = IdentityDirectoryId::from_uuid(dir);
    let connector_id = IdentityId::from_uuid(connector);
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,allow_agent_delegation) VALUES($1,'Connections',$2,'active','closed',true)").bind(dir).bind(format!("https://issuer.test/{dir}")).execute(&pool).await.unwrap();
    let session =
        SessionToken::new(seed_customer_session(&pool, dir, owner, "owner@example.test").await)
            .unwrap();
    let other = SessionToken::new(
        seed_customer_session(&pool, dir, Uuid::new_v4(), "other@example.test").await,
    )
    .unwrap();
    let secret = VaultEnvelope::new(LocalSecretEnvelope::new(&[19; 32]).unwrap())
        .seal(
            VaultContext {
                owner: DelegationContext {
                    product: Uuid::from_u128(0x617574683336302d637573746f6d6572),
                    deployment,
                    owner: IdentityRef::new(
                        connector_id,
                        IdentityScope::Application {
                            directory_id: directory,
                        },
                    ),
                },
                connection: ConnectionId::from_uuid(connector),
                generation: 1,
            },
            ConnectionSecretKind::Connector,
            b"connector-canary",
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,secret_ciphertext,enabled) VALUES($1,$2,'Calendar','google_calendar','client',$3,true)").bind(dir).bind(connector).bind(secret).execute(&pool).await.unwrap();
    let mut service = PgConnectionAuthorization {
        reconnect_account: false,
        account_label_only: false,
        requested_scopes: None,
        identities: PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]),
        envelope: LocalSecretEnvelope::new(&[19; 32]).unwrap(),
        provider: Provider {
            calls: AtomicUsize::new(0),
            subject: Mutex::new("google-owner".into()),
            missing_refresh: AtomicBool::new(false),
            missing_scope: AtomicBool::new(false),
            combined_scope: AtomicBool::new(false),
            salesforce_scope: AtomicBool::new(false),
        },
        deployment,
        ui_origin: "https://ui.example.test".into(),
    };
    fn state(url: &str) -> String {
        url::Url::parse(url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned()
    }
    let start = service
        .start_connection(directory, connector_id, &session, None)
        .await
        .unwrap();
    let state1 = state(&start.authorization_url);
    let callback = |session_ref, proof, code| ConnectionCallback {
        directory,
        connector: connector_id,
        session: session_ref,
        state: &state1,
        browser_proof: proof,
        code,
    };
    assert!(
        service
            .complete_connection(callback(&other, &start.browser_proof, Some("code")))
            .await
            .is_err()
    );
    assert!(
        service
            .complete_connection(callback(&session, "wrong-browser", Some("code")))
            .await
            .is_err()
    );
    assert_eq!(service.provider.calls.load(Ordering::SeqCst), 0);
    let connection = service
        .complete_connection(callback(&session, &start.browser_proof, Some("code")))
        .await
        .unwrap()
        .unwrap();
    assert!(
        service
            .complete_connection(callback(&session, &start.browser_proof, Some("code")))
            .await
            .is_err()
    );
    assert_eq!(service.provider.calls.load(Ordering::SeqCst), 1);
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_agent_grants")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(grants, 0);
    let cipher:Vec<u8>=sqlx::query_scalar("SELECT refresh_ciphertext FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(dir).bind(connection.as_uuid()).fetch_one(&pool).await.unwrap();
    assert!(!String::from_utf8_lossy(&cipher).contains("refresh-canary"));
    // Identity-only email confirmation never changes business custody or generation.
    sqlx::query("UPDATE customer_connections SET account_email=NULL WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(connection.as_uuid()).execute(&pool).await.unwrap();
    let custody_before: (i64,i64,Vec<u8>,Vec<u8>) = sqlx::query_as("SELECT generation,refresh_fence,access_ciphertext,refresh_ciphertext FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(dir).bind(connection.as_uuid()).fetch_one(&pool).await.unwrap();
    service.account_label_only = true;
    assert!(
        service
            .start_connection(directory, connector_id, &session, None)
            .await
            .is_err()
    );
    let label = service
        .start_connection(directory, connector_id, &session, Some(connection))
        .await
        .unwrap();
    let url = url::Url::parse(&label.authorization_url).unwrap();
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "scope" && v == "email openid")
    );
    *service.provider.subject.lock().unwrap() = "different-account".into();
    assert!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&label.authorization_url),
                browser_proof: &label.browser_proof,
                code: Some("code")
            })
            .await
            .is_err()
    );
    *service.provider.subject.lock().unwrap() = "google-owner".into();
    let label = service
        .start_connection(directory, connector_id, &session, Some(connection))
        .await
        .unwrap();
    let label_state = state(&label.authorization_url);
    assert_eq!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &label_state,
                browser_proof: &label.browser_proof,
                code: Some("code")
            })
            .await
            .unwrap(),
        Some(connection)
    );
    assert!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &label_state,
                browser_proof: &label.browser_proof,
                code: Some("code")
            })
            .await
            .is_err()
    );
    let custody_after: (i64,i64,Vec<u8>,Vec<u8>) = sqlx::query_as("SELECT generation,refresh_fence,access_ciphertext,refresh_ciphertext FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(dir).bind(connection.as_uuid()).fetch_one(&pool).await.unwrap();
    assert!(custody_before == custody_after);
    let (email,generation,scopes): (Option<String>, i64, Vec<String>) = sqlx::query_as("SELECT account_email,consent_generation,consent_scopes FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(connection.as_uuid()).fetch_one(&pool).await.unwrap();
    assert_eq!(email.as_deref(), Some("provider@example.test"));
    assert_eq!(generation, 1);
    assert!(!scopes.iter().any(|scope| scope == "email"));
    service.account_label_only = false;
    // New upstream account cannot silently repoint the customer's existing connection.
    let start = service
        .start_connection(directory, connector_id, &session, Some(connection))
        .await
        .unwrap();
    *service.provider.subject.lock().unwrap() = "different-account".into();
    assert!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&start.authorization_url),
                browser_proof: &start.browser_proof,
                code: Some("code")
            })
            .await
            .is_err()
    );
    let generation:i64=sqlx::query_scalar("SELECT consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(connection.as_uuid()).fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 1);
    *service.provider.subject.lock().unwrap() = "google-owner".into();
    let start = service
        .start_connection(directory, connector_id, &session, Some(connection))
        .await
        .unwrap();
    assert_eq!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&start.authorization_url),
                browser_proof: &start.browser_proof,
                code: Some("code")
            })
            .await
            .unwrap(),
        Some(connection)
    );
    let generation:i64=sqlx::query_scalar("SELECT consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(connection.as_uuid()).fetch_one(&pool).await.unwrap();
    assert_eq!(generation, 2);
    let start = service
        .start_connection(directory, connector_id, &session, None)
        .await
        .unwrap();
    let cancelled = state(&start.authorization_url);
    assert_eq!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &cancelled,
                browser_proof: &start.browser_proof,
                code: None
            })
            .await
            .unwrap(),
        None
    );
    assert!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &cancelled,
                browser_proof: &start.browser_proof,
                code: Some("code")
            })
            .await
            .is_err()
    );
    // Revoked policy invalidates an already-created transaction before provider dispatch.
    let start = service
        .start_connection(directory, connector_id, &session, None)
        .await
        .unwrap();
    for missing_refresh in [true, false] {
        service
            .provider
            .missing_refresh
            .store(missing_refresh, Ordering::SeqCst);
        service
            .provider
            .missing_scope
            .store(!missing_refresh, Ordering::SeqCst);
        let pending = service
            .start_connection(directory, connector_id, &session, Some(connection))
            .await
            .unwrap();
        let completed = service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&pending.authorization_url),
                browser_proof: &pending.browser_proof,
                code: Some("code"),
            })
            .await;
        assert_eq!(completed.is_err(), missing_refresh);
        let (generation,actual):(i64,Vec<String>)=sqlx::query_as("SELECT consent_generation,granted_scopes FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(connection.as_uuid()).fetch_one(&pool).await.unwrap();
        assert_eq!(generation, if missing_refresh { 2 } else { 3 });
        if !missing_refresh {
            assert_eq!(actual, vec!["openid".to_owned()]);
        }
    }
    service
        .provider
        .missing_refresh
        .store(false, Ordering::SeqCst);
    service
        .provider
        .missing_scope
        .store(false, Ordering::SeqCst);
    // One account reconnect combines scopes once and retires old permission records
    // atomically. No broad credential is stored under a narrow consent label.
    let sibling = Uuid::new_v4();
    sqlx::query("UPDATE customer_connector_registrations SET required_scopes=ARRAY['openid','https://www.googleapis.com/auth/calendar.freebusy','https://www.googleapis.com/auth/calendar.readonly'],revision=revision+1 WHERE identity_directory_id=$1 AND id=$2")
        .bind(dir).bind(connector).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,consent_scopes,status) VALUES($1,$2,$3,$4,'google-owner',ARRAY['https://www.googleapis.com/auth/calendar.readonly','openid'],ARRAY['https://www.googleapis.com/auth/calendar.readonly','openid'],'ready')")
        .bind(dir).bind(sibling).bind(owner).bind(connector).execute(&pool).await.unwrap();
    service.reconnect_account = true;
    assert!(
        service
            .start_connection(directory, connector_id, &other, Some(connection))
            .await
            .is_err()
    );
    assert!(
        service
            .start_connection(directory, connector_id, &session, None)
            .await
            .is_err()
    );
    for failure in [
        "cancelled",
        "wrong-account",
        "partial-scopes",
        "stale-generation",
        "success",
    ] {
        service
            .provider
            .combined_scope
            .store(failure != "partial-scopes", Ordering::SeqCst);
        let pending = service
            .start_connection(directory, connector_id, &session, Some(connection))
            .await
            .unwrap();
        let scopes = url::Url::parse(&pending.authorization_url)
            .unwrap()
            .query_pairs()
            .find(|(key, _)| key == "scope")
            .unwrap()
            .1
            .into_owned();
        assert!(scopes.contains("calendar.freebusy") && scopes.contains("calendar.readonly"));
        let before: Vec<(Uuid,i64,String)> = sqlx::query_as("SELECT id,consent_generation,status FROM customer_connections WHERE identity_directory_id=$1 AND user_id=$2 ORDER BY id")
            .bind(dir).bind(owner).fetch_all(&pool).await.unwrap();
        if failure == "wrong-account" {
            *service.provider.subject.lock().unwrap() = "another-provider-account".into();
        }
        if failure == "stale-generation" {
            sqlx::query("UPDATE customer_connections SET revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(sibling).execute(&pool).await.unwrap();
        }
        let before_calls = service.provider.calls.load(Ordering::SeqCst);
        let completed = service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&pending.authorization_url),
                browser_proof: &pending.browser_proof,
                code: (failure != "cancelled").then_some("code"),
            })
            .await;
        *service.provider.subject.lock().unwrap() = "google-owner".into();
        assert_eq!(
            service.provider.calls.load(Ordering::SeqCst) - before_calls,
            usize::from(failure != "cancelled")
        );
        if failure == "success" {
            let canonical = completed.unwrap().unwrap();
            assert_ne!(canonical, connection);
            let email: Option<String> = sqlx::query_scalar("SELECT account_email FROM customer_connections WHERE identity_directory_id=$1 AND id=$2")
                .bind(dir).bind(canonical.as_uuid()).fetch_one(&pool).await.unwrap();
            assert_eq!(email.as_deref(), Some("provider@example.test"));
            // Previously combined records may already lack their display label.
            // Recover only an unambiguous label for the exact owned provider account.
            sqlx::query("UPDATE customer_connections SET account_email=NULL WHERE identity_directory_id=$1 AND id=$2")
                .bind(dir).bind(canonical.as_uuid()).execute(&pool).await.unwrap();
            let display = service
                .identities
                .connection(directory, &session, canonical)
                .await
                .unwrap();
            assert_eq!(
                display.account_email.as_deref(),
                Some("provider@example.test")
            );
            sqlx::query("UPDATE customer_connections SET account_email='conflicting@example.test' WHERE identity_directory_id=$1 AND id=$2")
                .bind(dir).bind(sibling).execute(&pool).await.unwrap();
            let display = service
                .identities
                .connection(directory, &session, canonical)
                .await
                .unwrap();
            assert_eq!(display.account_email, None);
            sqlx::query("UPDATE customer_connections SET account_email='provider@example.test' WHERE identity_directory_id=$1 AND id=$2")
                .bind(dir).bind(sibling).execute(&pool).await.unwrap();
            let actual: (Vec<String>,Vec<String>) = sqlx::query_as("SELECT consent_scopes,granted_scopes FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(canonical.as_uuid()).fetch_one(&pool).await.unwrap();
            let mut granted = actual.1.clone();
            granted.sort();
            assert_eq!(actual.0, granted);
            assert_eq!(actual.0.len(), 3);
            let (status,generation):(String,i64)=sqlx::query_as("SELECT status,consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(sibling).fetch_one(&pool).await.unwrap();
            assert_eq!(status, "disconnected");
            assert_eq!(generation, 2);
            let remaining:i64=sqlx::query_scalar("SELECT count(*) FROM customer_connection_credentials WHERE identity_directory_id=$1 AND user_id=$2").bind(dir).bind(owner).fetch_one(&pool).await.unwrap();
            assert_eq!(remaining, 1);
        } else {
            if failure == "cancelled" {
                assert_eq!(completed.unwrap(), None);
            } else {
                assert!(completed.is_err());
            }
            let after: Vec<(Uuid,i64,String)> = sqlx::query_as("SELECT id,consent_generation,status FROM customer_connections WHERE identity_directory_id=$1 AND user_id=$2 ORDER BY id")
                .bind(dir).bind(owner).fetch_all(&pool).await.unwrap();
            assert_eq!(before, after);
        }
        let calls = service.provider.calls.load(Ordering::SeqCst);
        assert!(
            service
                .complete_connection(ConnectionCallback {
                    directory,
                    connector: connector_id,
                    session: &session,
                    state: &state(&pending.authorization_url),
                    browser_proof: &pending.browser_proof,
                    code: Some("replay")
                })
                .await
                .is_err()
        );
        assert_eq!(service.provider.calls.load(Ordering::SeqCst), calls);
    }
    // A retired historical permission outside today's catalog must not be
    // requested again when an active account profile is reconnected.
    let legacy = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,consent_scopes,status) VALUES($1,$2,$3,$4,'google-owner',ARRAY['openid','retired.permission'],ARRAY['openid','retired.permission'],'disconnected')")
        .bind(dir).bind(legacy).bind(owner).bind(connector).execute(&pool).await.unwrap();
    let pending = service
        .start_connection(directory, connector_id, &session, Some(connection))
        .await
        .unwrap();
    assert!(!pending.authorization_url.contains("retired.permission"));
    assert_eq!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&pending.authorization_url),
                browser_proof: &pending.browser_proof,
                code: None
            })
            .await
            .unwrap(),
        None
    );
    // Salesforce returns id for a requested profile scope. Preserve both the
    // frozen request and actual grant without relaxing account/generation checks.
    let salesforce = Uuid::new_v4();
    sqlx::query("UPDATE customer_connector_registrations SET required_scopes=ARRAY['openid','profile','refresh_token'],revision=revision+1 WHERE identity_directory_id=$1 AND id=$2")
        .bind(dir).bind(connector).execute(&pool).await.unwrap();
    sqlx::query("UPDATE customer_connections SET status='disconnected' WHERE identity_directory_id=$1 AND connector_id=$2")
        .bind(dir).bind(connector).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,consent_scopes,status) VALUES($1,$2,$3,$4,'google-owner',ARRAY['id','openid','refresh_token'],ARRAY['openid','profile','refresh_token'],'ready')")
        .bind(dir).bind(salesforce).bind(owner).bind(connector).execute(&pool).await.unwrap();
    service
        .provider
        .salesforce_scope
        .store(true, Ordering::SeqCst);
    let pending = service
        .start_connection(
            directory,
            connector_id,
            &session,
            Some(IdentityId::from_uuid(salesforce)),
        )
        .await
        .unwrap();
    assert_eq!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&pending.authorization_url),
                browser_proof: &pending.browser_proof,
                code: Some("code"),
            })
            .await
            .unwrap(),
        Some(IdentityId::from_uuid(salesforce))
    );
    let (actual,requested,generation):(Vec<String>,Vec<String>,i64)=sqlx::query_as("SELECT granted_scopes,consent_scopes,consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2")
        .bind(dir).bind(salesforce).fetch_one(&pool).await.unwrap();
    assert_eq!(actual, vec!["id", "openid", "refresh_token"]);
    assert_eq!(requested, vec!["openid", "profile", "refresh_token"]);
    assert_eq!(generation, 2);
    service
        .provider
        .salesforce_scope
        .store(false, Ordering::SeqCst);
    sqlx::query("UPDATE customer_connector_registrations SET required_scopes=ARRAY['openid','https://www.googleapis.com/auth/calendar.freebusy','https://www.googleapis.com/auth/calendar.readonly'],revision=revision+1 WHERE identity_directory_id=$1 AND id=$2")
        .bind(dir).bind(connector).execute(&pool).await.unwrap();
    service.reconnect_account = false;
    let calls = service.provider.calls.load(Ordering::SeqCst);
    sqlx::query("UPDATE identity_directories SET allow_agent_delegation=false,revision=revision+1 WHERE id=$1").bind(dir).execute(&pool).await.unwrap();
    assert!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&start.authorization_url),
                browser_proof: &start.browser_proof,
                code: Some("code")
            })
            .await
            .is_err()
    );
    assert_eq!(service.provider.calls.load(Ordering::SeqCst), calls);
    // Retirement after authorization start must consume the transaction before provider exchange.
    sqlx::query("UPDATE identity_directories SET allow_agent_delegation=true WHERE id=$1")
        .bind(dir)
        .execute(&pool)
        .await
        .unwrap();
    let pending = service
        .start_connection(directory, connector_id, &session, Some(connection))
        .await
        .unwrap();
    delete_fixture_connector(&lifecycle_router, dir, connector).await;
    assert!(
        service
            .complete_connection(ConnectionCallback {
                directory,
                connector: connector_id,
                session: &session,
                state: &state(&pending.authorization_url),
                browser_proof: &pending.browser_proof,
                code: Some("code")
            })
            .await
            .is_err()
    );
    assert_eq!(service.provider.calls.load(Ordering::SeqCst), calls);
    probe.close().await;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL CREATEDB role"]
async fn connection_http_requires_customer_origin_and_browser_proof() {
    use http_body_util::BodyExt;
    use serde_json::json;
    use tower::ServiceExt;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_options(&fixture, false, true, None, true, false).await;
    let pool = probe.pool();
    let directory = Uuid::new_v4();
    let connector = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,allow_agent_delegation) VALUES($1,'Connection HTTP',$2,'active','closed',true)").bind(directory).bind(format!("https://issuer.test/{directory}")).execute(&pool).await.unwrap();
    let token = seed_customer_session(
        &pool,
        directory,
        Uuid::new_v4(),
        "connection-http@example.test",
    )
    .await;
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,secret_ciphertext,enabled) VALUES($1,$2,'Calendar','google_calendar','test-client',$3,true)").bind(directory).bind(connector).bind(vec![1u8;64]).execute(&pool).await.unwrap();
    let options = format!("/v1/identity-directories/{directory}/me/available-connectors");
    let (status, view) =
        business_request(&router, "GET", &options, Some(&token), json!(null)).await;
    assert_eq!(status, 200);
    assert_eq!(view["items"][0]["id"], connector.to_string());
    assert!(!view.to_string().contains("test-client"));
    let path = format!("/v1/identity-directories/{directory}/connections/{connector}/start");
    assert_eq!(
        business_request(&router, "POST", &path, Some(&token), json!({}))
            .await
            .0,
        403
    );
    let response = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(&path)
                .header("origin", "https://identity.example.test")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(
                    "127.0.0.1:44000".parse::<std::net::SocketAddr>().unwrap(),
                ))
                .body(axum::body::Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(cookie.contains("HttpOnly; SameSite=Lax; Max-Age=300; Secure"));
    let data: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(data.get("browser_proof").is_none());
    let upstream = url::Url::parse(data["authorization_url"].as_str().unwrap()).unwrap();
    let state = upstream
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(upstream.host_str(), Some("accounts.google.com"));
    assert!(
        upstream
            .query_pairs()
            .any(|(k, v)| k == "code_challenge_method" && v == "S256")
    );
    let callback = format!(
        "/v1/identity-directories/{directory}/connections/{connector}/callback?state={state}&error=access_denied"
    );
    for (proof, expected) in [
        (None, 401),
        (Some(cookie.split(';').next().unwrap()), 200),
        (Some(cookie.split(';').next().unwrap()), 401),
    ] {
        let mut request = axum::http::Request::builder()
            .uri(&callback)
            .header("origin", "https://identity.example.test")
            .header("authorization", format!("Bearer {token}"))
            .extension(axum::extract::ConnectInfo(
                "127.0.0.1:44000".parse::<std::net::SocketAddr>().unwrap(),
            ));
        if let Some(proof) = proof {
            request = request.header("cookie", proof);
        }
        let response = router
            .clone()
            .oneshot(request.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected);
    }
    sqlx::query("UPDATE identity_directories SET allow_agent_delegation=false WHERE id=$1")
        .bind(directory)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        business_request(&router, "GET", &options, Some(&token), json!(null))
            .await
            .1["items"],
        json!([])
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Current runtime authentication never converts ordinary OAuth authority into
/// agent access. Fixtures bind an explicit consent before testing live denial gates.
async fn runtime_authentication_journey(
    pool: &sqlx::PgPool,
    directory: Uuid,
    client: Uuid,
    user: Uuid,
    scope_id: Uuid,
    token: &str,
    proof_key: Option<&ring::signature::EcdsaKeyPair>,
) {
    use customer_identity_adapters::{
        custody::Custody, identity_store::PgIdentityStore, signing_store::PgSigningStore,
    };
    use customer_identity_application::agent_runtime::{
        AgentRuntimeAuthentication, RuntimeAuthentication,
    };
    use identity_core_adapters::{envelope::LocalSecretEnvelope, signing::LocalEs256Signer};
    use identity_core_domain::identity::IdentityDirectoryId;
    let store = PgSigningStore::new(
        PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]),
        std::sync::Arc::new(Custody::Local {
            signer: Box::new(LocalEs256Signer::new(
                LocalSecretEnvelope::new(&[5; 32]).unwrap(),
            )),
            envelope: Box::new(LocalSecretEnvelope::new(&[5; 32]).unwrap()),
        }),
        None,
    );
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use sha2::{Digest, Sha256};
    let proof = proof_key.map(|key| {
        let original = proof_fixture(key, "unused", &Uuid::new_v4().to_string(), jiff::Timestamp::now().as_second());
        let header = original.split('.').next().unwrap();
        let claims = B64.encode(serde_json::json!({"jti":Uuid::new_v4().to_string(), "iat":jiff::Timestamp::now().as_second(), "htm":"POST", "htu":"https://orders.example.test/invoke", "ath":B64.encode(Sha256::digest(token.as_bytes()))}).to_string());
        let message = format!("{header}.{claims}");
        let signature=key.sign(&ring::rand::SystemRandom::new(),message.as_bytes()).unwrap();
        format!("{message}.{}",B64.encode(signature.as_ref()))
    });
    let request = |audience| RuntimeAuthentication {
        directory: IdentityDirectoryId::from_uuid(directory),
        access_token: token,
        audience,
        endpoint: "https://orders.example.test/invoke",
        proof_scheme: proof.is_some(),
        dpop: proof.as_deref(),
    };
    assert!(
        store
            .authenticate_runtime(request("https://orders.example.test"))
            .await
            .is_err()
    );
    let _ = (client, user, scope_id);
}

/// Valid machine and ID tokens must never become delegated runtime authority.
async fn assert_runtime_token_denied(pool: &sqlx::PgPool, directory: Uuid, token: &str) {
    use customer_identity_adapters::{
        custody::Custody, identity_store::PgIdentityStore, signing_store::PgSigningStore,
    };
    use customer_identity_application::agent_runtime::{
        AgentRuntimeAuthentication, RuntimeAuthentication,
    };
    use identity_core_adapters::{envelope::LocalSecretEnvelope, signing::LocalEs256Signer};
    let store = PgSigningStore::new(
        PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]),
        std::sync::Arc::new(Custody::Local {
            signer: Box::new(LocalEs256Signer::new(
                LocalSecretEnvelope::new(&[5; 32]).unwrap(),
            )),
            envelope: Box::new(LocalSecretEnvelope::new(&[5; 32]).unwrap()),
        }),
        None,
    );
    assert!(
        store
            .authenticate_runtime(RuntimeAuthentication {
                directory: identity_core_domain::identity::IdentityDirectoryId::from_uuid(
                    directory
                ),
                access_token: token,
                audience: "https://orders.example.test",
                endpoint: "https://orders.example.test/invoke",
                proof_scheme: false,
                dpop: None
            })
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL CREATEDB role"]
async fn provider_broker_upgrade_preserves_custody_and_retires_action_authority() {
    let fixture = Fixture::new().await;
    let pool = fixture.control().await;
    let mut previous = sqlx::migrate!("./migrations");
    previous.migrations = std::borrow::Cow::Owned(
        previous
            .iter()
            .filter(|m| m.version < 20261025000500)
            .cloned()
            .collect(),
    );
    previous.run(&pool).await.unwrap();
    let dir = Uuid::new_v4();
    let connector = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Upgrade','https://identity.example.test/upgrade','active','closed')").bind(dir).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,enabled) VALUES($1,$2,'Calendar','google_calendar','upstream-client',false)").bind(dir).bind(connector).execute(&pool).await.unwrap();
    let client = Uuid::new_v4();
    let resource = Uuid::new_v4();
    let scope = Uuid::new_v4();
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes) VALUES($1,$2,'Legacy','client_secret_basic',true,false,false,true,false,ARRAY['https://agent.example.test/callback'],'{}','{}')").bind(dir).bind(client).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_resource_servers(identity_directory_id,id,slug,name,audience) VALUES($1,$2,'legacy','Legacy','https://legacy.example.test')").bind(dir).bind(resource).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_resource_scopes(identity_directory_id,id,resource_server_id,name) VALUES($1,$2,$3,'availability')").bind(dir).bind(scope).bind(resource).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_agents(identity_directory_id,id,name,client_id,connector_id,scope_id,audience,action) VALUES($1,$2,'Legacy',$3,$4,$5,'https://legacy.example.test','calendar.availability.read')").bind(dir).bind(agent).bind(client).bind(connector).bind(scope).execute(&pool).await.unwrap();
    let user = Uuid::new_v4();
    let _session = seed_customer_session(&pool, dir, user, "broker-upgrade@example.test").await;
    let session:Uuid=sqlx::query_scalar("SELECT id FROM customer_user_sessions WHERE identity_directory_id=$1 AND user_id=$2 LIMIT 1").bind(dir).bind(user).fetch_one(&pool).await.unwrap();
    let connection = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,status) VALUES($1,$2,$3,$4,'provider-subject',ARRAY['https://www.googleapis.com/auth/calendar.freebusy'],'ready')").bind(dir).bind(connection).bind(user).bind(connector).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connection_credentials(identity_directory_id,connection_id,user_id,generation,access_ciphertext,refresh_ciphertext,expires_at_seconds,state) VALUES($1,$2,$3,1,decode('aabbcc','hex'),decode('ddeeff','hex'),4102444800,'ready')").bind(dir).bind(connection).bind(user).execute(&pool).await.unwrap();
    let oauth = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_oauth_grants(identity_directory_id,id,client_id,user_id,session_id,security_revision,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,1,ARRAY['openid'],4102444800)").bind(dir).bind(oauth).bind(client).bind(user).bind(session).execute(&pool).await.unwrap();
    let legacy = Uuid::new_v4();
    let now = jiff::Timestamp::now().as_second();
    sqlx::query("INSERT INTO customer_agent_grants(identity_directory_id,id,user_id,agent_id,client_id,oauth_grant_id,connection_id,connection_generation,security_revision,mapping_revision,audience,scope_name,action,created_at_seconds,expires_at_seconds,call_limit) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,1,'https://legacy.example.test','legacy:availability','calendar.availability.read',$8,$9,20)").bind(dir).bind(legacy).bind(user).bind(agent).bind(client).bind(oauth).bind(connection).bind(now).bind(now+600).execute(&pool).await.unwrap();
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    assert!(probe.check().await.is_ok());
    let linked:(Uuid,Uuid)=sqlx::query_as("SELECT resource_server_id,action_scope_id FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(dir).bind(connector).fetch_one(&pool).await.unwrap();
    assert_eq!(linked, (connector, connector));
    let preserved:(Uuid,String)=sqlx::query_as("SELECT scope_id,audience FROM customer_agent_bindings WHERE identity_directory_id=$1 AND agent_id=$2").bind(dir).bind(agent).fetch_one(&pool).await.unwrap();
    assert_eq!(preserved, (scope, "https://legacy.example.test".into()));
    assert!(!sqlx::query_scalar::<_,bool>("SELECT enabled FROM customer_agent_bindings WHERE identity_directory_id=$1 AND agent_id=$2").bind(dir).bind(agent).fetch_one(&pool).await.unwrap());
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT revoked FROM customer_agent_grants WHERE identity_directory_id=$1 AND id=$2"
        )
        .bind(dir)
        .bind(legacy)
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM customer_provider_authorizations")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT retired FROM customer_resource_servers WHERE identity_directory_id=$1 AND id=$2"
        )
        .bind(dir)
        .bind(connector)
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT retired FROM customer_resource_servers WHERE identity_directory_id=$1 AND id=$2"
        )
        .bind(dir)
        .bind(resource)
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    let ciphertext:(Vec<u8>,Vec<u8>)=sqlx::query_as("SELECT access_ciphertext,refresh_ciphertext FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(dir).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(ciphertext, (vec![0xaa, 0xbb, 0xcc], vec![0xdd, 0xee, 0xff]));
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_users WHERE identity_directory_id=$1 AND id=$2"
        )
        .bind(dir)
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );

    probe.close().await;
    pool.close().await;
    fixture.cleanup().await;
}

/// Self-service OIDC admission shares code, refresh and online revocation semantics.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn verified_directory_admission_protocol_and_revocation() {
    browser_protocol_journey(false, false, false, true).await;
}

#[tokio::test]
#[ignore = "requires CUSTOMER_TEST_DATABASE_URL and CREATEDB"]
async fn admission_upgrade_preserves_existing_clients() {
    let fixture = Fixture::new().await;
    let pool = fixture.control().await;
    let mut old = sqlx::migrate!("./migrations");
    old.migrations = std::borrow::Cow::Owned(
        old.iter()
            .filter(|migration| migration.version < 20261025000700)
            .cloned()
            .collect(),
    );
    old.run(&pool).await.unwrap();
    let directory = Uuid::new_v4();
    let client = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Existing','https://existing.example.test','active','closed')").bind(directory).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes) VALUES($1,$2,'Existing client','none',true,true,false,true,false,ARRAY['https://rp.example.test/callback'],ARRAY[]::text[],ARRAY['openid'])").bind(directory).bind(client).execute(&pool).await.unwrap();
    let checksums: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let row:(String,i64,String)=sqlx::query_as("SELECT admission,revision,name FROM customer_clients WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).fetch_one(&pool).await.unwrap();
    assert_eq!(row, ("assigned_only".into(), 1, "Existing client".into()));
    let after: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT checksum FROM _sqlx_migrations WHERE version<20261025000700 ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(checksums, after);
    pool.close().await;
    fixture.cleanup().await;
}

/// New connectors expose provider scopes and never allocate local action resources.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn provider_connector_catalog_uses_upstream_scopes_without_local_resources() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_options(&fixture, false, true, None, true, false).await;
    let pool = probe.pool();
    sqlx::query("UPDATE customer_administrators SET must_rotate_credential=false")
        .execute(&pool)
        .await
        .unwrap();
    let (status, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(status, 200);
    let admin = login["access_token"].as_str().unwrap();
    let directory = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,allow_agent_delegation) VALUES($1,'Provider broker',$2,'active','closed',true)")
        .bind(directory).bind(format!("https://identity.example.test/directories/{directory}")).execute(&pool).await.unwrap();
    let path = format!("/v1/admin/identity-directories/{directory}/connectors");
    let scopes = json!(["openid", "https://www.googleapis.com/auth/gmail.readonly"]);
    let (status,connector)=business_request(&router,"POST",&path,Some(admin),json!({"name":"Gmail","kind":"google_gmail","client_id":"google-client","client_secret":"provider-secret-canary","enabled":true,"scopes":scopes})).await;
    assert_eq!(status, 200, "{connector}");
    assert!(connector.get("action").is_none());
    assert!(connector.get("action_scope_id").is_none());
    assert!(connector.get("resource_server_id").is_none());
    assert!(!connector.to_string().contains("provider-secret-canary"));
    let id = Uuid::parse_str(connector["id"].as_str().unwrap()).unwrap();
    let resources: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM customer_resource_servers WHERE identity_directory_id=$1",
    )
    .bind(directory)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(resources, 0);
    let saved:Vec<String>=sqlx::query_scalar("SELECT required_scopes FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(id).fetch_one(&pool).await.unwrap();
    assert!(saved.contains(&"https://www.googleapis.com/auth/gmail.readonly".to_owned()));
    assert!(saved.contains(&"openid".to_owned()));

    let update_path = format!("{path}/{id}");
    let updated_scopes = json!([
        "openid",
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/gmail.compose"
    ]);
    let update = json!({"name":"Gmail","kind":"google_gmail","client_id":"google-client","enabled":true,"scopes":updated_scopes,"expected_revision":connector["revision"]});
    let (status, updated) =
        business_request(&router, "PATCH", &update_path, Some(admin), update.clone()).await;
    assert_eq!(status, 200, "{updated}");
    assert!(
        updated["scopes"]
            .as_array()
            .unwrap()
            .contains(&json!("https://www.googleapis.com/auth/gmail.compose"))
    );
    assert_eq!(
        updated["revision"].as_u64(),
        Some(connector["revision"].as_u64().unwrap() + 1)
    );
    assert_eq!(
        business_request(&router, "PATCH", &update_path, Some(admin), update.clone())
            .await
            .0,
        409
    );
    let mut forbidden = update;
    forbidden["expected_revision"] = updated["revision"].clone();
    forbidden["client_id"] = json!("different-provider-application");
    assert_eq!(
        business_request(&router, "PATCH", &update_path, Some(admin), forbidden)
            .await
            .0,
        409
    );
    let audit_count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_administration_audit WHERE identity_directory_id=$1 AND action='connector.configured'").bind(directory).fetch_one(&pool).await.unwrap();
    assert!(audit_count >= 2);
    assert_eq!(business_request(&router,"POST",&path,Some(admin),json!({"name":"Invalid","kind":"google_gmail","client_id":"google-client","enabled":false,"scopes":["openid","read write"]})).await.0,400);
    let (status, list) = business_request(&router, "GET", &path, Some(admin), json!(null)).await;
    assert_eq!(status, 200);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT schema_version FROM customer_installation")
            .fetch_one(&pool)
            .await
            .unwrap(),
        41
    );
    let config = json!({"authorization_url":"https://auth.custom.example.test/authorize","token_url":"https://auth.custom.example.test/token","identity_url":"https://auth.custom.example.test/userinfo","subject_pointer":"/sub","revocation_url":null,"scopes":["provider.documents.read","provider:mail.send"],"authentication":"client_secret_basic"});
    let (status,custom)=business_request(&router,"POST",&path,Some(admin),json!({"name":"Custom service","kind":"oauth2","client_id":"custom-client","client_secret":"custom-secret-canary","configuration":config.to_string(),"enabled":true})).await;
    assert_eq!(status, 200, "{custom}");
    assert_eq!(
        custom["scopes"],
        json!(["provider.documents.read", "provider:mail.send"])
    );
    // Editing scopes must preserve immutable routing and omitted-scope updates.
    let custom_path = format!("{path}/{}", custom["id"].as_str().unwrap());
    let (status, edited) = business_request(
        &router,
        "PATCH",
        &custom_path,
        Some(admin),
        json!({
            "name":"Custom updated", "kind":"oauth2", "client_id":"custom-client",
            "configuration":config.to_string(), "enabled":true,
            "scopes":["provider.updated.read"], "expected_revision":custom["revision"]
        }),
    )
    .await;
    assert_eq!(status, 200, "{edited}");
    assert_eq!(edited["scopes"], json!(["provider.updated.read"]));
    let (status, renamed) = business_request(
        &router,
        "PATCH",
        &custom_path,
        Some(admin),
        json!({
            "name":"Custom renamed", "kind":"oauth2", "client_id":"custom-client",
            "configuration":config.to_string(), "enabled":true,
            "expected_revision":edited["revision"]
        }),
    )
    .await;
    assert_eq!(status, 200, "{renamed}");
    assert_eq!(renamed["scopes"], json!(["provider.updated.read"]));
    let mut changed_routing = config.clone();
    changed_routing["token_url"] = json!("https://different.example.test/token");
    assert_eq!(
        business_request(
            &router,
            "PATCH",
            &custom_path,
            Some(admin),
            json!({
                "name":"Custom renamed", "kind":"oauth2", "client_id":"custom-client",
                "configuration":changed_routing.to_string(), "enabled":true,
                "expected_revision":renamed["revision"]
            })
        )
        .await
        .0,
        409
    );
    // Authorization must use the edited catalog, not the legacy JSON snapshot.
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let customer = seed_customer_session(
        &pool,
        directory,
        Uuid::new_v4(),
        "scope-editor@example.test",
    )
    .await;
    let response = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!(
                    "/v1/identity-directories/{directory}/connections/{}/start",
                    custom["id"].as_str().unwrap()
                ))
                .header("origin", "https://identity.example.test")
                .header("authorization", format!("Bearer {customer}"))
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(
                    "127.0.0.1:44000".parse::<std::net::SocketAddr>().unwrap(),
                ))
                .body(axum::body::Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let authorization = url::Url::parse(body["authorization_url"].as_str().unwrap()).unwrap();
    assert_eq!(
        authorization
            .query_pairs()
            .find(|(key, _)| key == "scope")
            .unwrap()
            .1,
        "provider.updated.read"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_resource_servers WHERE identity_directory_id=$1"
        )
        .bind(directory)
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Router-level backend credential retrieval; response headers are part of the contract.
async fn broker_fixture_request(
    router: &axum::Router,
    directory: Uuid,
    id: Uuid,
    client: Uuid,
    secret: &str,
    token: &str,
) -> (u16, serde_json::Value) {
    use base64::Engine;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/v1/identity-directories/{directory}/provider-authorizations/{id}/access-token"
        ))
        .header("content-type", "application/json")
        .header(
            "authorization",
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{client}:{secret}"))
            ),
        )
        .extension(axum::extract::ConnectInfo(
            "127.0.0.1:44000".parse::<std::net::SocketAddr>().unwrap(),
        ))
        .body(axum::body::Body::from(
            serde_json::json!({"subject_token":token}).to_string(),
        ))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

include!("support/provider_broker_cases.rs");

#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn connector_catalog_search_pages_beyond_one_hundred_and_isolates_directories() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_options(&fixture, false, true, None, true, false).await;
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"catalog owner password"})
        )
        .await
        .0,
        200
    );
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"catalog owner password"}),
    )
    .await;
    let token = login["access_token"].as_str().unwrap();
    let (_, directory) = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"Catalog A"}),
    )
    .await;
    let (_, other) = business_request(
        &router,
        "POST",
        "/v1/admin/identity-directories",
        Some(token),
        json!({"name":"Catalog B"}),
    )
    .await;
    let directory = Uuid::parse_str(directory["id"].as_str().unwrap()).unwrap();
    let other = Uuid::parse_str(other["id"].as_str().unwrap()).unwrap();
    let pool = probe.pool();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id) SELECT $1,gen_random_uuid(),'Production '||n,'google_calendar','catalog-'||n FROM generate_series(1,150) n").bind(directory).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id) SELECT $1,gen_random_uuid(),'Salesforce '||n,'salesforce','salesforce-'||n FROM generate_series(1,10) n").bind(directory).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id) VALUES($1,gen_random_uuid(),'MiXeD Target','google_calendar','other'),($2,gen_random_uuid(),'Retired target','google_calendar','retired')").bind(other).bind(directory).execute(&pool).await.unwrap();
    sqlx::query("UPDATE customer_connector_registrations SET retired=true WHERE identity_directory_id=$1 AND client_id='retired'").bind(directory).execute(&pool).await.unwrap();
    let target:Uuid=sqlx::query_scalar("SELECT id FROM customer_connector_registrations WHERE identity_directory_id=$1 AND kind='google_calendar' AND NOT retired ORDER BY id DESC LIMIT 1").bind(directory).fetch_one(&pool).await.unwrap();
    sqlx::query("UPDATE customer_connector_registrations SET name='MiXeD Target' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(target).execute(&pool).await.unwrap();
    let path = format!("/v1/admin/identity-directories/{directory}/connectors");
    assert_eq!(
        business_request(&router, "GET", &path, Some(token), json!(null))
            .await
            .0,
        503
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{path}?limit=25&q={}", "x".repeat(129)),
            Some(token),
            json!(null)
        )
        .await
        .0,
        400
    );
    let (status, first) = business_request(
        &router,
        "GET",
        &format!("{path}?kind=google_calendar&limit=1"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(status, 200, "{first}");
    assert_ne!(first["items"][0]["id"], target.to_string());
    assert_eq!(first["provider_counts"]["google_calendar"], 150);
    assert_eq!(first["provider_counts"]["salesforce"], 10);
    let parent = first["connected_apps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|app| app["kind"] == "google_calendar")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    assert_eq!(first["items"][0]["connected_app_id"], parent);
    let (status, found) = business_request(
        &router,
        "GET",
        &format!("{path}?kind=google_calendar&q=mixed%20TARGET&limit=25"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(status, 200, "{found}");
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["items"][0]["id"], target.to_string());
    assert!(found["items"][0].get("secret_ciphertext").is_none());
    let (_, found) = business_request(
        &router,
        "GET",
        &format!("{path}?q={target}&limit=25"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["items"][0]["id"], target.to_string());
    let (_, empty) = business_request(
        &router,
        "GET",
        &format!("{path}?q=%25&limit=25"),
        Some(token),
        json!(null),
    )
    .await;
    assert!(empty["items"].as_array().unwrap().is_empty());
    let mut ids = std::collections::BTreeSet::new();
    let mut cursor = String::new();
    loop {
        let (status, page) = business_request(
            &router,
            "GET",
            &format!("{path}?connected_app_id={parent}&limit=17{cursor}"),
            Some(token),
            json!(null),
        )
        .await;
        assert_eq!(status, 200, "{page}");
        assert!(page["items"].as_array().unwrap().len() <= 17);
        for item in page["items"].as_array().unwrap() {
            assert!(ids.insert(item["id"].as_str().unwrap().to_owned()));
        }
        let Some(next) = page["next_cursor"].as_str() else {
            break;
        };
        cursor = format!("&cursor={next}");
    }
    assert_eq!(ids.len(), 150);
    for query in ["limit=0", "limit=101", "kind=untrusted", "cursor=invalid"] {
        assert_eq!(
            business_request(
                &router,
                "GET",
                &format!("{path}?{query}"),
                Some(token),
                json!(null)
            )
            .await
            .0,
            400
        );
    }
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{path}?limit=25"),
            None,
            json!(null)
        )
        .await
        .0,
        401
    );
    let (_, separate) = business_request(
        &router,
        "GET",
        &format!("/v1/admin/identity-directories/{other}/connectors?limit=25&q=mixed"),
        Some(token),
        json!(null),
    )
    .await;
    assert_eq!(separate["items"].as_array().unwrap().len(), 1);
    assert_ne!(separate["items"][0]["id"], target.to_string());
    let foreign_parent = separate["items"][0]["connected_app_id"].as_str().unwrap();
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{path}?connected_app_id={foreign_parent}&limit=25"),
            Some(token),
            json!(null)
        )
        .await
        .0,
        404
    );
    probe.close().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL CREATEDB role"]
async fn connected_app_parent_upgrade_preserves_retired_records_and_custody() {
    let fixture = Fixture::new().await;
    let pool = fixture.control().await;
    let mut previous = sqlx::migrate!("./migrations");
    previous.migrations = std::borrow::Cow::Owned(
        previous
            .iter()
            .filter(|m| m.version < 20261109000200)
            .cloned()
            .collect(),
    );
    previous.run(&pool).await.unwrap();
    let directory = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Upgrade parent','https://identity.example.test/parent','active','closed')").bind(directory).execute(&pool).await.unwrap();
    let calendar = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,enabled,secret_ciphertext,required_scopes) VALUES($1,$2,'Calendar Production','google_calendar','upstream-client',true,decode('aabbcc','hex'),ARRAY['openid'])").bind(directory).bind(calendar).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,enabled,retired) VALUES($1,gen_random_uuid(),'Retired Gmail','google_gmail','retired',false,true),($1,gen_random_uuid(),'Custom','oauth2','custom',false,false)").bind(directory).execute(&pool).await.unwrap();
    let user = Uuid::new_v4();
    let _session =
        seed_customer_session(&pool, directory, user, "parent-upgrade@example.test").await;
    let connection = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,status) VALUES($1,$2,$3,$4,'upstream-account',ARRAY['openid'],'ready')").bind(directory).bind(connection).bind(user).bind(calendar).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connection_credentials(identity_directory_id,connection_id,user_id,generation,access_ciphertext,refresh_ciphertext,expires_at_seconds,state) VALUES($1,$2,$3,1,decode('112233','hex'),decode('445566','hex'),4102444800,'ready')").bind(directory).bind(connection).bind(user).execute(&pool).await.unwrap();
    let before: String = sqlx::query_scalar(
        "SELECT jsonb_agg(to_jsonb(c) ORDER BY id)::text FROM customer_connector_registrations c",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let custody_before:String=sqlx::query_scalar("SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id)::text FROM customer_connection_credentials c").fetch_one(&pool).await.unwrap();
    let connection_before: String = sqlx::query_scalar(
        "SELECT jsonb_agg(to_jsonb(c) ORDER BY id)::text FROM customer_connections c",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let after:String=sqlx::query_scalar("SELECT jsonb_agg(to_jsonb(c)-'connected_app_id' ORDER BY id)::text FROM customer_connector_registrations c").fetch_one(&pool).await.unwrap();
    assert_eq!(before, after);
    assert_eq!(custody_before,sqlx::query_scalar::<_,String>("SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id)::text FROM customer_connection_credentials c").fetch_one(&pool).await.unwrap());
    assert_eq!(
        connection_before,
        sqlx::query_scalar::<_, String>(
            "SELECT jsonb_agg(to_jsonb(c) ORDER BY id)::text FROM customer_connections c"
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_connected_apps WHERE identity_directory_id=$1"
        )
        .bind(directory)
        .fetch_one(&pool)
        .await
        .unwrap(),
        4
    );
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM customer_connector_registrations c JOIN customer_connected_apps a ON (a.identity_directory_id,a.id,a.kind)=(c.identity_directory_id,c.connected_app_id,c.kind)").fetch_one(&pool).await.unwrap(),3);
    let parent:Uuid=sqlx::query_scalar("SELECT connected_app_id FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(calendar).fetch_one(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id) VALUES($1,gen_random_uuid(),'Calendar Sandbox','google_calendar','sandbox')").bind(directory).execute(&pool).await.unwrap();
    let same:bool=sqlx::query_scalar("SELECT bool_and(connected_app_id=$2) FROM customer_connector_registrations WHERE identity_directory_id=$1 AND kind='google_calendar'").bind(directory).bind(parent).fetch_one(&pool).await.unwrap();
    assert!(same);
    assert!(sqlx::query("UPDATE customer_connector_registrations SET name='Reactivated' WHERE identity_directory_id=$1 AND retired").bind(directory).execute(&pool).await.is_err());
    assert!(sqlx::query("INSERT INTO customer_connected_apps(identity_directory_id,id,kind,name) VALUES($1,gen_random_uuid(),'google_calendar','Duplicate')").bind(directory).execute(&pool).await.is_err());
    let other = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'New parent directory','https://identity.example.test/new-parent','active','closed')").bind(other).execute(&pool).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM customer_connected_apps WHERE identity_directory_id=$1"
        )
        .bind(other)
        .fetch_one(&pool)
        .await
        .unwrap(),
        3
    );
    let cross=sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,connected_app_id) VALUES($1,gen_random_uuid(),'Cross directory','google_calendar','cross',$2)").bind(other).bind(parent).execute(&pool).await.unwrap_err();
    assert_eq!(
        cross.as_database_error().unwrap().constraint(),
        Some("configuration_connected_app_fk")
    );
    let mismatch=sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,connected_app_id) VALUES($1,gen_random_uuid(),'Wrong kind','google_gmail','wrong',$2)").bind(directory).bind(parent).execute(&pool).await.unwrap_err();
    assert_eq!(
        mismatch.as_database_error().unwrap().constraint(),
        Some("configuration_connected_app_fk")
    );
    let first=sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id) VALUES($1,gen_random_uuid(),'Custom one','oauth2','custom-one')").bind(other).execute(&pool);
    let second=sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id) VALUES($1,gen_random_uuid(),'Custom two','oauth2','custom-two')").bind(other).execute(&pool);
    let (first, second) = tokio::join!(first, second);
    first.unwrap();
    second.unwrap();
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(DISTINCT connected_app_id) FROM customer_connector_registrations WHERE identity_directory_id=$1 AND kind='oauth2'").bind(other).fetch_one(&pool).await.unwrap(),1);
    probe.close().await;
}

/// Directory controls are safe policy changes, not merely hidden password forms.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn authentication_methods_password_policy_enforces_api_and_no_lockout() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_options(&fixture, true, false, None, false, true).await;
    let pool = probe.pool();
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(business_request(&router,"POST","/v1/admin/me/password",login["access_token"].as_str(),json!({"current_password":" correct café ","new_password":"methods fixture owner password"})).await.0,200);
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"methods fixture owner password"}),
    )
    .await;
    let admin = login["access_token"].as_str().unwrap();
    let directory = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Methods',$2,'active','open')").bind(directory).bind(format!("https://identity.example.test/{directory}")).execute(&pool).await.unwrap();
    let base = format!("/v1/admin/identity-directories/{directory}");
    let public = format!("/v1/identity-directories/{directory}");
    let state = business_request(
        &router,
        "GET",
        &format!("{base}/authentication-methods"),
        Some(admin),
        json!(null),
    )
    .await;
    assert_eq!(state.0, 200);
    assert_eq!(state.1["passwords_allowed"], true);
    assert_eq!(state.1["passkeys_configured"], true);
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{base}/authentication-methods"),
            None,
            json!(null)
        )
        .await
        .0,
        401
    );
    // A read-only directory delegate can inspect policy but cannot submit proposals.
    {
        use identity_core_application::ports::opaque_token::{
            OpaqueTokenProtector, TokenContext, TokenPurpose,
        };
        use identity_core_application::session::token::SessionToken;
        use identity_core_domain::identity::{IdentityId, IdentityScope};
        let delegate = Uuid::new_v4();
        let session = Uuid::new_v4();
        let secret = "read-only-methods-fixture";
        sqlx::query("INSERT INTO customer_administrators(id,normalized_identifier,display_name,status,must_rotate_credential) VALUES($1,'reader@example.test','Reader','active',false)").bind(delegate).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,permissions) VALUES($1,$2,$3,ARRAY['directory.read'])").bind(Uuid::new_v4()).bind(delegate).bind(directory).execute(&pool).await.unwrap();
        let verifier = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[1; 32])
            .derive(
                TokenContext {
                    scope: IdentityScope::Management,
                    subject: IdentityId::from_uuid(delegate),
                    purpose: TokenPurpose::Session,
                },
                &SessionToken::new(secret.into()).unwrap(),
            );
        let now = jiff::Timestamp::now().as_second();
        sqlx::query("INSERT INTO customer_administrator_sessions(id,administrator_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,1,$4,$5)").bind(session).bind(delegate).bind(verifier.expose_bytes().as_slice()).bind(now-1).bind(now+3600).execute(&pool).await.unwrap();
        let token = format!("{session}.{secret}");
        assert_eq!(
            business_request(
                &router,
                "GET",
                &format!("{base}/authentication-methods"),
                Some(&token),
                json!(null)
            )
            .await
            .0,
            200
        );
        assert_eq!(
            business_request(
                &router,
                "POST",
                &format!("{base}/passkey-policy/preview"),
                Some(&token),
                json!({"expected_revision":1,"allow_passkeys":true,"require_passkey":false})
            )
            .await
            .0,
            403
        );
        assert_eq!(
            business_request(
                &router,
                "GET",
                &format!(
                    "/v1/admin/identity-directories/{}/authentication-methods",
                    Uuid::new_v4()
                ),
                Some(&token),
                json!(null)
            )
            .await
            .0,
            404
        );
    }
    // Even an empty directory cannot disable every configured method.
    let disable_all = json!({"expected_revision":1,"allow_passwords":false,"allow_passkeys":false,"require_passkey":false});
    let preview = business_request(
        &router,
        "POST",
        &format!("{base}/passkey-policy/preview"),
        Some(admin),
        disable_all.clone(),
    )
    .await;
    assert_eq!(preview.0, 200);
    assert!(
        preview.1["blockers"]
            .as_array()
            .unwrap()
            .contains(&json!("no_authentication_methods"))
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{base}/passkey-policy/apply"),
            Some(admin),
            disable_all
        )
        .await
        .0,
        409
    );
    let user = Uuid::new_v4();
    let old_session = seed_customer_session(&pool, directory, user, "methods@example.test").await;
    let phc = "$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$oFkS6x+j8fdxtR+JYtrsR19UnVXIfbJketZ05AOMe8Q";
    sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash) VALUES($1,$2,$3)").bind(directory).bind(user).bind(phc).execute(&pool).await.unwrap();
    // A configured passkey route alone cannot replace this customer's password.
    let proposal = json!({"expected_revision":1,"allow_passwords":false,"allow_passkeys":true,"require_passkey":false});
    let preview = business_request(
        &router,
        "POST",
        &format!("{base}/passkey-policy/preview"),
        Some(admin),
        proposal.clone(),
    )
    .await;
    assert!(
        preview.1["blockers"]
            .as_array()
            .unwrap()
            .contains(&json!("customers_would_lose_access"))
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{base}/passkey-policy/apply"),
            Some(admin),
            proposal.clone()
        )
        .await
        .0,
        409
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{base}/authentication-methods"),
            Some(&old_session),
            json!(null)
        )
        .await
        .0,
        401
    );
    // Seed only public credential metadata for policy accounting; crypto has separate signed tests.
    sqlx::query("INSERT INTO customer_passkey_users(identity_directory_id,user_id,user_handle) VALUES($1,$2,$3)").bind(directory).bind(user).bind(Uuid::new_v4()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkeys(identity_directory_id,id,user_id,credential_id,public_credential,name,status,counter,backup_eligible,backup_state) VALUES($1,$2,$3,$4,$5,'Policy key','active',1,true,true)").bind(directory).bind(Uuid::new_v4()).bind(user).bind(vec![7u8;32]).bind(vec![8u8;32]).execute(&pool).await.unwrap();
    let preview = business_request(
        &router,
        "POST",
        &format!("{base}/passkey-policy/preview"),
        Some(admin),
        proposal.clone(),
    )
    .await;
    assert_eq!(preview.1["blockers"], json!([]), "{}", preview.1);
    let applied = business_request(
        &router,
        "POST",
        &format!("{base}/passkey-policy/apply"),
        Some(admin),
        proposal.clone(),
    )
    .await;
    assert_eq!(applied.0, 200, "{}", applied.1);
    assert_eq!(applied.1["passwords_allowed"], false);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{base}/passkey-policy/apply"),
            Some(admin),
            proposal
        )
        .await
        .0,
        409
    );
    let options = business_request(
        &router,
        "GET",
        &format!("{public}/auth/options"),
        None,
        json!(null),
    )
    .await;
    assert_eq!(options.1["passwords_allowed"], false);
    assert_eq!(options.1["passkeys_allowed"], true);
    assert_eq!(options.1["passkey_required"], false);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/auth/login"),
            None,
            json!({"identifier":"methods@example.test","password":" correct café "})
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{public}/me"),
            Some(&old_session),
            json!(null)
        )
        .await
        .0,
        401
    );
    assert_eq!(business_request(&router,"POST",&format!("{public}/auth/signup"),None,json!({"identifier":"forbidden-methods@example.test","display_name":"Blocked","password":"new fixture password"})).await.0,200);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM customer_user_identifiers WHERE identity_directory_id=$1 AND normalized_identifier='forbidden-methods@example.test'").bind(directory).fetch_one(&pool).await.unwrap(),0);
    assert_eq!(sqlx::query_scalar::<_,String>("SELECT password_hash FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2").bind(directory).bind(user).fetch_one(&pool).await.unwrap(),phc);
    // Re-enable passwords without replacing credentials or weakening the passkey flag.
    let restored = business_request(&router,"POST",&format!("{base}/passkey-policy/apply"),Some(admin),json!({"expected_revision":2,"allow_passwords":true,"allow_passkeys":true,"require_passkey":false})).await;
    assert_eq!(restored.0, 200, "{}", restored.1);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{public}/auth/login"),
            None,
            json!({"identifier":"methods@example.test","password":" correct café "})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/login",
            None,
            json!({"identifier":"owner@example.test","password":"methods fixture owner password"})
        )
        .await
        .0,
        200
    );
    probe.close().await;
    fixture.cleanup().await;
}

/// Upgrading an adopted passkey directory preserves credentials and policy defaults.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn authentication_methods_upgrade_preserves_adopted_credentials() {
    let fixture = Fixture::new().await;
    let pool = fixture.control().await;
    let mut old = sqlx::migrate!("./migrations");
    old.migrations = std::borrow::Cow::Owned(
        old.iter()
            .filter(|migration| migration.version < 20261114000100)
            .cloned()
            .collect(),
    );
    old.run(&pool).await.unwrap();
    let directory = Uuid::new_v4();
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,passkeys_allowed,passkey_required) VALUES($1,'Adopted','https://existing.example.test','active','open',true,true)").bind(directory).execute(&pool).await.unwrap();
    seed_customer_session(&pool, directory, user, "adopted@example.test").await;
    sqlx::query("INSERT INTO customer_user_credentials(identity_directory_id,user_id,password_hash,revision) VALUES($1,$2,'preserved-fixture-phc',3)").bind(directory).bind(user).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_passkey_users(identity_directory_id,user_id,user_handle) VALUES($1,$2,$3)").bind(directory).bind(user).bind(Uuid::new_v4()).execute(&pool).await.unwrap();
    let key = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_passkeys(identity_directory_id,id,user_id,credential_id,public_credential,name,status,counter,backup_eligible,backup_state) VALUES($1,$2,$3,$4,$5,'Existing key','active',1,true,true)").bind(directory).bind(key).bind(user).bind(vec![5u8;32]).bind(vec![6u8;32]).execute(&pool).await.unwrap();
    let checksums: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let policy: (bool,bool,bool,i64) = sqlx::query_as("SELECT passwords_allowed,passkeys_allowed,passkey_required,revision FROM identity_directories WHERE id=$1").bind(directory).fetch_one(&pool).await.unwrap();
    assert_eq!(policy, (true, true, true, 1));
    let password: (String,i64) = sqlx::query_as("SELECT password_hash,revision FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2").bind(directory).bind(user).fetch_one(&pool).await.unwrap();
    assert_eq!(password, ("preserved-fixture-phc".into(), 3));
    let key_data: Vec<u8> = sqlx::query_scalar("SELECT public_credential FROM customer_passkeys WHERE identity_directory_id=$1 AND id=$2 AND status='active'").bind(directory).bind(key).fetch_one(&pool).await.unwrap();
    assert_eq!(key_data, vec![6u8; 32]);
    let after: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT checksum FROM _sqlx_migrations WHERE version<20261114000100 ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(checksums, after);
    pool.close().await;
    fixture.cleanup().await;
}

/// Dependency identities are directory scoped and preview never commits policy.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn authentication_methods_application_blockers_are_scoped_and_actionable() {
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_options(&fixture, true, false, None, false, true).await;
    let pool = probe.pool();
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/me/password",
            login["access_token"].as_str(),
            json!({"current_password":" correct café ","new_password":"blockers fixture password"})
        )
        .await
        .0,
        200
    );
    let (_, login) = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"blockers fixture password"}),
    )
    .await;
    let admin = login["access_token"].as_str().unwrap();
    let directory = Uuid::new_v4();
    let foreign = Uuid::new_v4();
    for id in [directory, foreign] {
        sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy,passkeys_allowed) VALUES($1,'Blockers',$2,'active','open',true)").bind(id).bind(format!("https://identity.example.test/{id}")).execute(&pool).await.unwrap();
    }
    let app = Uuid::new_v4();
    let foreign_app = Uuid::new_v4();
    for (dir, client, name, required, retired) in [
        (directory, app, "Sales Genie", true, false),
        (foreign, foreign_app, "Foreign private app", true, false),
        (directory, Uuid::new_v4(), "Retired app", true, true),
        (directory, Uuid::new_v4(), "Optional app", false, false),
    ] {
        sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes,passkey_required,retired) VALUES($1,$2,$3,'none',true,true,false,true,false,ARRAY['https://rp.example.test/callback'],'{}',ARRAY['openid'],$4,$5)").bind(dir).bind(client).bind(name).bind(required).bind(retired).execute(&pool).await.unwrap();
    }
    let base = format!("/v1/admin/identity-directories/{directory}");
    let proposal = json!({"expected_revision":1,"allow_passwords":true,"allow_passkeys":false,"require_passkey":false});
    let (status, preview) = business_request(
        &router,
        "POST",
        &format!("{base}/passkey-policy/preview"),
        Some(admin),
        proposal.clone(),
    )
    .await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["blocking_application_count"], 1);
    assert_eq!(
        preview["blocking_applications"],
        json!([{"id":app,"name":"Sales Genie"}])
    );
    assert_eq!(preview["can_read_applications"], true);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{base}/passkey-policy/apply"),
            Some(admin),
            proposal
        )
        .await
        .0,
        409
    );
    assert_eq!(
        sqlx::query_scalar::<_, (bool, i64)>(
            "SELECT (passkeys_allowed,revision) FROM identity_directories WHERE id=$1"
        )
        .bind(directory)
        .fetch_one(&pool)
        .await
        .unwrap(),
        (true, 1)
    );
    let (status, policy) = business_request(
        &router,
        "GET",
        &format!("{base}/authentication-methods?client_id={app}"),
        Some(admin),
        json!(null),
    )
    .await;
    assert_eq!(status, 200, "{policy}");
    assert_eq!(policy["passkey_required"], true);
    assert_eq!(policy["revision"], 1);
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{base}/authentication-methods?client_id={foreign_app}"),
            Some(admin),
            json!(null)
        )
        .await
        .0,
        404
    );
    // A directory-only delegate still sees the blocker count, not unauthorized app names.
    {
        use identity_core_application::{
            ports::opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
            session::token::SessionToken,
        };
        use identity_core_domain::identity::{IdentityId, IdentityScope};
        let delegate = Uuid::new_v4();
        let session = Uuid::new_v4();
        let secret = "blockers-delegate-fixture";
        sqlx::query("INSERT INTO customer_administrators(id,normalized_identifier,display_name,status,must_rotate_credential) VALUES($1,'blocker-reader@example.test','Reader','active',false)").bind(delegate).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO customer_administrator_grants(id,administrator_id,identity_directory_id,permissions) VALUES($1,$2,$3,ARRAY['directory.read','directory.write'])").bind(Uuid::new_v4()).bind(delegate).bind(directory).execute(&pool).await.unwrap();
        let verifier = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[1; 32])
            .derive(
                TokenContext {
                    scope: IdentityScope::Management,
                    subject: IdentityId::from_uuid(delegate),
                    purpose: TokenPurpose::Session,
                },
                &SessionToken::new(secret.into()).unwrap(),
            );
        let now = jiff::Timestamp::now().as_second();
        sqlx::query("INSERT INTO customer_administrator_sessions(id,administrator_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,1,$4,$5)").bind(session).bind(delegate).bind(verifier.expose_bytes().as_slice()).bind(now-1).bind(now+3600).execute(&pool).await.unwrap();
        let token = format!("{session}.{secret}");
        let (status, redacted) = business_request(
            &router,
            "POST",
            &format!("{base}/passkey-policy/preview"),
            Some(&token),
            json!({"expected_revision":1,"allow_passkeys":false,"require_passkey":false}),
        )
        .await;
        assert_eq!(status, 200, "{redacted}");
        assert_eq!(redacted["can_read_applications"], false);
        assert_eq!(redacted["blocking_applications"], json!([]));
        assert_eq!(redacted["blocking_application_count"], 1);
        assert_eq!(
            business_request(
                &router,
                "GET",
                &format!("{base}/authentication-methods?client_id={app}"),
                Some(&token),
                json!(null)
            )
            .await
            .0,
            403
        );
    }
    let applied = business_request(
        &router,
        "POST",
        &format!("{base}/passkey-policy/apply"),
        Some(admin),
        json!({"client_id":app,"expected_revision":1,"require_passkey":false}),
    )
    .await;
    assert_eq!(applied.0, 200, "{}", applied.1);
    let (_, review) = business_request(
        &router,
        "POST",
        &format!("{base}/passkey-policy/preview"),
        Some(admin),
        json!({"expected_revision":1,"allow_passkeys":false,"require_passkey":false}),
    )
    .await;
    assert_eq!(review["blocking_applications"], json!([]));
    assert_eq!(review["blocking_application_count"], 0);
    probe.close().await;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires CUSTOMER_TEST_DATABASE_URL and CREATEDB"]
async fn ovh_identity_is_pinned_without_rotating_existing_local_data() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let fixture = Fixture::new().await;
    let probe = PostgresProbe::initialize(&fixture.config(), measurements())
        .await
        .unwrap();
    let mut settings = std::collections::HashMap::from([
        ("CUSTOMER_DATABASE_URL", fixture.url.clone()),
        ("CUSTOMER_PUBLIC_ORIGIN", "https://api.example.test".into()),
        (
            "CUSTOMER_ADMIN_SESSION_KEY",
            URL_SAFE_NO_PAD.encode([1; 32]),
        ),
        ("CUSTOMER_USER_SESSION_KEY", URL_SAFE_NO_PAD.encode([2; 32])),
        ("CUSTOMER_SIGNING_BACKEND", "ovh_kms".into()),
        ("CUSTOMER_VAULT_BACKEND", "ovh_kms".into()),
        (
            "CUSTOMER_AUTH_UI_ORIGIN",
            "https://demo.example.test".into(),
        ),
        (
            "CUSTOMER_OVH_KMS_ENDPOINT",
            "https://ap-south-mum.okms.ovh.net".into(),
        ),
        ("CUSTOMER_OVH_KMS_DOMAIN", Uuid::from_u128(10).to_string()),
        (
            "CUSTOMER_OVH_KMS_WRAPPING_KEY",
            Uuid::from_u128(11).to_string(),
        ),
        (
            "CUSTOMER_OVH_KMS_SIGNING_KEYS",
            Uuid::from_u128(12).to_string(),
        ),
        (
            "CUSTOMER_OVH_VAULT_WRAPPING_KEY",
            Uuid::from_u128(13).to_string(),
        ),
        (
            "CUSTOMER_OVH_KMS_CERTIFICATE_FILE",
            "/fixture/not-read.crt".into(),
        ),
        (
            "CUSTOMER_OVH_KMS_PRIVATE_KEY_FILE",
            "/fixture/not-read.key".into(),
        ),
    ]);
    let config = Config::parse(|key| settings.get(key).cloned()).unwrap();
    customer_identity_adapters::ovh_config::pin(&probe.pool(), &config)
        .await
        .unwrap();
    customer_identity_adapters::ovh_config::pin(&probe.pool(), &config)
        .await
        .unwrap();
    settings.insert(
        "CUSTOMER_PUBLIC_ORIGIN",
        "https://changed.example.test".into(),
    );
    let changed = Config::parse(|key| settings.get(key).cloned()).unwrap();
    assert!(
        customer_identity_adapters::ovh_config::pin(&probe.pool(), &changed)
            .await
            .is_err()
    );
    assert!(
        customer_identity_adapters::ovh_config::pin(&probe.pool(), &fixture.config())
            .await
            .is_err()
    );
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT identity FROM customer_remote_runtime_identity")
            .fetch_one(&probe.pool())
            .await
            .unwrap();
    assert_eq!(stored["public_origin"], "https://api.example.test");
    probe.close().await;
    fixture.cleanup().await;
}

/// Losing a bootstrap handoff before rotation still requires a product recovery proof.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn administrator_recovery_before_initial_rotation() {
    use customer_identity_adapters::{
        delivery_store::PgDeliveryQueue,
        identity_store::PgIdentityStore,
        mail::{EncryptedMailDelivery, LocalMailCapture},
    };
    use customer_identity_application::delivery::{DeliveryPurpose, DeliveryWorker};
    use identity_core_adapters::envelope::LocalSecretEnvelope;
    use serde_json::json;
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_configured(&fixture, true).await;
    let pool = probe.pool();
    let capture = LocalMailCapture::default();
    let worker = DeliveryWorker::new(
        PgDeliveryQueue::new(PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32])),
        EncryptedMailDelivery::new(LocalSecretEnvelope::new(&[4; 32]).unwrap(), capture.clone()),
    );
    let old_login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(old_login.0, 200);
    let old_token = old_login.1["access_token"].as_str().unwrap();
    let before =
        business_request(&router, "GET", "/v1/admin/me", Some(old_token), json!(null)).await;
    // A never-rotated administrator cannot read the normal profile yet.
    assert_eq!(before.0, 403);
    let must_rotate: bool = sqlx::query_scalar("SELECT must_rotate_credential FROM customer_administrators WHERE normalized_identifier='owner@example.test'")
        .fetch_one(&pool).await.unwrap();
    assert!(must_rotate);
    // Initial credentials still cannot perform administration before rotation.
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/identity-directories",
            Some(old_token),
            json!({"name":"Blocked"})
        )
        .await
        .0,
        403
    );
    let recovery = business_request(
        &router,
        "POST",
        "/v1/admin/auth/recovery",
        None,
        json!({"identifier":"owner@example.test"}),
    )
    .await;
    assert_eq!(recovery.0, 200);
    assert_eq!(
        recovery,
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/recovery",
            None,
            json!({"identifier":"unknown@example.test"})
        )
        .await
    );
    assert_eq!(worker.run_batch().await.unwrap().delivered, 1);
    let proof = capture.take().unwrap().pop().unwrap();
    assert_eq!(proof.purpose, DeliveryPurpose::AdministratorRecovery);
    let complete =
        json!({"token":proof.token.expose_secret(),"new_password":"recovered bootstrap password"});
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/recovery/complete",
            None,
            complete.clone()
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/recovery/complete",
            None,
            complete
        )
        .await
        .0,
        401
    );
    assert_eq!(
        business_request(&router, "GET", "/v1/admin/me", Some(old_token), json!(null))
            .await
            .0,
        401
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            "/v1/admin/auth/login",
            None,
            json!({"identifier":"owner@example.test","password":" correct café "})
        )
        .await
        .0,
        401
    );
    let login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":"recovered bootstrap password"}),
    )
    .await;
    assert_eq!(login.0, 200);
    let me = business_request(
        &router,
        "GET",
        "/v1/admin/me",
        login.1["access_token"].as_str(),
        json!(null),
    )
    .await;
    assert_eq!(me.0, 200);
    let must_rotate: bool = sqlx::query_scalar("SELECT must_rotate_credential FROM customer_administrators WHERE normalized_identifier='owner@example.test'")
        .fetch_one(&pool).await.unwrap();
    assert!(!must_rotate);
    pool.close().await;
    drop(probe);
    fixture.cleanup().await;
}
