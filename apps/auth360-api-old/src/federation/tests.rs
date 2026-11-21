use sqlx::PgPool;

#[sqlx::test(migrations = "./migrations")]
async fn identity_context_and_provider_revocation_are_enforced_in_sql(pool: PgPool) {
    for n in [1, 2] {
        sqlx::query("INSERT INTO realms(id,slug,name,issuer,security_config) VALUES($1,$2,'Federation',$3,'{}')")
            .bind(format!("rlm_oidc{n}")).bind(format!("oidc{n}")).bind(format!("https://example.test/realms/oidc{n}"))
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO realm_users(id,realm_id,display_name,status) VALUES($1,$2,'User','active')")
            .bind(format!("rusr_oidc{n}")).bind(format!("rlm_oidc{n}")).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO realm_login_providers(id,realm_id,name,kind,issuer,client_id,enabled) VALUES($1,$2,'Provider','custom','https://provider.example','client',TRUE)")
            .bind(format!("prv_oidc{n}")).bind(format!("rlm_oidc{n}")).execute(&pool).await.unwrap();
    }
    sqlx::query("INSERT INTO realm_external_identities(id,realm_id,realm_user_id,provider_id,issuer,subject) VALUES('ext_one','rlm_oidc1','rusr_oidc1','prv_oidc1','https://provider.example','subject')").execute(&pool).await.unwrap();
    assert!(sqlx::query("INSERT INTO realm_external_identities(id,realm_id,realm_user_id,provider_id,issuer,subject) VALUES('ext_foreign','rlm_oidc1','rusr_oidc2','prv_oidc1','https://provider.example','other')").execute(&pool).await.is_err());
    assert!(sqlx::query("INSERT INTO realm_external_identities(id,realm_id,realm_user_id,provider_id,issuer,subject) VALUES('ext_duplicate','rlm_oidc1','rusr_oidc1','prv_oidc1','https://provider.example','subject')").execute(&pool).await.is_err());
    sqlx::query("INSERT INTO realm_user_sessions(id,realm_id,realm_user_id,handle_verifier,authentication_method,external_identity_id,amr,security_revision,expires_at) VALUES('russ_oidc','rlm_oidc1','rusr_oidc1',decode(repeat('01',32),'hex'),'oidc','ext_one',ARRAY['oidc'],1,NOW()+interval '1 hour')").execute(&pool).await.unwrap();
    assert!(sqlx::query("UPDATE realm_user_sessions SET realm_id='rlm_oidc2',realm_user_id='rusr_oidc2' WHERE id='russ_oidc'").execute(&pool).await.is_err());
    sqlx::query("UPDATE realm_login_providers SET enabled=FALSE WHERE id='prv_oidc1'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT revoked_at IS NOT NULL FROM realm_user_sessions WHERE id='russ_oidc'"
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    assert!(
        sqlx::query(
            "UPDATE realm_login_providers SET issuer='https://other.example' WHERE id='prv_oidc1'"
        )
        .execute(&pool)
        .await
        .is_err()
    );
}

use super::{
    protocol::{Transport, TransportError},
    providers::Context,
    service::{Complete, Start},
};
use crate::{AppState, config::SecurityConfig, contracts::secrets::SecretInput};
use openidconnect::{
    Audience, EmptyAdditionalClaims, EndUserEmail, IssuerUrl, JsonWebKeyId, Nonce,
    PrivateSigningKey, StandardClaims, SubjectIdentifier,
    core::{CoreIdToken, CoreIdTokenClaims, CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey},
};
use serde_json::json;
use std::sync::{Arc, Mutex};

struct Fixture {
    issuer: String,
    exchange: Mutex<Option<(String, String)>>,
}
impl Fixture {
    fn key() -> CoreRsaPrivateSigningKey {
        CoreRsaPrivateSigningKey::from_pem(
            include_str!("../../tests/fixtures/oidc-test-only.pem"),
            Some(JsonWebKeyId::new("test-only".into())),
        )
        .unwrap()
    }
    fn authorize(&self, url: &str, failure: &str) -> String {
        let url = url::Url::parse(url).unwrap();
        let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["response_type"], "code");
        let now = chrono::Utc::now();
        let claims = CoreIdTokenClaims::new(
            IssuerUrl::new(if failure == "issuer" {
                "https://wrong.example".into()
            } else {
                self.issuer.clone()
            })
            .unwrap(),
            vec![Audience::new(
                if failure == "audience" {
                    "other"
                } else {
                    "client"
                }
                .into(),
            )],
            now + chrono::Duration::seconds(if failure == "expired" { -60 } else { 300 }),
            now + chrono::Duration::seconds(if failure == "future" { 3600 } else { 0 }),
            StandardClaims::new(SubjectIdentifier::new("subject-one".into()))
                .set_email(Some(EndUserEmail::new("external@example.test".into())))
                .set_email_verified(Some(failure != "unverified")),
            EmptyAdditionalClaims {},
        )
        .set_nonce(Some(Nonce::new(if failure == "nonce" {
            "wrong".into()
        } else {
            params["nonce"].clone()
        })));
        let mut token = CoreIdToken::new(
            claims,
            &Self::key(),
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            None,
            None,
        )
        .unwrap()
        .to_string();
        if failure == "signature" {
            let start = token.rfind('.').unwrap() + 1;
            let replacement = if &token[start..start + 1] == "A" {
                "B"
            } else {
                "A"
            };
            token.replace_range(start..start + 1, replacement);
        }
        *self.exchange.lock().unwrap() = Some((token, params["code_challenge"].clone()));
        params["state"].clone()
    }
}
#[async_trait::async_trait]
impl Transport for Fixture {
    async fn request(
        &self,
        r: openidconnect::HttpRequest,
    ) -> Result<openidconnect::HttpResponse, TransportError> {
        let uri = r.uri().to_string();
        let value = if uri.ends_with("/.well-known/openid-configuration") {
            json!({"issuer":self.issuer,"authorization_endpoint":format!("{}/authorize",self.issuer),"token_endpoint":format!("{}/token",self.issuer),"jwks_uri":format!("{}/jwks",self.issuer),"response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],"token_endpoint_auth_methods_supported":if self.issuer.contains("microsoftonline") {vec!["client_secret_post"]}else{vec!["client_secret_basic"]}})
        } else if uri.ends_with("/jwks") {
            json!({"keys":[Self::key().as_verification_key()]})
        } else if uri.ends_with("/token") {
            use base64::Engine;
            use sha2::Digest;
            let params: std::collections::HashMap<_, _> =
                url::form_urlencoded::parse(r.body()).into_owned().collect();
            if self.issuer.contains("microsoftonline") {
                assert!(
                    r.headers().get("authorization").is_none(),
                    "Microsoft fixture permits client_secret_post only"
                );
            }
            if let Some(secret) = params.get("client_secret") {
                assert_eq!(secret, "sentinel-provider-secret");
            }
            let (token, challenge) = self.exchange.lock().unwrap().take().ok_or(TransportError)?;
            if params.get("code").map(String::as_str) != Some("fixture-code")
                || base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(
                    params
                        .get("code_verifier")
                        .ok_or(TransportError)?
                        .as_bytes(),
                )) != challenge
            {
                return Err(TransportError);
            }
            json!({"access_token":"upstream-never-exposed","token_type":"Bearer","id_token":token})
        } else {
            return Err(TransportError);
        };
        Ok(openidconnect::http::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&value).unwrap())
            .unwrap())
    }
}
fn binding() -> String {
    "browser-binding-with-more-than-thirty-two-bytes".into()
}
fn start_input(intent: &str) -> Start {
    Start {
        provider_id: "idp_fixture".into(),
        browser_binding: SecretInput(binding()),
        intent: intent.into(),
        session_handle: None,
        interaction: None,
        tenant_name: Some("My Tenant".into()),
    }
}
fn complete_input(state: String) -> Complete {
    Complete {
        state: SecretInput(state),
        browser_binding: SecretInput(binding()),
        code: SecretInput("fixture-code".into()),
        session_handle: None,
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn management_external_signup_checks_signed_claims_browser_binding_and_replay(pool: PgPool) {
    let fixture = Arc::new(Fixture {
        issuer: "https://accounts.google.com".into(),
        exchange: Mutex::new(None),
    });
    let mut state = AppState::from_config(pool.clone(), SecurityConfig::for_tests("oidc"));
    state.federation_http = fixture.clone();
    sqlx::query("INSERT INTO management_login_providers(id,name,kind,issuer,client_id,enabled,allow_signup) VALUES('idp_fixture','Google','google','https://accounts.google.com','client',TRUE,TRUE)").execute(&pool).await.unwrap();
    for failure in [
        "nonce",
        "issuer",
        "audience",
        "expired",
        "future",
        "signature",
        "unverified",
    ] {
        let started = super::service::start(&state, Context::default(), start_input("signup"))
            .await
            .unwrap();
        let token = fixture.authorize(&started.authorization_url, failure);
        assert!(
            super::service::complete(&state, Context::default(), complete_input(token))
                .await
                .is_err(),
            "{failure}"
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    let started = super::service::start(&state, Context::default(), start_input("signup"))
        .await
        .unwrap();
    let token = fixture.authorize(&started.authorization_url, "");
    let mut wrong = complete_input(token.clone());
    wrong.browser_binding = SecretInput("different-browser".into());
    assert!(
        super::service::complete(&state, Context::default(), wrong)
            .await
            .is_err()
    );
    let result =
        super::service::complete(&state, Context::default(), complete_input(token.clone()))
            .await
            .unwrap();
    assert!(result.session_handle.starts_with("mss."));
    assert!(
        super::service::complete(&state, Context::default(), complete_input(token))
            .await
            .is_err()
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM user_credentials")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    let methods = super::account::methods(
        &state,
        Context::default(),
        super::account::Proof {
            session_handle: SecretInput(result.session_handle),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::to_value(methods).unwrap()["password_setup_recommended"],
        true
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM tenant_user_mappings WHERE membership_role='owner'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn realm_external_sessions_are_password_independent_and_plane_isolated(pool: PgPool) {
    for (n, issuer, kind) in [
        (
            1,
            "https://login.microsoftonline.com/test-tenant/v2.0",
            "microsoft",
        ),
        (2, "https://custom.example", "custom"),
    ] {
        let realm = format!("rlm_fixture{n}");
        sqlx::query("INSERT INTO realms(id,slug,name,issuer,security_config) VALUES($1,replace($1,'_','-'),'Fixture','https://auth.example/' || $1,'{}')").bind(&realm).execute(&pool).await.unwrap();
        let provider_id = format!("idp_fixture{n}");
        sqlx::query("INSERT INTO realm_login_providers(id,realm_id,name,kind,issuer,client_id,enabled,allow_signup) VALUES($1,$2,'Fixture',$3,$4,'client',TRUE,TRUE)").bind(&provider_id).bind(&realm).bind(kind).bind(issuer).execute(&pool).await.unwrap();
        let fixture = Arc::new(Fixture {
            issuer: issuer.into(),
            exchange: Mutex::new(None),
        });
        let mut s = AppState::from_config(pool.clone(), SecurityConfig::for_tests("oidc"));
        s.federation_http = fixture.clone();
        let p = Context {
            realm_id: Some(realm.clone()),
            ..Default::default()
        };
        let mut input = start_input("login");
        input.provider_id = provider_id.clone();
        input.tenant_name = None;
        let started = super::service::start(&s, p.clone(), input).await.unwrap();
        let token = fixture.authorize(&started.authorization_url, "");
        assert!(
            super::service::complete(&s, Context::default(), complete_input(token.clone()))
                .await
                .is_err()
        );
        let result = super::service::complete(&s, p, complete_input(token))
            .await
            .unwrap();
        assert!(
            crate::realm_authentication::resolve_session(&s, &result.session_handle)
                .await
                .is_ok()
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM realm_user_credentials WHERE realm_id=$1"
            )
            .bind(&realm)
            .fetch_one(&pool)
            .await
            .unwrap(),
            0
        );
        sqlx::query("UPDATE realm_login_providers SET enabled=FALSE WHERE id=$1")
            .bind(provider_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            crate::realm_authentication::resolve_session(&s, &result.session_handle)
                .await
                .is_err()
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
}

/// The downstream protocol suite drives the same signed upstream callback as browser login.
pub(crate) async fn external_oauth_login(
    s: &mut AppState,
    realm: &str,
    user: &str,
    interaction: &str,
) -> String {
    let issuer = "https://accounts.google.com";
    sqlx::query("INSERT INTO realm_login_providers(id,realm_id,name,kind,issuer,client_id,enabled) VALUES('idp_oauth',$1,'Google','google',$2,'client',TRUE)")
        .bind(realm).bind(issuer).execute(s.db()).await.unwrap();
    sqlx::query("INSERT INTO realm_external_identities(id,realm_id,realm_user_id,provider_id,issuer,subject) VALUES('ext_oauth',$1,$2,'idp_oauth',$3,'subject-one')")
        .bind(realm).bind(user).bind(issuer).execute(s.db()).await.unwrap();
    sqlx::query("DELETE FROM realm_user_credentials WHERE realm_id=$1 AND realm_user_id=$2")
        .bind(realm)
        .bind(user)
        .execute(s.db())
        .await
        .unwrap();
    let fixture = Arc::new(Fixture {
        issuer: issuer.into(),
        exchange: Mutex::new(None),
    });
    s.federation_http = fixture.clone();
    let p = Context {
        realm_id: Some(realm.into()),
        ..Default::default()
    };
    let mut input = start_input("login");
    input.provider_id = "idp_oauth".into();
    input.tenant_name = None;
    input.interaction = Some(SecretInput(interaction.into()));
    let start = super::service::start(s, p.clone(), input).await.unwrap();
    let token = fixture.authorize(&start.authorization_url, "");
    super::service::complete(s, p, complete_input(token))
        .await
        .unwrap()
        .interaction
        .unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn password_enrollment_policy_linking_and_last_method_are_enforced(pool: PgPool) {
    use super::account::{Enrollment, Proof, Unlink};
    let fixture = Arc::new(Fixture {
        issuer: "https://accounts.google.com".into(),
        exchange: Mutex::new(None),
    });
    let mut s = AppState::from_config(pool.clone(), SecurityConfig::for_tests("oidc"));
    s.federation_http = fixture.clone();
    for id in ["idp_fixture", "idp_second"] {
        sqlx::query("INSERT INTO management_login_providers(id,name,kind,issuer,client_id,enabled,allow_signup) VALUES($1,'Google','google','https://accounts.google.com','client',TRUE,TRUE)").bind(id).execute(&pool).await.unwrap();
    }
    let start = super::service::start(&s, Context::default(), start_input("signup"))
        .await
        .unwrap();
    let token = fixture.authorize(&start.authorization_url, "");
    let signed = super::service::complete(&s, Context::default(), complete_input(token))
        .await
        .unwrap();
    let handle = &signed.session_handle;
    let identity: String = sqlx::query_scalar("SELECT id FROM management_external_identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        super::account::unlink(
            &s,
            Context::default(),
            Unlink {
                session_handle: SecretInput(handle.clone()),
                identity_id: identity.clone()
            }
        )
        .await
        .is_err()
    );
    // Equal verified email on a different provider never implicitly claims an existing User.
    let mut input = start_input("signup");
    input.provider_id = "idp_second".into();
    let start = super::service::start(&s, Context::default(), input)
        .await
        .unwrap();
    let token = fixture.authorize(&start.authorization_url, "");
    assert!(
        super::service::complete(&s, Context::default(), complete_input(token))
            .await
            .is_err()
    );
    let mut input = start_input("link");
    input.provider_id = "idp_second".into();
    input.session_handle = Some(SecretInput(handle.clone()));
    let start = super::service::start(&s, Context::default(), input)
        .await
        .unwrap();
    let token = fixture.authorize(&start.authorization_url, "");
    let mut complete = complete_input(token);
    complete.session_handle = Some(SecretInput(handle.clone()));
    super::service::complete(&s, Context::default(), complete)
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM management_external_identities")
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );
    sqlx::query("UPDATE users SET local_password_allowed=FALSE")
        .execute(&pool)
        .await
        .unwrap();
    let methods = super::account::methods(
        &s,
        Context::default(),
        Proof {
            session_handle: SecretInput(handle.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::to_value(methods).unwrap()["password_setup_recommended"],
        false
    );
    assert!(
        super::account::password(
            &s,
            Context::default(),
            Enrollment {
                session_handle: SecretInput(handle.clone()),
                password: SecretInput("long enough test password".into())
            }
        )
        .await
        .is_err()
    );
    sqlx::query("UPDATE users SET local_password_allowed=TRUE")
        .execute(&pool)
        .await
        .unwrap();
    super::account::password(
        &s,
        Context::default(),
        Enrollment {
            session_handle: SecretInput(handle.clone()),
            password: SecretInput("long enough test password".into()),
        },
    )
    .await
    .unwrap();
    let methods = super::account::methods(
        &s,
        Context::default(),
        Proof {
            session_handle: SecretInput(handle.clone()),
        },
    )
    .await
    .unwrap();
    let methods = serde_json::to_value(methods).unwrap();
    assert_eq!(methods["has_password"], true);
    assert_eq!(methods["password_setup_recommended"], false);
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT lifecycle FROM console_notifications WHERE source_key='password_setup'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        "resolved"
    );
    super::account::unlink(
        &s,
        Context::default(),
        Unlink {
            session_handle: SecretInput(handle.clone()),
            identity_id: identity,
        },
    )
    .await
    .unwrap();
    assert!(
        super::account::methods(
            &s,
            Context::default(),
            Proof {
                session_handle: SecretInput(handle.clone())
            }
        )
        .await
        .is_err()
    );
}

async fn send(
    app: &axum::Router,
    method: axum::http::Method,
    uri: &str,
    session: Option<&str>,
    body: Option<serde_json::Value>,
) -> axum::response::Response {
    use tower::ServiceExt;
    let mut request = axum::http::Request::builder().method(method).uri(uri);
    if let Some(session) = session {
        request = request.header("cookie", format!("auth360_management_session={session}"));
    }
    let body = if let Some(body) = body {
        request = request.header("content-type", "application/json");
        axum::body::Body::from(body.to_string())
    } else {
        axum::body::Body::empty()
    };
    app.clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn provider_http_authority_revision_and_invited_external_signup(pool: PgPool) {
    use crate::management_identity::tests::{decode, signup};
    use axum::http::{Method, StatusCode};
    let communication = Arc::new(crate::communication::TestCommunication::default());
    let fixture = Arc::new(Fixture {
        issuer: "https://accounts.google.com".into(),
        exchange: Mutex::new(None),
    });
    let mut s = AppState::from_config(pool.clone(), SecurityConfig::for_tests("oidc"))
        .with_communication(communication.clone());
    s.federation_http = fixture.clone();
    // Exercise the same local custody initialization used by the development API.
    s.initialize_custody().await.unwrap();
    let app = crate::app(s.clone());
    let owner = signup(&app, &communication, "owner@example.test").await;
    let cookie = owner["session_handle"].as_str().unwrap();
    let tenant = owner["tenant_id"].as_str().unwrap();
    let payload = json!({"name":"Google","kind":"google","issuer":"https://accounts.google.com","client_id":"client","client_secret":"sentinel-provider-secret","enabled":true,"allow_signup":true});
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/management/login-providers",
            None,
            Some(payload.clone())
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/management/login-providers",
            Some(cookie),
            Some(payload.clone())
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    sqlx::query("INSERT INTO user_role_mappings(id,user_id,role_id,platform_scoped) VALUES('urm_fed_platform',$1,'rol_builtin_platform_operator',TRUE)").bind(owner["user_id"].as_str().unwrap()).execute(&pool).await.unwrap();
    let mut invalid = payload.clone();
    invalid["issuer"] = json!("http://localhost");
    assert_eq!(
        send(
            &app,
            Method::POST,
            "/management/login-providers",
            Some(cookie),
            Some(invalid)
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let result = send(
        &app,
        Method::POST,
        "/management/login-providers",
        Some(cookie),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(result.headers()["cache-control"], "no-store");
    let provider: serde_json::Value = decode(result).await;
    assert!(!provider.to_string().contains("sentinel-provider-secret"));
    let ciphertext: Vec<u8> = sqlx::query_scalar(
        "SELECT ciphertext FROM encrypted_secret_versions WHERE plane='management'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !ciphertext
            .windows(b"sentinel-provider-secret".len())
            .any(|w| w == b"sentinel-provider-secret")
    );
    let id = provider["id"].as_str().unwrap();
    let mut patch = payload.clone();
    patch["expected_revision"] = json!(0);
    assert_eq!(
        send(
            &app,
            Method::PATCH,
            &format!("/management/login-providers/{id}"),
            Some(cookie),
            Some(patch)
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        send(
            &app,
            Method::GET,
            "/realm/rlm_foreign/authentication/providers",
            None,
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations"),
            Some(cookie),
            Some(json!({"email":"external@example.test","membership_role":"member"}))
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let created = send(
        &app,
        Method::POST,
        &format!("/tenants/{tenant}/realms"),
        Some(cookie),
        Some(json!({"name":"Provider Realm","slug":"provider-realm"})),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let realm: serde_json::Value = decode(created).await;
    let realm = realm["id"].as_str().unwrap();
    let realm_base = format!("/tenants/{tenant}/realms/{realm}/login-providers");
    let created = send(
        &app,
        Method::POST,
        &realm_base,
        Some(cookie),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(created.status(), StatusCode::OK);
    let realm_provider: serde_json::Value = decode(created).await;
    let foreign = signup(&app, &communication, "foreign@example.test").await;
    assert_eq!(
        send(
            &app,
            Method::GET,
            &format!("{realm_base}/{}", realm_provider["id"].as_str().unwrap()),
            foreign["session_handle"].as_str(),
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let tenant_count: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut input = start_input("signup");
    input.provider_id = id.into();
    input.tenant_name = None;
    let start = super::service::start(&s, Context::default(), input)
        .await
        .unwrap();
    let token = fixture.authorize(&start.authorization_url, "");
    super::service::complete(&s, Context::default(), complete_input(token))
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM tenants")
            .fetch_one(&pool)
            .await
            .unwrap(),
        tenant_count
    );
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM tenant_user_mappings WHERE membership_role='member' AND status='active'").fetch_one(&pool).await.unwrap(),1);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM realm_users")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn realm_lifecycle_expired_transactions_and_logout_fail_closed(pool: PgPool) {
    let issuer = "https://custom.example";
    sqlx::query("INSERT INTO realms(id,slug,name,issuer,security_config) VALUES('rlm_lifecycle','federation-lifecycle','Lifecycle','https://auth.example/lifecycle','{}')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO realm_users(id,realm_id,display_name,status) VALUES('rusr_lifecycle','rlm_lifecycle','User','claim_required')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO realm_login_providers(id,realm_id,name,kind,issuer,client_id,enabled) VALUES('idp_fixture','rlm_lifecycle','Custom','custom',$1,'client',TRUE)").bind(issuer).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO realm_external_identities(id,realm_id,realm_user_id,provider_id,issuer,subject) VALUES('ext_lifecycle','rlm_lifecycle','rusr_lifecycle','idp_fixture',$1,'subject-one')").bind(issuer).execute(&pool).await.unwrap();
    let fixture = Arc::new(Fixture {
        issuer: issuer.into(),
        exchange: Mutex::new(None),
    });
    let mut s = AppState::from_config(pool.clone(), SecurityConfig::for_tests("oidc"));
    s.federation_http = fixture.clone();
    let p = Context {
        realm_id: Some("rlm_lifecycle".into()),
        ..Default::default()
    };
    for status in ["claim_required", "disabled"] {
        sqlx::query("UPDATE realm_users SET status=$1,disabled_at=CASE WHEN $1='disabled' THEN NOW() ELSE NULL END WHERE id='rusr_lifecycle'").bind(status).execute(&pool).await.unwrap();
        let mut input = start_input("login");
        input.tenant_name = None;
        let start = super::service::start(&s, p.clone(), input).await.unwrap();
        let token = fixture.authorize(&start.authorization_url, "");
        assert!(
            super::service::complete(&s, p.clone(), complete_input(token))
                .await
                .is_err()
        );
    }
    sqlx::query(
        "UPDATE realm_users SET status='active',disabled_at=NULL WHERE id='rusr_lifecycle'",
    )
    .execute(&pool)
    .await
    .unwrap();
    for failure in ["expired", "provider_revision", "logout"] {
        let mut input = start_input("login");
        input.tenant_name = None;
        let start = super::service::start(&s, p.clone(), input).await.unwrap();
        let token = fixture.authorize(&start.authorization_url, "");
        if failure == "expired" {
            sqlx::query("UPDATE realm_authentication_transactions SET created_at=NOW()-interval '10 minutes',expires_at=NOW()-interval '5 minutes' WHERE consumed_at IS NULL").execute(&pool).await.unwrap();
        }
        if failure == "provider_revision" {
            sqlx::query(
                "UPDATE realm_login_providers SET revision=revision+1 WHERE id='idp_fixture'",
            )
            .execute(&pool)
            .await
            .unwrap();
        }
        let result = super::service::complete(&s, p.clone(), complete_input(token)).await;
        if failure != "logout" {
            assert!(result.is_err());
            continue;
        }
        let result = result.unwrap();
        let app = crate::realm_authentication::public_router().with_state(s.clone());
        assert_eq!(
            send(
                &app,
                axum::http::Method::POST,
                "/realm/session/logout",
                None,
                Some(json!({"session_handle":result.session_handle}))
            )
            .await
            .status(),
            axum::http::StatusCode::NO_CONTENT
        );
        assert!(
            crate::realm_authentication::resolve_session(&s, &result.session_handle)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn microsoft_discovery_selects_client_secret_post() {
    let fixture = Arc::new(Fixture {
        issuer: "https://login.microsoftonline.com/test-tenant/v2.0".into(),
        exchange: Mutex::new(None),
    });
    let url = super::protocol::authorization_url(
        &fixture.issuer,
        "client",
        "https://console.example/callback",
        "state",
        "nonce",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        fixture.clone(),
    )
    .await
    .unwrap();
    fixture.authorize(&url, "");
    let identity = super::protocol::exchange(
        super::protocol::Exchange {
            issuer: &fixture.issuer,
            client_id: "client",
            secret: Some("sentinel-provider-secret".into()),
            callback: "https://console.example/callback",
            code: "fixture-code".into(),
            nonce: "nonce".into(),
            verifier: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into(),
            now: chrono::Utc::now(),
        },
        fixture.clone(),
    )
    .await
    .unwrap();
    assert_eq!(identity.subject, "subject-one");
}

#[test]
fn applied_federation_migration_remains_byte_identical() {
    use sha2::{Digest, Sha384};
    // Recorded by SQLx in the current development database after its reset.
    // Changes belong in new migrations, even when the first file is not yet committed.
    let checksum = Sha384::digest(include_bytes!(
        "../../migrations/20261022000001_add_federated_authentication.sql"
    ));
    assert_eq!(
        checksum
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "8b085323947d5af6613ececbd7f764764619fa0bd930a7e65098a5973c5ef3c8c71815f078bf546691b68ad3c27878f9"
    );
}
