// Provider broker journeys share the isolated fixtures from postgres.rs.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn provider_broker_hosted_delivery_and_revocation() {
    let proof_bound = false;
    let resource_ceiling = true;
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
    let _proof = proof_bound.then_some(&proof_key);
    let fixture = Fixture::new().await;
    let (probe, router) = business_router_options(&fixture, false, true, None, true, false).await;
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
    sqlx::query("INSERT INTO customer_client_assignments(identity_directory_id,id,client_id,user_id) VALUES($1,$2,$3,$4)").bind(directory).bind(Uuid::new_v4()).bind(client).bind(user).execute(&pool).await.unwrap();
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

    let connector = Uuid::new_v4();
    let connection = Uuid::new_v4();
    let scopes = vec![
        "https://www.googleapis.com/auth/gmail.readonly".to_owned(),
        "openid".to_owned(),
    ];
    let secret_verifier = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[2; 32])
        .derive(
            TokenContext {
                scope,
                subject: IdentityId::from_uuid(client),
                purpose: TokenPurpose::ClientSecret,
            },
            &SessionToken::new("backend-secret".into()).unwrap(),
        );
    sqlx::query("UPDATE customer_clients SET authentication='client_secret_basic',secret_verifier=$3 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(client).bind(secret_verifier.expose_bytes().as_slice()).execute(&pool).await.unwrap();
    sqlx::query("UPDATE identity_directories SET allow_agent_delegation=true WHERE id=$1")
        .bind(directory)
        .execute(&pool)
        .await
        .unwrap();
    let deployment: Uuid = sqlx::query_scalar("SELECT deployment_id FROM customer_installation")
        .fetch_one(&pool)
        .await
        .unwrap();
    let connector_context = VaultContext {
        owner: DelegationContext {
            product: Uuid::from_u128(0x617574683336302d637573746f6d6572),
            deployment,
            owner: IdentityRef::new(IdentityId::from_uuid(connector), scope),
        },
        connection: ConnectionId::from_uuid(connector),
        generation: 1,
    };
    let connector_secret = VaultEnvelope::new(LocalSecretEnvelope::new(&[19; 32]).unwrap())
        .seal(
            connector_context,
            ConnectionSecretKind::Connector,
            b"connector-secret-canary",
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,secret_ciphertext,enabled,required_scopes) VALUES($1,$2,'Gmail','google_gmail','fixture',$3,true,$4)").bind(directory).bind(connector).bind(connector_secret).bind(&scopes).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_provider_bindings(identity_directory_id,client_id,connector_id,allowed_scopes,enabled,authorization_duration_seconds) VALUES($1,$2,$3,$4,true,600)").bind(directory).bind(client).bind(connector).bind(&scopes).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,status) VALUES($1,$2,$3,$4,'fixture-account',$5,'ready')").bind(directory).bind(connection).bind(user).bind(connector).bind(&scopes).execute(&pool).await.unwrap();
    let mut token = String::new();
    let mut authorization = Uuid::nil();
    let mut local_refresh = String::new();
    for approve in [false, true] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.to_string())
            .append_pair("redirect_uri", "https://rp.example.test/callback")
            .append_pair("scope", "openid")
            .append_pair("state", "test-state")
            .append_pair("nonce", "test-nonce")
            .append_pair(
                "code_challenge",
                &B64.encode(Sha256::digest("V".repeat(43).as_bytes())),
            )
            .append_pair("code_challenge_method", "S256")
            .append_pair(
                "resource",
                &format!(
                    "https://identity.example.test/directories/{directory}/provider-authorizations"
                ),
            )
            .append_pair("provider_scope", &scopes.join(" "))
            .append_pair("connector_id", &connector.to_string())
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
        assert_ne!(
            interaction_request(
                &router,
                &format!("{path}/authenticate"),
                "POST",
                "wrong-browser-proof",
                Some(&bearer),
                "https://identity.example.test",
                json!(null)
            )
            .await
            .0,
            200
        );
        // Public URL duration changes cannot influence developer registration.
        let forged=router.clone().oneshot(axum::http::Request::builder()
          .uri(format!("/directories/{directory}/oauth/authorize?{query}&duration_seconds=86400"))
          .body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(forged.status(),400);
        // A stale session is detected without binding it or substituting a new actor.
        if !approve {
            sqlx::query("UPDATE customer_user_sessions SET issued_at_seconds=$3 WHERE identity_directory_id=$1 AND id=$2")
                .bind(directory).bind(session).bind(now-301).execute(&pool).await.unwrap();
            let eligibility = interaction_request(&router,&format!("{path}/authentication"),"POST",&handle,Some(&bearer),"https://identity.example.test",json!(null)).await;
            assert_eq!(eligibility.0,200);
            assert_eq!(eligibility.1["status"],"reauthentication_required");
            assert_ne!(interaction_request(&router,&format!("{path}/authenticate"),"POST",&handle,Some(&bearer),"https://identity.example.test",json!(null)).await.0,200);
            let attached:bool=sqlx::query_scalar("SELECT session_id IS NOT NULL FROM customer_oauth_interactions WHERE identity_directory_id=$1 AND id=$2")
              .bind(directory).bind(Uuid::parse_str(id).unwrap()).fetch_one(&pool).await.unwrap();
            assert!(!attached);
            sqlx::query("UPDATE customer_user_sessions SET issued_at_seconds=$3 WHERE identity_directory_id=$1 AND id=$2")
                .bind(directory).bind(session).bind(now-1).execute(&pool).await.unwrap();
        }
        if !approve {
            let another=router.clone().oneshot(axum::http::Request::builder()
              .uri(format!("/directories/{directory}/oauth/authorize?{query}"))
              .body(axum::body::Body::empty()).unwrap()).await.unwrap();
            let location=url::Url::parse(another.headers()["location"].to_str().unwrap()).unwrap();
            let stale_handle=location.query_pairs().find(|(k,_)|k=="interaction").unwrap().1.into_owned();
            let stale_path=format!("/v1/identity-directories/{directory}/interactions/{}",stale_handle.split('.').next().unwrap());
            assert_eq!(interaction_request(&router,&format!("{stale_path}/authenticate"),"POST",&stale_handle,Some(&bearer),"https://identity.example.test",json!(null)).await.0,200);
            sqlx::query("UPDATE customer_user_sessions SET issued_at_seconds=$3 WHERE identity_directory_id=$1 AND id=$2")
              .bind(directory).bind(session).bind(now-301).execute(&pool).await.unwrap();
            let expired=interaction_request(&router,&format!("{stale_path}/authentication"),"POST",&stale_handle,Some(&bearer),"https://identity.example.test",json!(null)).await;
            assert_eq!(expired.1["status"],"restart_required");
            let error_return=url::Url::parse(expired.1["redirect_uri"].as_str().unwrap()).unwrap();
            assert_eq!(error_return.origin().ascii_serialization(),"https://rp.example.test");
            assert!(error_return.query_pairs().any(|(k,v)| k=="error" && v=="login_required"));
            sqlx::query("UPDATE customer_user_sessions SET issued_at_seconds=$3 WHERE identity_directory_id=$1 AND id=$2")
              .bind(directory).bind(session).bind(now-1).execute(&pool).await.unwrap();
            assert_ne!(interaction_request(&router,&format!("{stale_path}/authenticate"),"POST",&stale_handle,Some(&bearer),"https://identity.example.test",json!(null)).await.0,200);
        }
        let eligibility = interaction_request(&router,&format!("{path}/authentication"),"POST",&handle,Some(&bearer),"https://identity.example.test",json!(null)).await;
        assert_eq!(eligibility.1["status"],"ready");
        assert_eq!(
            interaction_request(
                &router,
                &format!("{path}/authenticate"),
                "POST",
                &handle,
                Some(&bearer),
                "https://identity.example.test",
                json!(null)
            )
            .await
            .0,
            200
        );
        let view = interaction_request(
            &router,
            &path,
            "GET",
            &handle,
            None,
            "https://identity.example.test",
            json!(null),
        )
        .await;
        assert_eq!(view.0, 200, "{view:?}");
        assert_eq!(view.1["delegation"]["provider_scopes"], json!(scopes));
        assert!(view.1["delegation"].get("action").is_none());
        assert_eq!(view.1["delegation"]["authorization_duration_seconds"],600);
        assert_eq!(view.1["delegation"]["retains_connection"],true);
        if approve {
            for invalid in [
                json!({"approve":true,"connection_id":connection,"connection_generation":1,"duration_seconds":86400}),
                json!({"approve":true,"connection_id":connection,"connection_generation":1,"duration_seconds":1}),
                json!({"approve":true,"connection_id":connection,"connection_generation":1,"duration_seconds":0}),
                json!({"approve":true,"connection_id":connection,"connection_generation":1,"duration_seconds":4294967296_u64}),
                json!({"approve":true,"connection_id":Uuid::new_v4(),"connection_generation":1}),
                json!({"approve":true,"connection_id":connection,"connection_generation":2}),
                json!({"approve":true,"connection_id":connection,"connection_generation":1,"call_limit":1}),
            ] {
                assert_ne!(
                    interaction_request(
                        &router,
                        &format!("{path}/consent"),
                        "POST",
                        &handle,
                        Some(&bearer),
                        "https://identity.example.test",
                        invalid
                    )
                    .await
                    .0,
                    200
                );
            }
        }
        if approve {
            sqlx::query("UPDATE customer_user_sessions SET expires_at_seconds=$3 WHERE identity_directory_id=$1 AND id=$2")
              .bind(directory).bind(session).bind(now+30).execute(&pool).await.unwrap();
            let period=interaction_request(&router,&format!("{path}/authentication"),"POST",&handle,Some(&bearer),"https://identity.example.test",json!(null)).await;
            assert_eq!(period.1["status"],"duration_unavailable");
            let unavailable = interaction_request(&router,&format!("{path}/consent"),"POST",&handle,Some(&bearer),"https://identity.example.test",json!({"approve":true,"connection_id":connection,"connection_generation":1})).await;
            assert_eq!(unavailable.0,400);
            assert_eq!(unavailable.1["error"],"authorization_duration_unavailable");
            sqlx::query("UPDATE customer_user_sessions SET expires_at_seconds=$3 WHERE identity_directory_id=$1 AND id=$2")
              .bind(directory).bind(session).bind(now+3600).execute(&pool).await.unwrap();
        }
        let result = interaction_request(
            &router,
            &format!("{path}/consent"),
            "POST",
            &handle,
            Some(&bearer),
            "https://identity.example.test",
            json!({"approve":approve,"connection_id":connection,"connection_generation":1}),
        )
        .await;
        assert_eq!(result.0, 200, "{result:?}");
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM customer_provider_authorizations WHERE identity_directory_id=$1",
        )
        .bind(directory)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, if approve { 1 } else { 0 });
        if approve {
            let redirect = url::Url::parse(result.1["redirect_uri"].as_str().unwrap()).unwrap();
            let code = redirect
                .query_pairs()
                .find(|(k, _)| k == "code")
                .unwrap()
                .1
                .into_owned();
            let verifier = "V".repeat(43);
            let fields = [
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", "https://rp.example.test/callback"),
                ("code_verifier", verifier.as_str()),
            ];
            let issued =
                confidential_form(&router, directory, client, "backend-secret", &fields).await;
            assert_eq!(issued.0, 200, "{issued:?}");
            authorization =
                Uuid::parse_str(issued.1["provider_authorization_id"].as_str().unwrap()).unwrap();
            token = issued.1["access_token"].as_str().unwrap().to_owned();
            local_refresh = issued.1["refresh_token"].as_str().unwrap().to_owned();
            // Wrong token kinds and customer session handles never authorize backend delivery.
            for subject in [issued.1["id_token"].as_str().unwrap(), bearer.as_str()] {
                assert_ne!(
                    broker_fixture_request(
                        &router,
                        directory,
                        authorization,
                        client,
                        "backend-secret",
                        subject
                    )
                    .await
                    .0,
                    200
                );
            }
        }
    }
    use identity_core_adapters::{
        envelope::LocalSecretEnvelope,
        vault_envelope::{ConnectionSecretKind, VaultEnvelope},
    };
    use identity_core_application::vault::VaultContext;
    use identity_core_domain::{
        delegation::{ConnectionId, DelegationContext},
        identity::IdentityRef,
    };
    let deployment: Uuid = sqlx::query_scalar("SELECT deployment_id FROM customer_installation")
        .fetch_one(&pool)
        .await
        .unwrap();
    let context = VaultContext {
        owner: DelegationContext {
            product: Uuid::from_u128(0x617574683336302d637573746f6d6572),
            deployment,
            owner: IdentityRef::new(IdentityId::from_uuid(user), scope),
        },
        connection: ConnectionId::from_uuid(connection),
        generation: 1,
    };
    let envelope = VaultEnvelope::new(LocalSecretEnvelope::new(&[19; 32]).unwrap());
    let access = envelope
        .seal(
            context,
            ConnectionSecretKind::Access,
            b"provider-access-canary",
        )
        .await
        .unwrap();
    let refresh = envelope
        .seal(
            context,
            ConnectionSecretKind::Refresh,
            b"provider-refresh-canary",
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO customer_connection_credentials(identity_directory_id,connection_id,user_id,generation,access_ciphertext,refresh_ciphertext,expires_at_seconds,state) VALUES($1,$2,$3,1,$4,$5,$6,'ready')").bind(directory).bind(connection).bind(user).bind(&access).bind(refresh).bind(now+7200).execute(&pool).await.unwrap();
    let delivered = broker_fixture_request(
        &router,
        directory,
        authorization,
        client,
        "backend-secret",
        &token,
    )
    .await;
    assert_eq!(delivered.0, 200, "{delivered:?}");
    assert_eq!(delivered.1["access_token"], "provider-access-canary");
    assert!(delivered.1.get("refresh_token").is_none());
    assert!(
        delivered.1["expires_in"].as_u64().unwrap()
            > delivered.1["authorization_expires_in"].as_u64().unwrap()
    );
    assert_ne!(
        broker_fixture_request(
            &router,
            directory,
            authorization,
            client,
            "wrong-secret",
            &token
        )
        .await
        .0,
        200
    );
    assert_ne!(
        broker_fixture_request(
            &router,
            directory,
            Uuid::new_v4(),
            client,
            "backend-secret",
            &token
        )
        .await
        .0,
        200
    );
    sqlx::query("UPDATE customer_connections SET granted_scopes=array_append(granted_scopes,'unapproved.provider.permission') WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connection).execute(&pool).await.unwrap();
    assert_eq!(
        broker_fixture_request(
            &router,
            directory,
            authorization,
            client,
            "backend-secret",
            &token
        )
        .await
        .0,
        409
    );
    sqlx::query("UPDATE customer_connections SET granted_scopes=$3 WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connection).bind(&scopes).execute(&pool).await.unwrap();
    let refreshed = confidential_form(
        &router,
        directory,
        client,
        "backend-secret",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", local_refresh.as_str()),
        ],
    )
    .await;
    assert_eq!(refreshed.0, 200, "{refreshed:?}");
    assert_eq!(
        refreshed.1["provider_authorization_id"],
        authorization.to_string()
    );
    token = refreshed.1["access_token"].as_str().unwrap().to_owned();
    // Refresh persists the provider's actual permission changes; neither narrower nor broader
    // credentials can be relabeled to satisfy the original customer's approval.
    use customer_identity_adapters::{identity_store::PgIdentityStore, vault_store::PgVaultStore};
    use identity_core_application::vault::{
        ProviderSecret, RefreshClaim, RefreshResult, RefreshedCredentials, VaultStore,
    };
    let store = PgVaultStore::new(
        PgIdentityStore::new(pool.clone(), &[1; 32], &[2; 32]),
        LocalSecretEnvelope::new(&[19; 32]).unwrap(),
        context.owner.product,
        deployment,
    );
    for actual in [
        vec!["openid".to_owned()],
        vec![
            "openid".to_owned(),
            "https://www.googleapis.com/auth/gmail.readonly".to_owned(),
            "https://www.googleapis.com/auth/gmail.send".to_owned(),
        ],
        scopes.clone(),
    ] {
        sqlx::query("UPDATE customer_connection_credentials SET expires_at_seconds=1 WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).execute(&pool).await.unwrap();
        let RefreshClaim::Claimed(fence, request) = store.claim_refresh(context).await.unwrap()
        else {
            panic!("fresh fixture refresh must be claimed")
        };
        assert_eq!(request.refresh_token.expose(), "provider-refresh-canary");
        assert_eq!(
            store
                .finish_refresh(
                    fence,
                    RefreshResult::Credentials(RefreshedCredentials {
                        scopes: Some(actual.clone()),
                        access_token: ProviderSecret::new("provider-access-canary".into()).unwrap(),
                        refresh_token: None,
                        expires_in: 7200
                    })
                )
                .await
                .unwrap(),
            identity_core_application::vault::RefreshStatus::Ready
        );
        let persisted:Vec<String>=sqlx::query_scalar("SELECT granted_scopes FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
        let mut expected = actual.clone();
        expected.sort();
        assert_eq!(persisted, expected);
        // This is a separate policy subcase, not a rate-limiter test. Reset only this disposable DB.
        sqlx::query("DELETE FROM customer_authentication_attempts")
            .execute(&pool)
            .await
            .unwrap();
        let delivered = broker_fixture_request(
            &router,
            directory,
            authorization,
            client,
            "backend-secret",
            &token,
        )
        .await;
        assert_eq!(
            delivered.0,
            if actual == scopes { 200 } else { 409 },
            "{delivered:?}"
        );
    }
    // Ciphertext from a different generation cannot be relabeled for export.
    let mut foreign = context;
    foreign.generation = 2;
    let substituted = envelope
        .seal(
            foreign,
            ConnectionSecretKind::Access,
            b"wrong-generation-token",
        )
        .await
        .unwrap();
    sqlx::query("UPDATE customer_connection_credentials SET access_ciphertext=$3 WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).bind(substituted).execute(&pool).await.unwrap();
    assert_ne!(
        broker_fixture_request(
            &router,
            directory,
            authorization,
            client,
            "backend-secret",
            &token
        )
        .await
        .0,
        200
    );
    sqlx::query("UPDATE customer_connection_credentials SET access_ciphertext=$3 WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).bind(access).execute(&pool).await.unwrap();
    // A real different confidential client cannot use this client's valid customer token.
    let foreign_client = Uuid::new_v4();
    let foreign_secret = identity_core_adapters::opaque_token::HmacTokenProtector::new(&[2; 32])
        .derive(
            TokenContext {
                scope,
                subject: IdentityId::from_uuid(foreign_client),
                purpose: TokenPurpose::ClientSecret,
            },
            &SessionToken::new("foreign-backend-secret".into()).unwrap(),
        );
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes,secret_verifier) VALUES($1,$2,'Other backend','client_secret_basic',true,true,false,true,false,ARRAY['https://other.example.test/callback'],'{}',ARRAY['openid'],$3)").bind(directory).bind(foreign_client).bind(foreign_secret.expose_bytes().as_slice()).execute(&pool).await.unwrap();
    assert_ne!(
        broker_fixture_request(
            &router,
            directory,
            authorization,
            foreign_client,
            "foreign-backend-secret",
            &token
        )
        .await
        .0,
        200
    );
    assert_ne!(
        broker_fixture_request(
            &router,
            Uuid::new_v4(),
            authorization,
            client,
            "backend-secret",
            &token
        )
        .await
        .0,
        200
    );
    sqlx::query("UPDATE customer_administrators SET must_rotate_credential=false")
        .execute(&pool)
        .await
        .unwrap();
    let admin_login = business_request(
        &router,
        "POST",
        "/v1/admin/auth/login",
        None,
        json!({"identifier":"owner@example.test","password":" correct café "}),
    )
    .await;
    assert_eq!(admin_login.0, 200);
    assert_ne!(
        broker_fixture_request(
            &router,
            directory,
            authorization,
            client,
            "backend-secret",
            admin_login.1["access_token"].as_str().unwrap()
        )
        .await
        .0,
        200
    );
    sqlx::query("UPDATE customer_clients SET authorization_code=false,refresh_token=false,client_credentials=true,redirect_uris='{}',oidc_scopes='{}' WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(foreign_client).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) VALUES($1,$2,$3)").bind(directory).bind(foreign_client).bind(resource_scope).execute(&pool).await.unwrap();
    let machine = confidential_form(
        &router,
        directory,
        foreign_client,
        "foreign-backend-secret",
        &[
            ("grant_type", "client_credentials"),
            ("scope", "orders:read"),
        ],
    )
    .await;
    assert_eq!(machine.0, 200, "{machine:?}");
    assert_ne!(
        broker_fixture_request(
            &router,
            directory,
            authorization,
            foreign_client,
            "foreign-backend-secret",
            machine.1["access_token"].as_str().unwrap()
        )
        .await
        .0,
        200
    );
    let cached:Vec<u8>=sqlx::query_scalar("SELECT delivery_ciphertext FROM customer_provider_authorizations WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(authorization).fetch_one(&pool).await.unwrap();
    let delivery_context = identity_core_application::vault::ProviderVaultContext {
        connection: context,
        client: IdentityId::from_uuid(client),
        authorization: IdentityId::from_uuid(authorization),
    };
    assert_eq!(
        envelope
            .open_for_provider(delivery_context, &cached)
            .await
            .unwrap(),
        b"provider-access-canary"
    );
    let mut wrong = delivery_context;
    wrong.client = IdentityId::from_uuid(foreign_client);
    assert!(envelope.open_for_provider(wrong, &cached).await.is_err());
    let grants_path = format!("/v1/identity-directories/{directory}/me/agent-grants");
    let other_user = Uuid::new_v4();
    let other =
        seed_customer_session(&pool, directory, other_user, "other-provider@example.test").await;
    sqlx::query("INSERT INTO customer_client_assignments(identity_directory_id,id,client_id,user_id) VALUES($1,$2,$3,$4)").bind(directory).bind(Uuid::new_v4()).bind(client).bind(other_user).execute(&pool).await.unwrap();
    let other_connection = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,status) VALUES($1,$2,$3,$4,'other-account',$5,'ready')").bind(directory).bind(other_connection).bind(other_user).bind(connector).bind(&scopes).execute(&pool).await.unwrap();
    let other_tokens = provider_customer_fixture(
        &router,
        directory,
        client,
        connector,
        other_connection,
        &other,
        &scopes,
    )
    .await;
    sqlx::query("DELETE FROM customer_authentication_attempts")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        broker_fixture_request(
            &router,
            directory,
            authorization,
            client,
            "backend-secret",
            other_tokens["access_token"].as_str().unwrap()
        )
        .await
        .0,
        404
    );

    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{grants_path}/{authorization}"),
            Some(&other),
            json!(null)
        )
        .await
        .0,
        404
    );
    sqlx::query("UPDATE identity_directories SET allow_agent_delegation=false WHERE id=$1").bind(directory).execute(&pool).await.unwrap();
    assert_eq!(business_request(&router,"GET",&format!("{grants_path}/{authorization}"),Some(&bearer),json!(null)).await.1["status"],"disabled");
    assert_ne!(broker_fixture_request(&router,directory,authorization,client,"backend-secret",&token).await.0,200);
    sqlx::query("UPDATE identity_directories SET allow_agent_delegation=true WHERE id=$1").bind(directory).execute(&pool).await.unwrap();
    // Hold the real security gate, enqueue delivery, and commit revocation before admission.
    // The blocked request must not release a token or append a successful delivery audit.
    sqlx::query("DELETE FROM customer_authentication_attempts")
        .execute(&pool)
        .await
        .unwrap();
    let before:i64=sqlx::query_scalar("SELECT count(*) FROM customer_protocol_audit WHERE identity_directory_id=$1 AND action='provider_authorization.credential_delivered'").bind(directory).fetch_one(&pool).await.unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(4850184451194605650_i64)
        .execute(&mut *gate)
        .await
        .unwrap();
    let r = router.clone();
    let subject = token.clone();
    let delivery = tokio::spawn(async move {
        broker_fixture_request(
            &r,
            directory,
            authorization,
            client,
            "backend-secret",
            &subject,
        )
        .await
    });
    sqlx::query("UPDATE customer_provider_authorizations SET revoked=true,delivery_ciphertext=NULL WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(authorization).execute(&mut *gate).await.unwrap();
    gate.commit().await.unwrap();
    assert_ne!(delivery.await.unwrap().0, 200);
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("{grants_path}/{authorization}/revoke"),
            Some(&bearer),
            json!(null)
        )
        .await
        .0,
        200
    );
    let after:i64=sqlx::query_scalar("SELECT count(*) FROM customer_protocol_audit WHERE identity_directory_id=$1 AND action='provider_authorization.credential_delivered'").bind(directory).fetch_one(&pool).await.unwrap();
    assert_eq!(before, after);
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!(
                "{grants_path}/{}",
                other_tokens["provider_authorization_id"].as_str().unwrap()
            ),
            Some(&other),
            json!(null)
        )
        .await
        .1["status"],
        "active"
    );

    assert!(sqlx::query_scalar::<_,bool>("SELECT delivery_ciphertext IS NULL FROM customer_provider_authorizations WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(authorization).fetch_one(&pool).await.unwrap());
    assert_ne!(
        broker_fixture_request(
            &router,
            directory,
            authorization,
            client,
            "backend-secret",
            &token
        )
        .await
        .0,
        200
    );
    assert_eq!(
        business_request(
            &router,
            "GET",
            &format!("{grants_path}/{authorization}"),
            Some(&bearer),
            json!(null)
        )
        .await
        .1["status"],
        "revoked"
    );
    assert_eq!(
        business_request(
            &router,
            "POST",
            &format!("/v1/identity-directories/{directory}/agent-actions/execute"),
            None,
            json!({})
        )
        .await
        .0,
        410
    );
    let audit: String = sqlx::query_scalar(
        "SELECT string_agg(action,',') FROM customer_protocol_audit WHERE identity_directory_id=$1",
    )
    .bind(directory)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(audit.contains("provider_authorization.credential_delivered"));
    assert!(!audit.contains("canary"));
    // Recorded issuance is distinct from repeated delivery; refresh and generic
    // metadata changes never masquerade as interactive reconnection.
    let connection_path = format!("/v1/identity-directories/{directory}/me/connections/{connection}");
    let baseline = business_request(&router,"GET",&connection_path,Some(&bearer),json!(null)).await;
    assert_eq!(baseline.0,200);
    let baseline_issuances = baseline.1["provider_tokens_obtained"].as_u64().unwrap();
    for (action, timestamp) in [
        ("connection.connected", 1_700_000_000_i64),
        ("connection.refresh_finished", 1_700_000_100),
        ("connection.refresh_deferred", 1_700_000_200),
        ("connection.late_refresh_discarded", 1_700_000_300),
        ("connection.account_label_confirmed", 1_700_000_400),
    ] {
        sqlx::query("INSERT INTO customer_identity_audit(identity_directory_id,id,user_id,action,target_id,revision,created_at) VALUES($1,$2,$3,$4,$5,1,to_timestamp($6::double precision))")
            .bind(directory).bind(Uuid::new_v4()).bind(user).bind(action).bind(connection).bind(timestamp as f64).execute(&pool).await.unwrap();
    }
    sqlx::query("UPDATE customer_connections SET account_email='provider@example.test' WHERE identity_directory_id=$1 AND id=$2")
        .bind(directory).bind(connection).execute(&pool).await.unwrap();
    let activity = business_request(&router,"GET",&connection_path,Some(&bearer),json!(null)).await;
    assert_eq!(activity.0,200,"{activity:?}");
    assert_eq!(activity.1["last_connected_at_seconds"],1_700_000_000_i64);
    assert_eq!(activity.1["provider_tokens_obtained"],baseline_issuances + 2);
    assert_eq!(activity.1["access_deliveries"],before);
    assert!(!activity.1.to_string().contains("canary"));
    assert_eq!(business_request(&router,"GET",&connection_path,Some(&other),json!(null)).await.0,404);
    let sibling = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,status) VALUES($1,$2,$3,$4,'fixture-account',ARRAY['openid'],'ready')")
        .bind(directory).bind(sibling).bind(user).bind(connector).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_identity_audit(identity_directory_id,id,user_id,action,target_id,revision,created_at) VALUES($1,$2,$3,'connection.connected',$4,1,to_timestamp(1700000500))")
        .bind(directory).bind(Uuid::new_v4()).bind(user).bind(sibling).execute(&pool).await.unwrap();
    for id in [connection,sibling] {
        let row = business_request(&router,"GET",&format!("/v1/identity-directories/{directory}/me/connections/{id}"),Some(&bearer),json!(null)).await;
        assert_eq!(row.0,200,"{row:?}");
        assert_eq!(row.1["last_connected_at_seconds"],1_700_000_500_i64);
        assert_eq!(row.1["provider_tokens_obtained"],baseline_issuances + 3);
        assert_eq!(row.1["access_deliveries"],before);
        assert_eq!(row.1["account_email"], "provider@example.test");
    }
    // Customer and administrator identities remain separate on both history routes.
    let history_path=format!("/v1/identity-directories/{directory}/me/access-history");
    let history=business_request(&router,"GET",&history_path,Some(&bearer),json!(null)).await;
    assert_eq!(history.0,200,"{history:?}");
    let items=history.1["items"].as_array().unwrap();
    assert!(items.iter().any(|e|e["action"]=="provider_authorization.consented" && e["authorization_duration_seconds"]==600));
    assert!(items.iter().any(|e|e["action"]=="provider_authorization.rejected"));
    assert!(items.iter().all(|e|e["actor_id"]==user.to_string()));
    assert!(!history.1.to_string().contains("canary"));
    let foreign=business_request(&router,"GET",&history_path,Some(&other),json!(null)).await;
    assert_eq!(foreign.0,200);
    assert!(foreign.1["items"].as_array().unwrap().iter().all(|e|e["actor_id"]!=user.to_string()));
    let admin_history=business_request(&router,"GET",&format!("/v1/admin/identity-directories/{directory}/access-history"),Some(&bearer),json!(null)).await;
    assert_ne!(admin_history.0,200);
    for filter in [format!("client_id={client}&outcome=consented"),format!("connector_id={connector}&limit=1")] {
        let filtered=business_request(&router,"GET",&format!("{history_path}?{filter}"),Some(&bearer),json!(null)).await;
        assert_eq!(filtered.0,200,"{filtered:?}");
        assert!(filtered.1["items"].as_array().unwrap().iter().all(|e|e["client_id"]==client.to_string() && e["connector_id"]==connector.to_string()));
    }
    let first=business_request(&router,"GET",&format!("{history_path}?limit=1"),Some(&bearer),json!(null)).await;
    let cursor=first.1["next_cursor"].as_str().unwrap();
    let second=business_request(&router,"GET",&format!("{history_path}?limit=1&cursor={cursor}"),Some(&bearer),json!(null)).await;
    assert_eq!(second.0,200);
    assert_ne!(first.1["items"][0]["id"],second.1["items"][0]["id"]);
    // Database enforcement is independent of client-side form validation.
    for duration in [0_i32,-1,86401,i32::MAX] {
        assert!(sqlx::query("UPDATE customer_provider_bindings SET authorization_duration_seconds=$3 WHERE identity_directory_id=$1 AND client_id=$2")
          .bind(directory).bind(client).bind(duration).execute(&pool).await.is_err());
    }
    // A registration change between approval and exchange cannot expand or reuse a code.
    let (stale_code,stale_verifier)=provider_customer_fixture_code(&router,directory,client,connector,other_connection,&other,&scopes).await;
    sqlx::query("UPDATE customer_provider_bindings SET authorization_duration_seconds=1200,revision=revision+1 WHERE identity_directory_id=$1 AND client_id=$2 AND connector_id=$3")
      .bind(directory).bind(client).bind(connector).execute(&pool).await.unwrap();
    let rejected=confidential_form(&router,directory,client,"backend-secret",&[("grant_type","authorization_code"),("code",&stale_code),("redirect_uri","https://rp.example.test/callback"),("code_verifier",&stale_verifier)]).await;
    assert_eq!(rejected.0,400);
    assert_eq!(rejected.1["error"],"invalid_grant");
    probe.close().await;
    fixture.cleanup().await;
}

/// Real hosted approval for a second customer of the same backend; no forged token claims.
async fn provider_customer_fixture(
    router: &axum::Router,
    directory: Uuid,
    client: Uuid,
    connector: Uuid,
    connection: Uuid,
    bearer: &str,
    scopes: &[String],
) -> serde_json::Value {
    let (code,verifier)=provider_customer_fixture_code(router,directory,client,connector,connection,bearer,scopes).await;
    let issued = confidential_form(
        router,
        directory,
        client,
        "backend-secret",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://rp.example.test/callback"),
            ("code_verifier", &verifier),
        ],
    )
    .await;
    assert_eq!(issued.0, 200, "{issued:?}");
    issued.1
}

async fn provider_customer_fixture_code(
    router: &axum::Router,
    directory: Uuid,
    client: Uuid,
    connector: Uuid,
    connection: Uuid,
    bearer: &str,
    scopes: &[String],
) -> (String,String) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    let verifier = "W".repeat(43);
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client.to_string())
        .append_pair("redirect_uri", "https://rp.example.test/callback")
        .append_pair("scope", "openid")
        .append_pair("state", "other-customer")
        .append_pair("nonce", "other-nonce")
        .append_pair(
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        )
        .append_pair("code_challenge_method", "S256")
        .append_pair(
            "resource",
            &format!(
                "https://identity.example.test/directories/{directory}/provider-authorizations"
            ),
        )
        .append_pair("provider_scope", &scopes.join(" "))
        .append_pair("connector_id", &connector.to_string())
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
            Some(bearer),
            "https://identity.example.test",
            serde_json::Value::Null
        )
        .await
        .0,
        200
    );
    let result = interaction_request(
        router,
        &format!("{path}/consent"),
        "POST",
        &handle,
        Some(bearer),
        "https://identity.example.test",
        serde_json::json!({"approve":true,"connection_id":connection,"connection_generation":1}),
    )
    .await;
    assert_eq!(result.0, 200, "{result:?}");
    let redirect = url::Url::parse(result.1["redirect_uri"].as_str().unwrap()).unwrap();
    let code = redirect
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    (code,verifier)
}

/// Schema 35 upgrades retain custody and approved deadlines; configuration is additive.
#[tokio::test]
#[ignore = "requires isolated PostgreSQL fixture role"]
async fn provider_journey_upgrade_preserves_existing_authority_and_credentials() {
    let fixture=Fixture::new().await;
    let pool=fixture.control().await;
    let mut previous=sqlx::migrate!("./migrations");
    previous.migrations=std::borrow::Cow::Owned(previous.iter().filter(|m|m.version<20261109000100).cloned().collect());
    previous.run(&pool).await.unwrap();
    assert_eq!(sqlx::query_scalar::<_,i32>("SELECT schema_version FROM customer_installation").fetch_one(&pool).await.unwrap(),35);
    let (directory,client,connector,user,connection,grant,authorization)=(Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4());
    sqlx::query("INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES($1,'Upgrade','https://identity.example.test/upgrade','active','closed')").bind(directory).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes) VALUES($1,$2,'Backend','client_secret_basic',true,true,false,true,false,ARRAY['https://rp.example.test/callback'],'{}',ARRAY['openid'])").bind(directory).bind(client).execute(&pool).await.unwrap();
    let bearer=seed_customer_session(&pool,directory,user,"migration@example.test").await;
    let session=Uuid::parse_str(bearer.split('.').next().unwrap()).unwrap();
    sqlx::query("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,enabled,required_scopes) VALUES($1,$2,'Gmail','google_gmail','fixture',false,ARRAY['openid','https://www.googleapis.com/auth/gmail.readonly'])").bind(directory).bind(connector).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_provider_bindings(identity_directory_id,client_id,connector_id,allowed_scopes,enabled) VALUES($1,$2,$3,ARRAY['openid','https://www.googleapis.com/auth/gmail.readonly'],true)").bind(directory).bind(client).bind(connector).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,status,account_email) VALUES($1,$2,$3,$4,'upstream-account',ARRAY['openid','https://www.googleapis.com/auth/gmail.readonly'],'ready','migration-provider@example.test')").bind(directory).bind(connection).bind(user).bind(connector).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_connection_credentials(identity_directory_id,connection_id,user_id,generation,access_ciphertext,refresh_ciphertext,expires_at_seconds,state) VALUES($1,$2,$3,1,decode('aabbcc','hex'),decode('ddeeff','hex'),4102444800,'ready')").bind(directory).bind(connection).bind(user).execute(&pool).await.unwrap();
    let deadline=jiff::Timestamp::now().as_second()+600;
    sqlx::query("INSERT INTO customer_oauth_grants(identity_directory_id,id,client_id,user_id,session_id,security_revision,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,1,ARRAY['openid'],$6)").bind(directory).bind(grant).bind(client).bind(user).bind(session).bind(deadline).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO customer_provider_authorizations(identity_directory_id,id,user_id,client_id,connector_id,connection_id,connection_generation,binding_revision,connector_revision,security_revision,approved_scopes,oauth_grant_id,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,1,1,1,1,ARRAY['openid','https://www.googleapis.com/auth/gmail.readonly'],$7,$8)").bind(directory).bind(authorization).bind(user).bind(client).bind(connector).bind(connection).bind(grant).bind(deadline).execute(&pool).await.unwrap();
    let before: (Vec<u8>,Vec<u8>,i64,i64,String)=sqlx::query_as("SELECT access_ciphertext,refresh_ciphertext,generation,expires_at_seconds,state FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    let probe=PostgresProbe::initialize(&fixture.config(),measurements()).await.unwrap();
    assert!(probe.check().await.is_ok());
    let after: (Vec<u8>,Vec<u8>,i64,i64,String)=sqlx::query_as("SELECT access_ciphertext,refresh_ciphertext,generation,expires_at_seconds,state FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap();
    assert_eq!(before,after);
    assert_eq!(sqlx::query_scalar::<_,i32>("SELECT authorization_duration_seconds FROM customer_provider_bindings WHERE identity_directory_id=$1 AND client_id=$2").bind(directory).bind(client).fetch_one(&pool).await.unwrap(),3600);
    assert_eq!(sqlx::query_as::<_,(i64,bool)>("SELECT expires_at_seconds,revoked FROM customer_provider_authorizations WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(authorization).fetch_one(&pool).await.unwrap(),(deadline,false));
    assert_eq!(sqlx::query_scalar::<_,String>("SELECT account_email FROM customer_connections WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connection).fetch_one(&pool).await.unwrap(),"migration-provider@example.test");
    probe.close().await;
    pool.close().await;
    fixture.cleanup().await;
}
