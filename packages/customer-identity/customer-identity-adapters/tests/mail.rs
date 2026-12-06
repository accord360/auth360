//! Explicit local capture, envelope validation and real loopback SMTP protocol tests.
use customer_identity_adapters::{
    challenge_store::{ChallengeDelivery, challenge_context},
    mail::{
        EncryptedMailDelivery, LocalMailCapture, SmtpMailTransport, SmtpSecurity, SmtpSettings,
    },
};
use customer_identity_application::delivery::{
    DeliverMessage, DeliveryJob, DeliveryPurpose, MailMessage, MailTransport,
};
use customer_identity_domain::challenge::ChallengePurpose;
use identity_core_adapters::envelope::LocalSecretEnvelope;
use identity_core_application::{ports::envelope::SecretEnvelope, session::token::SessionToken};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use uuid::Uuid;

/// Explicit nonproduction message with no external recipient.
fn message() -> MailMessage {
    MailMessage {
        id: IdentityId::from_uuid(Uuid::new_v4()),
        scope: IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(Uuid::new_v4()),
        },
        recipient: "recipient@example.test".into(),
        purpose: DeliveryPurpose::Customer(ChallengePurpose::Invitation),
        token: SessionToken::new("mail-secret-canary".into()).unwrap(),
    }
}
/// Capture is bounded and substitution fails before the configured transport receives plaintext.
#[tokio::test]
async fn bounded_capture_and_authenticated_decryption() {
    let capture = LocalMailCapture::default();
    for _ in 0..32 {
        capture.send(message()).await.unwrap();
    }
    assert!(capture.send(message()).await.is_err());
    assert_eq!(capture.take().unwrap().len(), 32);
    assert!(capture.take().unwrap().is_empty());
    let envelope = LocalSecretEnvelope::new(&[4; 32]).unwrap();
    let directory = IdentityDirectoryId::from_uuid(Uuid::new_v4());
    let user = IdentityId::from_uuid(Uuid::new_v4());
    let id = IdentityId::from_uuid(Uuid::new_v4());
    let purpose = ChallengePurpose::Activation;
    let payload = serde_json::to_vec(&ChallengeDelivery {
        recipient: "recipient@example.test".into(),
        token: format!("{}.mail-secret-canary", id.as_uuid()),
        purpose: purpose.as_str().into(),
    })
    .unwrap();
    let ciphertext = envelope
        .seal(challenge_context(directory, user, purpose, id), &payload)
        .await
        .unwrap();
    let mut job = DeliveryJob {
        context: challenge_context(directory, user, purpose, id),
        id,
        purpose: DeliveryPurpose::Customer(purpose),
        lease: IdentityId::from_uuid(Uuid::new_v4()),
        encrypted_payload: ciphertext,
    };
    let delivery = EncryptedMailDelivery::new(envelope, capture.clone());
    delivery.deliver(&job).await.unwrap();
    assert_eq!(capture.take().unwrap().len(), 1);
    job.context.token.subject = IdentityId::from_uuid(Uuid::new_v4());
    let failure = delivery.deliver(&job).await.unwrap_err();
    assert_eq!(format!("{failure:?}"), "DeliveryUnavailable");
    assert!(capture.take().unwrap().is_empty());
}

/// Starts one scripted SMTP session; it never connects to a real provider or recipient.
async fn smtp_fixture() -> (std::net::SocketAddr, tokio::task::JoinHandle<String>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket
            .write_all(b"220 localhost fixture\r\n")
            .await
            .unwrap();
        let (read, mut write) = socket.split();
        let mut reader = BufReader::new(read);
        let mut transcript = String::new();
        let mut data = false;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            transcript.push_str(&line);
            if data {
                if line == ".\r\n" {
                    data = false;
                    write.write_all(b"250 accepted\r\n").await.unwrap();
                }
            } else if line.starts_with("EHLO") {
                write
                    .write_all(b"250-localhost\r\n250 8BITMIME\r\n")
                    .await
                    .unwrap();
            } else if line.starts_with("DATA") {
                data = true;
                write.write_all(b"354 send data\r\n").await.unwrap();
            } else if line.starts_with("QUIT") {
                write.write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else {
                write.write_all(b"250 ok\r\n").await.unwrap();
            }
        }
        transcript
    });
    (address, task)
}
/// Local SMTP round-trip exercises the real adapter and mandatory STARTTLS refuses downgrade.
#[tokio::test]
async fn smtp_local_delivery_and_tls_downgrade_refusal() {
    let (address, server) = smtp_fixture().await;
    let smtp = SmtpMailTransport::new(SmtpSettings {
        host: "localhost".into(),
        port: address.port(),
        security: SmtpSecurity::LocalFixture(address),
        credentials: None,
        from: "identity@example.test".into(),
        ui_origin: "http://127.0.0.1:3000/customer-identity/11111111-1111-4111-8111-111111111111"
            .into(),
    })
    .unwrap();
    smtp.send(message()).await.unwrap();
    drop(smtp);
    let transcript = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert!(transcript.contains("RCPT TO:<recipient@example.test>"));
    assert!(transcript.contains("Message-ID:"));
    assert!(
        transcript.replace("=\r\n", "").contains(
            "/customer-identity/11111111-1111-4111-8111-111111111111/identity-directories/"
        )
    );
    let (address, server) = smtp_fixture().await;
    let smtp = SmtpMailTransport::new(SmtpSettings {
        host: address.ip().to_string(),
        port: address.port(),
        security: SmtpSecurity::StartTls,
        credentials: Some(("username-canary".into(), "password-canary".into())),
        from: "identity@example.test".into(),
        ui_origin: "https://ui.example.test".into(),
    })
    .unwrap();
    assert!(smtp.send(message()).await.is_err());
    drop(smtp);
    let transcript = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert!(!transcript.contains("AUTH"));
    assert!(!transcript.contains("DATA"));
    assert!(!transcript.contains("canary"));
}
/// Plaintext fixture mode cannot address non-loopback systems or send credentials.
#[test]
fn smtp_configuration_fails_closed() {
    assert!(
        SmtpMailTransport::new(SmtpSettings {
            host: "example.test".into(),
            port: 25,
            security: SmtpSecurity::LocalFixture("192.0.2.1:25".parse().unwrap()),
            credentials: None,
            from: "identity@example.test".into(),
            ui_origin: "https://ui.example.test".into()
        })
        .is_err()
    );
    assert!(
        SmtpMailTransport::new(SmtpSettings {
            host: "smtp.example.test".into(),
            port: 465,
            security: SmtpSecurity::Tls,
            credentials: None,
            from: "identity@example.test".into(),
            ui_origin: "http://ui.example.test".into()
        })
        .is_err()
    );
}

/// Complete delivery configuration requires distinct keys, trusted UI and explicit transport security.
#[test]
fn delivery_configuration_is_explicit_and_secret_safe() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use customer_identity_adapters::{
        auth_config::AuthenticationConfig, delivery_config::DeliveryConfig,
    };
    let authentication = AuthenticationConfig {
        admin_key: [1; 32],
        user_key: [2; 32],
        public_origin: "https://identity.example.test".into(),
        trusted_proxies: vec![],
    };
    let values = std::collections::HashMap::from([
        ("CUSTOMER_MAIL_TRANSPORT", "smtp".into()),
        ("CUSTOMER_CHALLENGE_KEY", URL_SAFE_NO_PAD.encode([3; 32])),
        (
            "CUSTOMER_DELIVERY_ENCRYPTION_KEY",
            URL_SAFE_NO_PAD.encode([4; 32]),
        ),
        ("CUSTOMER_SMTP_HOST", "smtp.example.test".into()),
        ("CUSTOMER_SMTP_SECURITY", "starttls".into()),
        ("CUSTOMER_SMTP_FROM", "identity@example.test".into()),
        ("CUSTOMER_AUTH_UI_ORIGIN", "https://ui.example.test".into()),
    ]);
    assert!(
        DeliveryConfig::parse(&|key| values.get(key).cloned(), Some(&authentication))
            .unwrap()
            .is_some()
    );
    for (key, value) in [
        ("CUSTOMER_CHALLENGE_KEY", URL_SAFE_NO_PAD.encode([1; 32])),
        (
            "CUSTOMER_DELIVERY_ENCRYPTION_KEY",
            URL_SAFE_NO_PAD.encode([3; 32]),
        ),
        ("CUSTOMER_SMTP_SECURITY", "local_fixture".into()),
        (
            "CUSTOMER_AUTH_UI_ORIGIN",
            "http://public.example.test".into(),
        ),
        ("CUSTOMER_SMTP_PASSWORD", "secret-canary".into()),
    ] {
        let mut invalid = values.clone();
        invalid.insert(key, value);
        let error = DeliveryConfig::parse(&|key| invalid.get(key).cloned(), Some(&authentication))
            .err()
            .unwrap();
        assert!(!format!("{error:?}").contains("secret-canary"));
    }
    assert!(
        DeliveryConfig::parse(
            &|key| (key == "CUSTOMER_SMTP_HOST").then(|| "smtp.example.test".into()),
            Some(&authentication)
        )
        .is_err()
    );
}

/// Every purpose uses the same deterministic API handoff, including both identity planes.
#[tokio::test]
async fn relay_renders_every_delivery_purpose_and_reuses_logical_key() {
    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode},
        routing::post,
    };
    use customer_identity_adapters::relay_mail::{RelayMailSettings, RelayMailTransport};
    use std::sync::{Arc, Mutex};
    type Captures = Arc<Mutex<Vec<(HeaderMap, serde_json::Value)>>>;
    async fn accept(
        State(captures): State<Captures>,
        headers: HeaderMap,
        Json(payload): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        captures.lock().unwrap().push((headers, payload));
        (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({"message_id":"queued-1","status":"queued"})),
        )
    }
    let captures = Captures::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        axum::serve(
            listener,
            Router::new()
                .route("/v1/messages", post(accept))
                .with_state(captures.clone()),
        )
        .into_future(),
    );
    let transport = RelayMailTransport::new(RelayMailSettings {
        endpoint,
        sender_id: "identity-email".into(),
        service_key: "fixture-service-key".into(),
        ui_origin: "http://localhost:3012/customer-identity/11111111-1111-4111-8111-111111111111"
            .into(),
        local: true,
    })
    .unwrap();
    let purposes = [
        DeliveryPurpose::Customer(ChallengePurpose::Activation),
        DeliveryPurpose::Customer(ChallengePurpose::Verification),
        DeliveryPurpose::Customer(ChallengePurpose::Recovery),
        DeliveryPurpose::Customer(ChallengePurpose::Invitation),
        DeliveryPurpose::Customer(ChallengePurpose::PasskeySignup),
        DeliveryPurpose::Customer(ChallengePurpose::PasskeyRecovery),
        DeliveryPurpose::OrganizationInvitation,
        DeliveryPurpose::AdministratorInvitation,
        DeliveryPurpose::AdministratorRecovery,
        DeliveryPurpose::PasskeySecurityNotice,
    ];
    for purpose in purposes {
        let id = IdentityId::from_uuid(Uuid::new_v4());
        let directory = IdentityDirectoryId::from_uuid(Uuid::new_v4());
        for _ in 0..2 {
            let mut mail = message();
            mail.id = id;
            mail.purpose = purpose;
            mail.scope = if matches!(
                purpose,
                DeliveryPurpose::AdministratorInvitation | DeliveryPurpose::AdministratorRecovery
            ) {
                IdentityScope::Management
            } else {
                IdentityScope::Application {
                    directory_id: directory,
                }
            };
            transport.send(mail).await.unwrap();
        }
    }
    let captured = captures.lock().unwrap();
    assert_eq!(captured.len(), purposes.len() * 2);
    for (index, pair) in captured.chunks_exact(2).enumerate() {
        assert_eq!(pair[0].1, pair[1].1);
        assert_eq!(pair[0].0["idempotency-key"], pair[1].0["idempotency-key"]);
        assert_eq!(pair[0].0["authorization"], "Bearer fixture-service-key");
        let payload = &pair[0].1;
        assert_eq!(payload["purpose"], "transactional");
        assert_eq!(payload["channel"], "email");
        assert_eq!(payload["sender_id"], "identity-email");
        assert_eq!(payload["to"], "recipient@example.test");
        let body = payload["content"]["body"].as_str().unwrap();
        assert!(body.contains(
            "http://localhost:3012/customer-identity/11111111-1111-4111-8111-111111111111/"
        ));
        if purposes[index] == DeliveryPurpose::PasskeySecurityNotice {
            assert!(!body.contains("mail-secret-canary"));
            assert!(!body.contains("?token="));
        } else {
            assert!(body.contains("?token=mail-secret-canary"));
            assert!(body.contains(purposes[index].as_str()));
        }
        if matches!(
            purposes[index],
            DeliveryPurpose::AdministratorInvitation | DeliveryPurpose::AdministratorRecovery
        ) {
            assert!(body.contains("/admin/"));
        } else {
            assert!(body.contains("/identity-directories/"));
        }
    }
    server.abort();
}

/// Production/private HTTP and conflicting transports fail before any submission.
#[test]
fn relay_configuration_requires_explicit_complete_exclusive_settings() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use customer_identity_adapters::{
        auth_config::AuthenticationConfig, delivery_config::DeliveryConfig,
    };
    let auth = AuthenticationConfig {
        admin_key: [1; 32],
        user_key: [2; 32],
        public_origin: "https://identity.example.test".into(),
        trusted_proxies: vec![],
    };
    assert!(
        DeliveryConfig::parse(
            &|key| (key == "CUSTOMER_AUTH_UI_ORIGIN")
                .then(|| "https://identity.example.test".into()),
            Some(&auth)
        )
        .unwrap()
        .is_none()
    );
    let values = std::collections::HashMap::from([
        ("CUSTOMER_MAIL_TRANSPORT", "relay360".to_owned()),
        ("CUSTOMER_CHALLENGE_KEY", URL_SAFE_NO_PAD.encode([3; 32])),
        (
            "CUSTOMER_DELIVERY_ENCRYPTION_KEY",
            URL_SAFE_NO_PAD.encode([4; 32]),
        ),
        (
            "CUSTOMER_RELAY360_ENDPOINT",
            "https://relay.internal.test".into(),
        ),
        ("CUSTOMER_RELAY360_SENDER_ID", "identity-email".into()),
        ("CUSTOMER_RELAY360_SERVICE_KEY", "secret-canary".into()),
        (
            "CUSTOMER_AUTH_UI_ORIGIN",
            "https://identity.example.test".into(),
        ),
    ]);
    assert!(
        DeliveryConfig::parse(&|k| values.get(k).cloned(), Some(&auth))
            .unwrap()
            .is_some()
    );
    for key in values.keys() {
        let mut v = values.clone();
        v.remove(key);
        assert!(
            DeliveryConfig::parse(&|k| v.get(k).cloned(), Some(&auth)).is_err(),
            "{key}"
        );
    }
    for (key, value) in [
        ("CUSTOMER_SMTP_HOST", "smtp.example.test"),
        ("CUSTOMER_RELAY360_ENDPOINT", "http://relay.internal.test"),
        (
            "CUSTOMER_RELAY360_ENDPOINT",
            "https://user:password@relay.internal.test",
        ),
        (
            "CUSTOMER_RELAY360_ENDPOINT",
            "https://relay.internal.test/?token=secret",
        ),
        ("CUSTOMER_RELAY360_SERVICE_KEY", "bad\nkey"),
        ("CUSTOMER_AUTH_UI_ORIGIN", "http://identity.example.test"),
        ("CUSTOMER_RELAY360_SERVICE_KEY_FILE", "/missing"),
    ] {
        let mut v = values.clone();
        v.insert(key, value.into());
        let error = DeliveryConfig::parse(&|k| v.get(k).cloned(), Some(&auth))
            .err()
            .unwrap();
        assert!(!format!("{error:?}").contains("secret-canary"));
    }
    let dir = std::env::temp_dir().join(format!("auth360-relay-key-{}", Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("key");
    std::fs::write(&file, "file-secret-canary\n").unwrap();
    let mut values = values;
    values.remove("CUSTOMER_RELAY360_SERVICE_KEY");
    values.insert(
        "CUSTOMER_RELAY360_SERVICE_KEY_FILE",
        file.to_str().unwrap().into(),
    );
    assert!(DeliveryConfig::parse(&|k| values.get(k).cloned(), Some(&auth)).is_ok());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Receipt/status failures cannot acknowledge a job; redirects never forward service credentials.
#[tokio::test]
async fn relay_rejects_invalid_acceptance_and_preserves_ambiguous_retry() {
    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::post,
    };
    use identity_core_adapters::relay_mail::{RelayClient, RelaySettings};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    let forwarded = Arc::new(AtomicUsize::new(0));
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("http://{}/steal", target.local_addr().unwrap());
    let count = forwarded.clone();
    let redirect_target = tokio::spawn(
        axum::serve(
            target,
            Router::new().route(
                "/steal",
                post(move || {
                    let count = count.clone();
                    async move {
                        count.fetch_add(1, Ordering::SeqCst);
                        StatusCode::ACCEPTED
                    }
                }),
            ),
        )
        .into_future(),
    );
    for (status, body) in [
        (200, r#"{"message_id":"one","status":"queued"}"#.to_owned()),
        (202, "{}".into()),
        (202, r#"{"message_id":"one","status":"delivered"}"#.into()),
        (202, r#"{"message_id":"","status":"queued"}"#.into()),
        (202, "x".repeat(4097)),
        (400, "validation-secret-canary".into()),
        (401, "key-secret-canary".into()),
        (403, "denied".into()),
        (409, "conflict".into()),
        (429, "throttled".into()),
        (503, "unavailable".into()),
        (307, "".into()),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let location = location.clone();
        let server = tokio::spawn(
            axum::serve(
                listener,
                Router::new().route(
                    "/v1/messages",
                    post(move || {
                        let body = body.clone();
                        let location = location.clone();
                        async move {
                            (
                                StatusCode::from_u16(status).unwrap(),
                                [
                                    ("content-type", "application/json".to_owned()),
                                    ("location", location),
                                ],
                                body,
                            )
                        }
                    }),
                ),
            )
            .into_future(),
        );
        let client = RelayClient::new(RelaySettings {
            endpoint,
            sender_id: "identity-email".into(),
            service_key: "service-secret-canary".into(),
            local: true,
        })
        .unwrap();
        let failure = client
            .send("logical-1", "recipient@example.test", "Subject", "Body")
            .await
            .unwrap_err();
        assert_eq!(format!("{failure:?}"), "RelayUnavailable");
        assert!(!failure.to_string().contains("canary"));
        server.abort();
    }
    assert_eq!(forwarded.load(Ordering::SeqCst), 0);
    redirect_target.abort();
    type Stored = Arc<Mutex<Vec<(String, serde_json::Value)>>>;
    async fn ambiguous(
        State(stored): State<Stored>,
        headers: HeaderMap,
        Json(payload): Json<serde_json::Value>,
    ) -> axum::response::Response {
        let key = headers["idempotency-key"].to_str().unwrap().to_owned();
        let mut stored = stored.lock().unwrap();
        if stored.is_empty() {
            stored.push((key, payload));
            return (
                StatusCode::ACCEPTED,
                [("content-type", "application/json")],
                "{lost-receipt",
            )
                .into_response();
        }
        assert_eq!(stored[0], (key, payload));
        (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({"message_id":"original-message","status":"queued"})),
        )
            .into_response()
    }
    let stored = Stored::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        axum::serve(
            listener,
            Router::new()
                .route("/v1/messages", post(ambiguous))
                .with_state(stored.clone()),
        )
        .into_future(),
    );
    let client = RelayClient::new(RelaySettings {
        endpoint,
        sender_id: "identity-email".into(),
        service_key: "fixture".into(),
        local: true,
    })
    .unwrap();
    assert!(
        client
            .send("logical-1", "recipient@example.test", "Subject", "Body")
            .await
            .is_err()
    );
    assert!(
        client
            .send("logical-1", "recipient@example.test", "Subject", "Body")
            .await
            .is_ok()
    );
    assert_eq!(stored.lock().unwrap().len(), 1);
    server.abort();
}
