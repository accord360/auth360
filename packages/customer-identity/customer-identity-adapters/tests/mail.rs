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
