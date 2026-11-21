//! Signed WebAuthn fixtures exercise actual crypto rather than mocked verifier success.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use identity_core_adapters::passkey::WebauthnPasskeys;
use identity_core_application::passkey::{CredentialResponse, PasskeyVerifier, VerifiedCredential};
use serde_json::{Value as Json, json};
use std::{
    io::Write,
    sync::{Arc, Mutex},
};

#[path = "support/passkey.rs"]
mod fixture;
use fixture::Authenticator;

/// Captures enabled trace output without accessing real service logs.
#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Write for Capture {
    /// Appends test events to the owned buffer.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    /// Memory capture has no external flush side effect.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Bounds serialization exactly as the HTTP adapter must.
fn response(value: Json) -> CredentialResponse {
    CredentialResponse::new(serde_json::to_vec(&value).unwrap()).unwrap()
}
/// Production verifier with a fixed exact test RP/origin.
fn verifier() -> WebauthnPasskeys {
    WebauthnPasskeys::new(
        "id.example.test",
        &["https://id.example.test".into()],
        false,
    )
    .unwrap()
}
/// Registers a new signed public key under a real server challenge.
fn enroll(v: &WebauthnPasskeys, a: &Authenticator, flags: u8) -> VerifiedCredential {
    let started = v
        .start_registration(&a.handle, "test account", "Test", &[])
        .unwrap();
    v.finish_registration(
        &response(a.registration(
            &started,
            "id.example.test",
            "https://id.example.test",
            flags,
        )),
        &started.state,
    )
    .unwrap()
}

/// A signed user-verified registration/assertion and counter update round-trip.
#[test]
fn registration_and_signed_authentication() {
    let v = verifier();
    let a = Authenticator::new();
    let key = enroll(&v, &a, 5);
    let started = v.start_authentication(&[key.credential]).unwrap();
    // Re-enroll same fixture locally to retain a separate credential snapshot.
    let key = enroll(&v, &a, 5);
    let verified = v
        .finish_authentication(
            &response(a.assertion(&started, "id.example.test", "https://id.example.test", 5, 1)),
            &started.state,
            &key.credential,
            &a.handle,
        )
        .unwrap();
    assert_eq!(verified.credential_id, a.id);
    assert_eq!(verified.counter, Some(1));
}

/// Challenge/origin/RP, required UP/UV, signature and subject cannot be substituted.
#[test]
fn invalid_assertion_bindings_are_rejected() {
    let v = verifier();
    let a = Authenticator::new();
    let key = enroll(&v, &a, 5);
    let started = v.start_authentication(&[key.credential]).unwrap();
    let key = enroll(&v, &a, 5);
    for (rp, origin, flags) in [
        ("wrong.example.test", "https://id.example.test", 5),
        ("id.example.test", "https://evil.example.test", 5),
        ("id.example.test", "https://id.example.test:8443", 5),
        ("id.example.test", "https://id.example.test", 1),
        ("id.example.test", "https://id.example.test", 4),
    ] {
        assert!(
            v.finish_authentication(
                &response(a.assertion(&started, rp, origin, flags, 1)),
                &started.state,
                &key.credential,
                &a.handle
            )
            .is_err()
        );
    }
    let valid = a.assertion(&started, "id.example.test", "https://id.example.test", 5, 1);
    assert!(
        v.finish_authentication(
            &response(valid.clone()),
            &started.state,
            &key.credential,
            &[0; 16]
        )
        .is_err()
    );
    let mut tampered = valid.clone();
    tampered["response"]["signature"] = json!(B64.encode([0; 64]));
    assert!(
        v.finish_authentication(
            &response(tampered),
            &started.state,
            &key.credential,
            &a.handle
        )
        .is_err()
    );
    let key2 = enroll(&v, &a, 5);
    let other = v.start_authentication(&[key2.credential]).unwrap();
    assert!(
        v.finish_authentication(&response(valid), &other.state, &key.credential, &a.handle)
            .is_err()
    );
}

/// Invalid registration never produces a persisted public credential.
#[test]
fn registration_requires_origin_rp_and_verification() {
    let v = verifier();
    let a = Authenticator::new();
    for (rp, origin, flags) in [
        ("wrong.example.test", "https://id.example.test", 5),
        ("id.example.test", "https://evil.example.test", 5),
        ("id.example.test", "https://id.example.test", 1),
        ("id.example.test", "https://id.example.test", 4),
    ] {
        let started = v
            .start_registration(&a.handle, "test", "Test", &[])
            .unwrap();
        assert!(
            v.finish_registration(
                &response(a.registration(&started, rp, origin, flags)),
                &started.state
            )
            .is_err()
        );
    }
    let started = v
        .start_registration(&a.handle, "test", "Test", &[])
        .unwrap();
    assert!(
        v.finish_registration(
            &response(a.registration_algorithm(
                &started,
                "id.example.test",
                "https://id.example.test",
                5,
                -65536
            )),
            &started.state
        )
        .is_err()
    );
}

/// Correct signatures do not compensate for wrong type, challenge or embedding.
#[test]
fn signed_client_type_challenge_and_embedding_are_bound() {
    let v = verifier();
    let a = Authenticator::new();
    let key = enroll(&v, &a, 5);
    let started = v.start_authentication(&[key.credential]).unwrap();
    let key = enroll(&v, &a, 5);
    let valid = a.assertion(&started, "id.example.test", "https://id.example.test", 5, 1);
    for (field, value) in [
        ("type", json!("webauthn.create")),
        ("challenge", json!(B64.encode([0; 32]))),
        ("crossOrigin", json!(true)),
    ] {
        assert!(
            v.finish_authentication(
                &response(a.change_client(valid.clone(), field, value)),
                &started.state,
                &key.credential,
                &a.handle
            )
            .is_err(),
            "accepted changed client field: {field}"
        );
    }
    let mut wrong_type = valid;
    wrong_type["type"] = json!("password");
    assert!(
        v.finish_authentication(
            &response(wrong_type),
            &started.state,
            &key.credential,
            &a.handle
        )
        .is_err()
    );
}

/// Synced zero counters are supported; immutable BE and positive counters are enforced.
#[test]
fn backup_flags_and_counter_regressions() {
    let v = verifier();
    let a = Authenticator::new();
    let key = enroll(&v, &a, 0x1d);
    let started = v.start_authentication(&[key.credential]).unwrap();
    let key = enroll(&v, &a, 0x1d);
    let synced = v
        .finish_authentication(
            &response(a.assertion(
                &started,
                "id.example.test",
                "https://id.example.test",
                0x1d,
                0,
            )),
            &started.state,
            &key.credential,
            &a.handle,
        )
        .unwrap();
    assert_eq!(synced.counter, Some(0));
    assert_eq!(synced.backup_eligible, Some(true));
    assert_eq!(synced.backup_state, Some(true));
    let key = enroll(&v, &a, 5);
    let started = v.start_authentication(&[key.credential]).unwrap();
    let key = enroll(&v, &a, 5);
    assert!(
        v.finish_authentication(
            &response(a.assertion(
                &started,
                "id.example.test",
                "https://id.example.test",
                0x0d,
                1
            )),
            &started.state,
            &key.credential,
            &a.handle
        )
        .is_err()
    );
    let advanced = v
        .finish_authentication(
            &response(a.assertion(&started, "id.example.test", "https://id.example.test", 5, 2)),
            &started.state,
            &key.credential,
            &a.handle,
        )
        .unwrap();
    let next = v.start_authentication(&[advanced.credential]).unwrap();
    let advanced = v
        .finish_authentication(
            &response(a.assertion(&started, "id.example.test", "https://id.example.test", 5, 2)),
            &started.state,
            &key.credential,
            &a.handle,
        )
        .unwrap();
    assert!(
        v.finish_authentication(
            &response(a.assertion(&next, "id.example.test", "https://id.example.test", 5, 1)),
            &next.state,
            &advanced.credential,
            &a.handle
        )
        .is_err()
    );
}

/// Vendor trace hooks cannot leak verification state even when the host enables TRACE.
#[test]
fn vendor_trace_material_is_suppressed_without_disabling_host_logs() {
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(bytes.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!("host-before-passkey");
        let v = verifier();
        let a = Authenticator::new();
        let started = v
            .start_registration(
                &a.handle,
                "private-state-canary",
                "Private state canary",
                &[],
            )
            .unwrap();
        let key = v
            .finish_registration(
                &response(a.registration(
                    &started,
                    "id.example.test",
                    "https://id.example.test",
                    5,
                )),
                &started.state,
            )
            .unwrap();
        let public = String::from_utf8(started.public_options).unwrap();
        let options: Json = serde_json::from_str(&public).unwrap();
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let started = v.start_authentication(&[key.credential]).unwrap();
        let key = enroll(&v, &a, 5);
        v.finish_authentication(
            &response(a.assertion(&started, "id.example.test", "https://id.example.test", 5, 1)),
            &started.state,
            &key.credential,
            &a.handle,
        )
        .unwrap();
        tracing::info!("host-after-passkey");
        let logs = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("host-before-passkey") && logs.contains("host-after-passkey"));
        assert!(!logs.contains("private-state-canary"));
        assert!(!logs.contains(challenge));
        assert!(!logs.contains("webauthn_rs_core"));
    });
}
