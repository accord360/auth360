//! Transport rejects malformed/oversized inputs without reflecting secrets.
use axum::{Router, body::Body, extract::DefaultBodyLimit, http::Request, routing::post};
use customer_identity_adapters::transport::{
    ExpectedRevision, PageQuery, SafeJson, require_origin, trusted_source,
};
use http_body_util::BodyExt;
use tower::ServiceExt;

/// Malformed JSON and unbounded bodies do not become reflective error responses.
#[tokio::test]
async fn bounded_json_errors_are_safe() {
    let router = Router::new()
        .route(
            "/",
            post(|SafeJson(body): SafeJson<ExpectedRevision>| async move {
                body.validate().map(|_| "ok")
            }),
        )
        .layer(DefaultBodyLimit::max(128));
    for (body, status) in [
        (r#"{"expected_revision":"secret-canary"}"#.to_string(), 400),
        (
            r#"{"expected_revision":1,"secret-canary":true}"#.to_string(),
            400,
        ),
        ("secret-canary".repeat(30), 413),
        (r#"{"expected_revision":0}"#.to_string(), 400),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .method("POST")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert!(!String::from_utf8_lossy(&bytes).contains("secret-canary"));
    }
}
/// Forwarded addresses and origins never grant trust by their mere presence.
#[test]
fn trust_and_input_bounds() {
    let peer = "192.0.2.1".parse().unwrap();
    let client: std::net::IpAddr = "192.0.2.2".parse().unwrap();
    assert_eq!(trusted_source(peer, Some("spoofed"), &[]).unwrap(), peer);
    assert!(trusted_source(peer, Some("spoofed"), &[peer]).is_err());
    assert_eq!(
        trusted_source(peer, Some("198.51.100.1, 192.0.2.2"), &[peer]).unwrap(),
        client
    );
    assert!(
        require_origin(
            Some("https://console.test.attacker.test"),
            &["https://console.test".into()]
        )
        .is_err()
    );
    assert!(require_origin(None, &["https://console.test".into()]).is_err());
    assert!(
        require_origin(
            Some("https://console.test"),
            &["https://console.test".into()]
        )
        .is_ok()
    );
    assert_eq!(
        PageQuery {
            limit: None,
            cursor: None
        }
        .validate()
        .unwrap()
        .0,
        50
    );
    for limit in [0, 101, u16::MAX] {
        assert!(
            PageQuery {
                limit: Some(limit),
                cursor: None
            }
            .validate()
            .is_err()
        );
    }
    assert!(
        PageQuery {
            limit: None,
            cursor: Some("x".repeat(513))
        }
        .validate()
        .is_err()
    );
    assert!(
        ExpectedRevision {
            expected_revision: u64::MAX
        }
        .validate()
        .is_err()
    );
}
