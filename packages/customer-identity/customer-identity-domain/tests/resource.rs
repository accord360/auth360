//! Resource namespaces preserve exact protocol names without granting authority.
use customer_identity_domain::resource::{
    ResourceSlug, ScopeName, is_intrinsic_scope, parse_qualified_scope,
};

#[test]
fn namespace_bounds_and_qualified_names() {
    for value in [
        "",
        "-api",
        "api-",
        "1api",
        "API",
        "api:read",
        "api/read",
        "api space",
        "ápi",
    ] {
        assert!(ResourceSlug::new(value.into()).is_err(), "{value}");
    }
    assert!(ResourceSlug::new("a".repeat(63)).is_ok());
    assert!(ResourceSlug::new("a".repeat(64)).is_err());
    let resource = ResourceSlug::new("orders-v2".into()).unwrap();
    let name = ScopeName::new("Read:all.items-v2_0".into()).unwrap();
    let qualified = name.qualified(&resource);
    assert_eq!(qualified, "orders-v2:Read:all.items-v2_0");
    assert_eq!(parse_qualified_scope(&qualified).unwrap(), (resource, name));
}

#[test]
fn local_scope_validation_and_intrinsic_separation() {
    for value in [
        "",
        ":read",
        "read write",
        "read\n",
        "read\"",
        "read\\",
        "réad",
    ] {
        assert!(ScopeName::new(value.into()).is_err(), "{value}");
    }
    assert!(ScopeName::new("a".repeat(128)).is_ok());
    assert!(ScopeName::new("a".repeat(129)).is_err());
    for intrinsic in ["openid", "profile", "email"] {
        assert!(is_intrinsic_scope(intrinsic));
        assert!(parse_qualified_scope(intrinsic).is_err());
        let qualified = format!("api:{intrinsic}");
        assert!(!is_intrinsic_scope(&qualified));
        assert!(parse_qualified_scope(&qualified).is_ok());
    }
}

#[test]
fn audience_policy_and_description_bounds() {
    use customer_identity_domain::resource::{validate_audience, validate_scope_description};
    for audience in [
        "https://api.example.test",
        "https://api.example.test/v1?version=2",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
        "http://localhost:8080",
    ] {
        assert!(validate_audience(audience).is_ok(), "{audience}");
    }
    for audience in [
        "",
        "api",
        "http://api.example.test",
        "http://localhost.attacker.test",
        "https://user@example.test",
        "https://:password@example.test",
        "https://api.example.test/#fragment",
        "https://api.example.test/\nsecret",
        "file:///tmp/a",
    ] {
        assert!(validate_audience(audience).is_err(), "{audience}");
    }
    assert!(validate_scope_description(&"x".repeat(1000)).is_ok());
    assert!(validate_scope_description(&"x".repeat(1001)).is_err());
    assert!(validate_scope_description("hidden\ncontrol").is_err());
}
