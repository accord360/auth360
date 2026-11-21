//! Client compatibility and exact redirect registration regressions.
use customer_identity_domain::client::{ClientAuthentication, ClientSettings, validate_redirect};
/// Valid interactive public registration.
fn public() -> ClientSettings {
    ClientSettings {
        admission: customer_identity_domain::client::ClientAdmission::AssignedOnly,
        name: "App".into(),
        enabled: true,
        authentication: ClientAuthentication::None,
        authorization_code: true,
        refresh_token: true,
        client_credentials: false,
        require_pkce: true,
        require_dpop: false,
        require_organization: false,
        redirect_uris: vec!["https://app.example.test/callback".into()],
        post_logout_redirect_uris: vec![],
        oidc_scopes: vec!["openid".into()],
        scope_ids: vec![],
    }
}
#[test]
fn incompatible_grants_and_redirects_fail_closed() {
    assert!(public().validate().is_ok());
    let mut value = public();
    value.require_pkce = false;
    assert!(value.validate().is_err());
    let mut value = public();
    value.client_credentials = true;
    assert!(value.validate().is_err());
    let mut value = public();
    value.authorization_code = false;
    assert!(value.validate().is_err());
    let mut value = public();
    value.redirect_uris.clear();
    assert!(value.validate().is_err());
    let mut value = public();
    value.oidc_scopes = vec!["email".into()];
    assert!(value.validate().is_err());
    let mut value = public();
    value.redirect_uris.push(value.redirect_uris[0].clone());
    assert!(value.validate().is_err());
    for uri in [
        "https://app.example.test/*",
        "https://user:pass@app.example.test/cb",
        "https://app.example.test/cb#fragment",
        "http://remote.example.test/cb",
        "javascript:alert(1)",
    ] {
        assert!(validate_redirect(uri).is_err());
    }
    assert!(validate_redirect("http://127.0.0.1:8080/callback?exact=yes").is_ok());
    assert!(ClientAuthentication::parse("private_key_jwt").is_err());
}
#[test]
fn machine_grants_require_confidential_authentication() {
    let mut value = public();
    value.authorization_code = false;
    value.refresh_token = false;
    value.client_credentials = true;
    value.redirect_uris.clear();
    value.oidc_scopes.clear();
    assert!(value.validate().is_err());
    value.authentication = ClientAuthentication::ClientSecretBasic;
    assert!(value.validate().is_ok());
}

#[test]
fn verified_directory_admission_is_oidc_only_and_explicit() {
    use customer_identity_domain::client::ClientAdmission;
    let mut value = public();
    assert_eq!(value.admission, ClientAdmission::AssignedOnly);
    value.admission = ClientAdmission::VerifiedDirectoryMembers;
    assert!(value.validate().is_ok());
    value.oidc_scopes.clear();
    assert!(value.validate().is_err());
    value.oidc_scopes.push("openid".into());
    value
        .scope_ids
        .push(identity_core_domain::identity::IdentityId::from_uuid(
            uuid::Uuid::new_v4(),
        ));
    assert!(value.validate().is_err());
    value.scope_ids.clear();
    value.client_credentials = true;
    assert!(value.validate().is_err());
    assert!(ClientAdmission::parse("everyone").is_err());
    for policy in [
        ClientAdmission::AssignedOnly,
        ClientAdmission::VerifiedDirectoryMembers,
    ] {
        assert_eq!(ClientAdmission::parse(policy.as_str()), Ok(policy));
    }
}
