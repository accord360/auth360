//! Assignment, entitlement and allowance remain independent authority gates.
use customer_identity_domain::authority::{EffectiveAuthority, ScopeEntitlement};
use identity_core_domain::identity::IdentityId;
use uuid::Uuid;
/// Generates an isolated domain identity.
fn id() -> IdentityId {
    IdentityId::from_uuid(Uuid::new_v4())
}
#[test]
fn all_requested_scopes_must_pass_both_gates() {
    let role = id();
    let read = ScopeEntitlement {
        id: id(),
        resource: id(),
        audience: "https://api.example.test".into(),
        name: "api:read".into(),
    };
    let write = ScopeEntitlement {
        id: id(),
        name: "api:write".into(),
        ..read.clone()
    };
    let authority = EffectiveAuthority::resolve(
        true,
        false,
        vec![role, role],
        vec![read.clone(), read.clone(), write.clone()],
        &[read.id],
    );
    assert_eq!(authority.roles.len(), 1);
    assert_eq!(authority.entitled.len(), 2);
    assert!(authority.permitted.is_empty());
    assert!(authority.authorize_requested(&[]).is_err());
    let authority = EffectiveAuthority::resolve(
        true,
        true,
        vec![role],
        vec![read.clone(), write.clone()],
        &[read.id],
    );
    assert_eq!(
        authority.authorize_requested(&[read.id]).unwrap(),
        vec![read.clone()]
    );
    assert!(authority.authorize_requested(&[read.id, write.id]).is_err());
    assert!(authority.authorize_requested(&[read.id, read.id]).is_err());
    assert!(authority.authorize_requested(&[]).is_ok());
    let authority =
        EffectiveAuthority::resolve(false, true, vec![role], vec![read.clone()], &[read.id]);
    assert!(authority.entitled.is_empty());
    assert!(authority.roles.is_empty());
    assert!(authority.authorize_requested(&[]).is_err());
}
