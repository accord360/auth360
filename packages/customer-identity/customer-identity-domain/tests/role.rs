//! Role definitions contain bounded stable scope identities, never permission names.
use customer_identity_domain::role::RoleSettings;
use identity_core_domain::identity::IdentityId;
use uuid::Uuid;
#[test]
fn role_scope_ids_are_unique_and_bounded() {
    let id = IdentityId::from_uuid(Uuid::new_v4());
    let mut role = RoleSettings {
        name: "Reader".into(),
        enabled: true,
        scope_ids: vec![id],
    };
    assert!(role.validate().is_ok());
    role.scope_ids.push(id);
    assert!(role.validate().is_err());
    role.scope_ids = (0..101)
        .map(|_| IdentityId::from_uuid(Uuid::new_v4()))
        .collect();
    assert!(role.validate().is_err());
    role.scope_ids.pop();
    assert!(role.validate().is_ok());
    role.name = "  ".into();
    assert!(role.validate().is_err());
}
