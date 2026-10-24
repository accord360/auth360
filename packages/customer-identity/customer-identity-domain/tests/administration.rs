//! Domain lifecycle, isolation and delegation regression cases.
use customer_identity_domain::{
    administration::{AdministratorAuthority, AdministratorGrant, Permission},
    directory::{DirectoryError, DirectoryStatus, IdentityDirectory, SignupPolicy},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope};
use uuid::Uuid;

/// Lifecycle changes preserve immutable identity and reject stale/terminal writes.
#[test]
fn directory_transition_and_revision() {
    let id = IdentityDirectoryId::from_uuid(Uuid::from_u128(1));
    let issuer = "https://example.test/directories/1";
    let mut directory = IdentityDirectory::new(id, "Customers".into(), issuer.into()).unwrap();
    assert_eq!(
        directory.update(1, " ".into(), SignupPolicy::Open),
        Err(DirectoryError::Invalid)
    );
    assert_eq!(directory.revision(), 1);
    directory.transition(1, DirectoryStatus::Disabled).unwrap();
    assert_eq!(
        directory.transition(1, DirectoryStatus::Active),
        Err(DirectoryError::Conflict)
    );
    directory.transition(2, DirectoryStatus::Active).unwrap();
    directory.transition(3, DirectoryStatus::Retired).unwrap();
    assert_eq!(
        directory.transition(4, DirectoryStatus::Active),
        Err(DirectoryError::Retired)
    );
    assert_eq!(directory.issuer(), issuer);
    assert_eq!(directory.id(), id);
}
/// Matching account UUIDs cannot cross planes or widen directory delegation.
#[test]
fn authority_is_scoped_and_delegation_is_subset() {
    let a = IdentityDirectoryId::from_uuid(Uuid::from_u128(1));
    let b = IdentityDirectoryId::from_uuid(Uuid::from_u128(2));
    let id = IdentityId::from_uuid(Uuid::from_u128(3));
    assert!(
        AdministratorAuthority::new(
            IdentityRef::new(id, IdentityScope::Application { directory_id: a }),
            vec![AdministratorGrant::DeploymentOwner]
        )
        .is_none()
    );
    let authority = AdministratorAuthority::new(
        IdentityRef::new(id, IdentityScope::Management),
        vec![AdministratorGrant::Directory {
            directory_id: a,
            permissions: vec![Permission::UsersRead],
        }],
    )
    .unwrap();
    assert!(authority.permits(a, Permission::UsersRead));
    assert!(!authority.permits(b, Permission::UsersRead));
    assert!(!authority.may_delegate(&AdministratorGrant::DeploymentOwner));
    assert!(!authority.may_delegate(&AdministratorGrant::Directory {
        directory_id: a,
        permissions: vec![Permission::UsersRead, Permission::UsersWrite]
    }));
    assert!(authority.may_delegate(&AdministratorGrant::Directory {
        directory_id: a,
        permissions: vec![Permission::UsersRead]
    }));
}
