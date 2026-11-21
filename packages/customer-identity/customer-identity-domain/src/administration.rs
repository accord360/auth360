//! Administrator authority is local to the deployment and separate from customers.
use identity_core_domain::identity::{IdentityDirectoryId, IdentityRef, IdentityScope};

/// Explicit administrative capabilities; these are never OAuth scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    /// Read directory metadata and settings.
    DirectoryRead,
    /// Change directory lifecycle and settings.
    DirectoryWrite,
    /// Read directory identities.
    UsersRead,
    /// Administer identities and sessions.
    UsersWrite,
    /// Read groups and memberships.
    GroupsRead,
    /// Change groups and memberships.
    GroupsWrite,
    /// Read roles and authority previews.
    RolesRead,
    /// Change scope roles and assignments.
    RolesWrite,
    /// Read application client metadata.
    ClientsRead,
    /// Change clients and one-time secrets.
    ClientsWrite,
    /// Read resource servers and scopes.
    ResourcesRead,
    /// Change resource servers and scopes.
    ResourcesWrite,
    /// Read public signing metadata.
    KeysRead,
    /// Stage, activate and retire signing keys.
    KeysWrite,
    /// Read organizations and members.
    OrganizationsRead,
    /// Administer organizations and membership.
    OrganizationsWrite,
    /// Read sanitized upstream-provider metadata.
    ProvidersRead,
    /// Administer upstream identity providers.
    ProvidersWrite,
    /// Read scoped audit events.
    AuditRead,
}
/// One grant targets exactly one directory or grants deployment ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdministratorGrant {
    /// Deployment-wide ownership, including creation and administrator recovery.
    DeploymentOwner,
    /// A bounded set of permissions in one directory only.
    Directory {
        /// Directory that owns the allowed resources.
        directory_id: IdentityDirectoryId,
        /// Explicit capabilities; no wildcard or cross-directory inheritance.
        permissions: Vec<Permission>,
    },
}
/// A freshly authenticated administrator and transactionally loaded authority.
#[derive(Debug, Clone)]
pub struct AdministratorAuthority {
    /// Management-plane subject.
    actor: IdentityRef,
    /// Current stored grants, not a client-provided claim.
    grants: Vec<AdministratorGrant>,
}
/// Pure authorization checks; stores must load grants under mutation locks.
impl AdministratorAuthority {
    /// Rejects application identities even when an ID matches an administrator.
    pub fn new(actor: IdentityRef, grants: Vec<AdministratorGrant>) -> Option<Self> {
        (actor.scope() == IdentityScope::Management).then_some(Self { actor, grants })
    }
    /// Returns attribution in the management plane only.
    pub fn actor(&self) -> IdentityRef {
        self.actor
    }
    /// True only for an explicit current deployment-owner grant.
    pub fn is_owner(&self) -> bool {
        self.grants.contains(&AdministratorGrant::DeploymentOwner)
    }
    /// Resolves authority against the exact directory.
    pub fn permits(&self, directory: IdentityDirectoryId, permission: Permission) -> bool {
        self.is_owner() || self.grants.iter().any(|grant| matches!(grant, AdministratorGrant::Directory { directory_id, permissions } if *directory_id == directory && permissions.contains(&permission)))
    }
    /// Delegation never creates authority the delegator does not already hold.
    pub fn may_delegate(&self, grant: &AdministratorGrant) -> bool {
        match grant {
            AdministratorGrant::DeploymentOwner => self.is_owner(),
            AdministratorGrant::Directory {
                directory_id,
                permissions,
            } => {
                !permissions.is_empty()
                    && permissions
                        .iter()
                        .all(|permission| self.permits(*directory_id, *permission))
            }
        }
    }
}
