//! Focused resource-server and scope capabilities with atomic audit contracts.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::resource::{ResourceSlug, ScopeName};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;

/// Resource metadata; audience validation is enforced before persistence.
pub struct ResourceServer {
    /// Stable identity used by grants instead of a reusable name.
    pub id: IdentityId,
    /// Immutable directory owner.
    pub directory: IdentityDirectoryId,
    /// Immutable namespace for qualified scope names.
    pub slug: ResourceSlug,
    /// Display name.
    pub name: String,
    /// Exact audience string, retained in issued-grant ceilings.
    pub audience: String,
    /// Whether scopes can currently contribute authority.
    pub enabled: bool,
    /// Current optimistic revision.
    pub revision: u64,
}
/// Mutable resource properties, never its identity or namespace.
pub struct ResourceSettings {
    /// Bounded display name.
    pub name: String,
    /// Exact validated audience.
    pub audience: String,
    /// Current authorization eligibility.
    pub enabled: bool,
}
/// Resource scope identified independently of its reusable display value.
pub struct ResourceScope {
    /// Stable scope identity.
    pub id: IdentityId,
    /// Owning resource identity.
    pub resource: IdentityId,
    /// Exact local protocol name.
    pub name: ScopeName,
    /// Current qualified protocol name.
    pub qualified_name: String,
    /// Human-readable explanation.
    pub description: String,
    /// Whether both scope and resource are currently enabled.
    pub eligible: bool,
    /// Scope-local eligibility switch.
    pub enabled: bool,
    /// Optimistic scope revision.
    pub revision: u64,
}
/// Narrow resource lifecycle port; every write rechecks authority and appends audit.
pub trait ResourceAdministration: Send + Sync {
    /// Creates a unique directory namespace and audience.
    fn create_resource(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        slug: ResourceSlug,
        settings: ResourceSettings,
    ) -> impl Future<Output = Result<ResourceServer, AdministrationError>> + Send;
    /// Reads an authorized same-directory resource.
    fn read_resource(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<ResourceServer, AdministrationError>> + Send;
    /// Lists a bounded UUID keyset page.
    fn list_resources(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<ResourceServer>, AdministrationError>> + Send;
    /// Updates mutable settings after checking the exact revision.
    fn update_resource(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        settings: ResourceSettings,
    ) -> impl Future<Output = Result<ResourceServer, AdministrationError>> + Send;
    /// Retires a resource only after checking all live dependencies in the same transaction.
    fn retire_resource(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
/// Scope catalog operations; names never substitute for scope identities in grants.
pub trait ResourceScopes: Send + Sync {
    /// Creates a new scope identity with a unique live local name.
    fn create_scope(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        resource: IdentityId,
        name: ScopeName,
        description: String,
    ) -> impl Future<Output = Result<ResourceScope, AdministrationError>> + Send;
    /// Lists one resource's scopes, or the directory catalog under roles.read.
    fn list_scopes(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        resource: Option<IdentityId>,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<ResourceScope>, AdministrationError>> + Send;
    /// Updates description and eligibility without changing scope identity or name.
    fn update_scope(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        resource: IdentityId,
        id: IdentityId,
        revision: u64,
        settings: ScopeSettings,
    ) -> impl Future<Output = Result<ResourceScope, AdministrationError>> + Send;
    /// Refuses removal while live client grants still reference the scope.
    fn retire_scope(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        resource: IdentityId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
}
/// Mutable scope metadata, independent of its stable grant identity.
pub struct ScopeSettings {
    /// Human-readable explanation, bounded to 1,000 characters.
    pub description: String,
    /// Scope-local authorization eligibility.
    pub enabled: bool,
}
