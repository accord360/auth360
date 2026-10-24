//! Narrow provider administration and upstream OIDC transport capabilities.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::provider::ProviderRegistration;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Safe provider metadata without recoverable secrets.
pub struct Provider {
    /// Directory-local identity.
    pub id: IdentityId,
    /// Display label.
    pub name: String,
    /// Provider kind.
    pub kind: String,
    /// Exact immutable issuer.
    pub issuer: String,
    /// Registered upstream client.
    pub client_id: String,
    /// Current login/link eligibility.
    pub enabled: bool,
    /// Whether protected secret material exists.
    pub has_secret: bool,
    /// Optimistic configuration revision.
    pub revision: u64,
}
/// Validated discovery endpoints; no untrusted endpoint is used before network policy checks.
pub struct ProviderMetadata {
    /// Exact issuer.
    pub issuer: String,
    /// Browser authorization endpoint.
    pub authorization_endpoint: String,
    /// Server-only token endpoint.
    pub token_endpoint: String,
    /// Bounded public key document endpoint.
    pub jwks_uri: String,
}
/// Atomic provider management with no framework types in the application boundary.
pub trait Providers: Send + Sync {
    /// Fetches constrained metadata, then rechecks authority before committing.
    fn create_provider(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        input: ProviderRegistration,
    ) -> impl Future<Output = Result<Provider, AdministrationError>> + Send;
    /// Lists safe metadata with exact-directory permission and bounded pagination.
    fn providers(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<Provider>, AdministrationError>> + Send;
    /// Reads one current provider without secret material.
    fn provider(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<Provider, AdministrationError>> + Send;
    /// Changes label/eligibility while invalidating older method evidence.
    fn update_provider(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        name: String,
        enabled: bool,
    ) -> impl Future<Output = Result<Provider, AdministrationError>> + Send;
    /// Retires only without live identity references; retains audit identity.
    fn retire_provider(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<(), AdministrationError>> + Send;
    /// Replaces encrypted secret under a fresh version-bound custody context.
    fn replace_provider_secret(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        secret: String,
    ) -> impl Future<Output = Result<Provider, AdministrationError>> + Send;
}
/// Provider network access is injectable and independently constrained.
pub trait ProviderDiscovery: Send + Sync {
    /// Resolves only exact supported issuer metadata, rejecting unsafe endpoints and capabilities.
    fn discover(
        &self,
        registration: &ProviderRegistration,
    ) -> impl Future<Output = Result<ProviderMetadata, AdministrationError>> + Send;
}
