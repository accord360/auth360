//! Public signing-key administration contracts; protected material never crosses them.
use crate::administration::{AdministrationError, AdministratorContext};
use customer_identity_domain::signing::SigningKeyStatus;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use std::future::Future;
/// Metadata and public verification material for one immutable key identity.
pub struct SigningKey {
    /// Key identity and JOSE kid.
    pub id: IdentityId,
    /// Immutable owning directory.
    pub directory: IdentityDirectoryId,
    /// Public uncompressed SEC1 point, never private material.
    pub public_key: Vec<u8>,
    /// Lifecycle state.
    pub status: SigningKeyStatus,
    /// Earliest allowed retirement after replacement.
    pub retain_until: Option<i64>,
    /// Optimistic revision.
    pub revision: u64,
}
/// Narrow custody-backed key administration with atomic audit and activation serialization.
pub trait SigningKeys: Send + Sync {
    /// Stages locally generated or allowlisted remote material under exact owner context.
    fn stage_key(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        reference: Option<String>,
    ) -> impl Future<Output = Result<SigningKey, AdministrationError>> + Send;
    /// Reads public metadata only.
    fn read_key(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> impl Future<Output = Result<SigningKey, AdministrationError>> + Send;
    /// Lists a bounded directory-local page, including terminal key history.
    fn list_keys(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<SigningKey>, AdministrationError>> + Send;
    /// Activates one staged key and preserves the previous public key's overlap.
    fn activate_key(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<SigningKey, AdministrationError>> + Send;
    /// Retires only eligible nonactive keys and purges their protected material.
    fn retire_key(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> impl Future<Output = Result<SigningKey, AdministrationError>> + Send;
}
