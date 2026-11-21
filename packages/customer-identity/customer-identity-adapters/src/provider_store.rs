//! Independent federation persistence with version-bound custody and constrained discovery.
use crate::{
    custody::Custody,
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
    provider_network::ProviderNetwork,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    provider::{Provider, ProviderDiscovery, Providers},
};
use customer_identity_domain::provider::ProviderRegistration;
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    opaque_token::{TokenContext, TokenPurpose},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use std::sync::Arc;
use uuid::Uuid;
/// Federation capabilities own no signing behavior; only shared custody/network ports.
#[derive(Clone)]
pub struct PgFederationStore {
    /// Shared bounded password-profile validator for first enrollment.
    pub(crate) passwords: Arc<identity_core_adapters::password::Argon2PasswordVerifier>,
    /// Customer security transaction owner.
    pub(crate) identities: PgIdentityStore,
    /// Explicit local/KMS custody, never a fallback.
    pub(crate) custody: Arc<Custody>,
    /// Narrow upstream network policy.
    pub(crate) network: ProviderNetwork,
    /// Trusted public API origin for exact callback construction.
    pub(crate) public_origin: String,
    /// Trusted separate UI origin for initiating browser flows.
    pub(crate) ui_origin: Option<String>,
}
impl PgFederationStore {
    /// Constructor injection selects deployment dependencies once.
    pub fn new(
        identities: PgIdentityStore,
        custody: Arc<Custody>,
        network: ProviderNetwork,
        public_origin: String,
        ui_origin: Option<String>,
        passwords: Arc<identity_core_adapters::password::Argon2PasswordVerifier>,
    ) -> Self {
        Self {
            passwords,
            identities,
            custody,
            network,
            public_origin,
            ui_origin,
        }
    }
}
/// Full provider projection is private to infrastructure; HTTP only sees the safe DTO.
#[derive(sqlx::FromRow)]
pub(crate) struct ProviderRow {
    /// Scoped provider identity.
    pub id: Uuid,
    /// Display label.
    pub name: String,
    /// Supported provider family.
    pub kind: String,
    /// Exact immutable issuer.
    pub issuer: String,
    /// Exact immutable upstream client registration.
    pub client_id: String,
    /// Checked authorization endpoint.
    pub authorization_endpoint: String,
    /// Checked token endpoint.
    pub token_endpoint: String,
    /// Checked key set endpoint.
    pub jwks_uri: String,
    /// Current login policy.
    pub enabled: bool,
    /// Current optimistic/method revision.
    pub revision: i64,
    /// Version included in envelope authentication.
    pub secret_version: Option<Uuid>,
    /// Ciphertext only, never diagnostics.
    pub encrypted_secret: Option<Vec<u8>>,
    /// Must match configured custody.
    pub custody_backend: Option<String>,
}
impl ProviderRow {
    /// Constructs the immutable provider identity for network checks.
    pub(crate) fn registration(&self) -> ProviderRegistration {
        ProviderRegistration {
            name: self.name.clone(),
            kind: self.kind.clone(),
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
        }
    }
    /// Projects only non-secret administration metadata.
    fn dto(self) -> Provider {
        Provider {
            id: IdentityId::from_uuid(self.id),
            name: self.name,
            kind: self.kind,
            issuer: self.issuer,
            client_id: self.client_id,
            enabled: self.enabled,
            has_secret: self.secret_version.is_some(),
            revision: self.revision as u64,
        }
    }
}
/// Exact directory/provider lookup excludes terminal retirements.
pub(crate) async fn provider(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<ProviderRow, Error> {
    sqlx::query_as("SELECT id,name,kind,issuer,client_id,authorization_endpoint,token_endpoint,jwks_uri,enabled,revision,secret_version,encrypted_secret,custody_backend FROM customer_identity_providers WHERE identity_directory_id=$1 AND id=$2 AND NOT retired").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)
}
/// Version-bound provider-secret custody context, never inferred from ciphertext.
pub(crate) fn secret_context(
    directory: IdentityDirectoryId,
    id: IdentityId,
    version: IdentityId,
) -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Application {
                directory_id: directory,
            },
            subject: id,
            purpose: TokenPurpose::ProviderSecret,
        },
        record: version,
    }
}
/// Current permission and terminal directory gate for administrative writes.
async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    actor: AdministratorContext,
    directory: IdentityDirectoryId,
    write: bool,
) -> Result<(), Error> {
    authorize_directory(
        tx,
        actor,
        *directory.as_uuid(),
        if write {
            "providers.write"
        } else {
            "providers.read"
        },
    )
    .await?;
    let eligible:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_directories WHERE id=$1 AND (NOT $2 OR status<>'retired'))").bind(directory.as_uuid()).bind(write).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if eligible {
        Ok(())
    } else {
        Err(Error::NotFound)
    }
}
impl Providers for PgFederationStore {
    async fn create_provider(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        input: ProviderRegistration,
    ) -> Result<Provider, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let metadata = self.network.discover(&input).await?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_identity_providers WHERE identity_directory_id=$1 AND NOT retired").bind(directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 100 {
            return Err(Error::Conflict);
        }
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO customer_identity_providers(identity_directory_id,id,name,kind,issuer,client_id,authorization_endpoint,token_endpoint,jwks_uri) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(input.name).bind(input.kind).bind(input.issuer).bind(input.client_id).bind(metadata.authorization_endpoint).bind(metadata.token_endpoint).bind(metadata.jwks_uri).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "provider.created",
            *id.as_uuid(),
            1,
        )
        .await?;
        let row = provider(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
    async fn providers(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Provider>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        let ids:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM customer_identity_providers WHERE identity_directory_id=$1 AND NOT retired AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3").bind(directory.as_uuid()).bind(after.map(|v|*v.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut rows = Vec::new();
        for id in ids {
            rows.push(
                provider(&mut tx, directory, IdentityId::from_uuid(id))
                    .await?
                    .dto(),
            );
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows)
    }
    async fn provider(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<Provider, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        let row = provider(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
    async fn update_provider(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        name: String,
        enabled: bool,
    ) -> Result<Provider, Error> {
        if name.trim().is_empty() || name.chars().count() > 200 {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let row = provider(&mut tx, directory, id).await?;
        if row.revision as u64 != revision
            || revision >= i64::MAX as u64
            || (enabled && row.encrypted_secret.is_none())
        {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_identity_providers SET name=$3,enabled=$4,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(name).bind(enabled).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "provider.updated",
            *id.as_uuid(),
            row.revision + 1,
        )
        .await?;
        let row = provider(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
    async fn retire_provider(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
    ) -> Result<(), Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let row = provider(&mut tx, directory, id).await?;
        if row.revision as u64 != revision || revision >= i64::MAX as u64 {
            return Err(Error::Conflict);
        }
        let live:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_external_links WHERE identity_directory_id=$1 AND provider_id=$2 AND active)").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if live {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_identity_providers SET retired=true,enabled=false,secret_version=NULL,encrypted_secret=NULL,custody_backend=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "provider.retired",
            *id.as_uuid(),
            row.revision + 1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    async fn replace_provider_secret(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        revision: u64,
        secret: String,
    ) -> Result<Provider, Error> {
        if secret.is_empty() || secret.len() > 4096 {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let row = provider(&mut tx, directory, id).await?;
        if row.revision as u64 != revision || revision >= i64::MAX as u64 {
            return Err(Error::Conflict);
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let version = IdentityId::from_uuid(Uuid::new_v4());
        let encrypted = self
            .custody
            .seal(secret_context(directory, id, version), secret.as_bytes())
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        if provider(&mut tx, directory, id).await?.revision as u64 != revision {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_identity_providers SET secret_version=$3,encrypted_secret=$4,custody_backend=$5,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(version.as_uuid()).bind(encrypted).bind(self.custody.name()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "provider.secret_replaced",
            *id.as_uuid(),
            revision as i64 + 1,
        )
        .await?;
        let row = provider(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
}
