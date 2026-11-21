//! Directory-bound signing-key custody, serialized activation and verification overlap.
use crate::{
    custody::Custody,
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    signing::{SigningKey, SigningKeys},
};
use customer_identity_domain::signing::SigningKeyStatus;
use identity_core_application::ports::{
    envelope::EnvelopeContext,
    opaque_token::{TokenContext, TokenPurpose},
    signing::{Es256Signer, SigningMaterial},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use std::sync::Arc;
use uuid::Uuid;
/// Product persistence with explicitly selected shared signing/custody mechanisms.
#[derive(Clone)]
pub struct PgSigningStore {
    /// Customer-owned database and serialized security mutation gate.
    pub(crate) identities: PgIdentityStore,
    /// Exactly one selected backend; never fallback.
    pub(crate) custody: Arc<Custody>,
    /// Trusted separate hosted UI; absent still permits machine-only readiness later.
    pub(crate) ui_origin: Option<String>,
}
impl PgSigningStore {
    /// Injects custody once at composition.
    pub fn new(
        identities: PgIdentityStore,
        custody: Arc<Custody>,
        ui_origin: Option<String>,
    ) -> Self {
        Self {
            identities,
            custody,
            ui_origin,
        }
    }
    /// Exposes only active/overlap verification keys in one active directory.
    pub async fn public_keys(
        &self,
        directory: IdentityDirectoryId,
    ) -> Result<Vec<SigningKey>, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM identity_directories WHERE id=$1 AND status='active')",
        )
        .bind(directory.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        if !active {
            return Err(Error::NotFound);
        }
        let ids:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM customer_signing_keys WHERE identity_directory_id=$1 AND status IN ('active','verifying') ORDER BY id LIMIT 101").bind(directory.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if ids.len() > 100 {
            return Err(Error::Unavailable);
        }
        let mut result = Vec::new();
        for id in ids {
            result.push(key(&mut tx, directory, IdentityId::from_uuid(id)).await?);
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    /// Hosted UI configuration is safe metadata, not a client-selected redirect.
    pub fn ui_origin(&self) -> Option<&str> {
        self.ui_origin.as_deref()
    }
}
/// Exact plane/directory/key identity authenticated by local and remote envelopes.
pub(crate) fn key_context(directory: IdentityDirectoryId, id: IdentityId) -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Application {
                directory_id: directory,
            },
            subject: id,
            purpose: TokenPurpose::SigningKey,
        },
        record: id,
    }
}
/// Reads public metadata without selecting protected material.
async fn key(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<SigningKey, Error> {
    let row:Option<(Vec<u8>,String,Option<i64>,i64)>=sqlx::query_as("SELECT public_key,status,retain_until,revision FROM customer_signing_keys WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let (public_key, status, retain_until, revision) = row.ok_or(Error::NotFound)?;
    Ok(SigningKey {
        id,
        directory,
        public_key,
        status: SigningKeyStatus::parse(&status).ok_or(Error::Unavailable)?,
        retain_until,
        revision: revision as u64,
    })
}
/// Current key permission plus terminal-directory gate.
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
        if write { "keys.write" } else { "keys.read" },
    )
    .await?;
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM identity_directories WHERE id=$1")
            .bind(directory.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    match status.as_deref() {
        None => Err(Error::NotFound),
        Some("retired") if write => Err(Error::Conflict),
        _ => Ok(()),
    }
}
/// Bounds the optimistic revision before increment.
fn revision(value: u64) -> Result<(), Error> {
    if value == 0 || value >= i64::MAX as u64 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}
impl SigningKeys for PgSigningStore {
    async fn stage_key(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        reference: Option<String>,
    ) -> Result<SigningKey, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let id = IdentityId::from_uuid(Uuid::new_v4());
        let material = self
            .custody
            .provision(key_context(directory, id), reference.as_deref())
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_signing_keys WHERE identity_directory_id=$1 AND status<>'retired'").bind(directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 100 {
            return Err(Error::Conflict);
        }
        sqlx::query("INSERT INTO customer_signing_keys(identity_directory_id,id,backend,public_key,protected_material) VALUES($1,$2,$3,$4,$5)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(self.custody.name()).bind(material.public_key).bind(material.protected).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "signing_key.staged",
            *id.as_uuid(),
            1,
        )
        .await?;
        let result = key(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn read_key(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<SigningKey, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        let result = key(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn list_keys(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<SigningKey>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        let ids:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM customer_signing_keys WHERE identity_directory_id=$1 AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3").bind(directory.as_uuid()).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut result = Vec::new();
        for id in ids {
            result.push(key(&mut tx, directory, IdentityId::from_uuid(id)).await?);
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn activate_key(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
    ) -> Result<SigningKey, Error> {
        revision(expected)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let value = key(&mut tx, directory, id).await?;
        if value.revision != expected || value.status != SigningKeyStatus::Staged {
            return Err(Error::Conflict);
        }
        let(backend,protected):(String,Vec<u8>)=sqlx::query_as("SELECT backend,protected_material FROM customer_signing_keys WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if backend != self.custody.name() {
            return Err(Error::Unavailable);
        }
        let material = SigningMaterial {
            public_key: value.public_key,
            protected,
        };
        let proof = b"customer-signing-key-activation-v1";
        let signature = self
            .custody
            .sign(key_context(directory, id), &material, proof)
            .await
            .map_err(|_| Error::Unavailable)?;
        identity_core_adapters::signing::verify_es256(&material.public_key, proof, &signature)
            .map_err(|_| Error::Unavailable)?;
        let now = jiff::Timestamp::now().as_second();
        sqlx::query("UPDATE customer_signing_keys SET status='verifying',retain_until=GREATEST(COALESCE(last_issued_expires_at,0)+60,$2),revision=revision+1 WHERE identity_directory_id=$1 AND status='active'").bind(directory.as_uuid()).bind(now+960).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_signing_keys SET status='active',revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "signing_key.activated",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        let result = key(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn retire_key(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
    ) -> Result<SigningKey, Error> {
        revision(expected)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let value = key(&mut tx, directory, id).await?;
        if value.revision != expected
            || !value
                .status
                .may_retire(jiff::Timestamp::now().as_second(), value.retain_until)
        {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_signing_keys SET status='retired',protected_material=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "signing_key.retired",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        let result = key(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
}
