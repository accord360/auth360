//! Atomic client registration, explicit scope allowances and purpose-bound secret rotation.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    client::{Client, ClientAdministration, ClientSecretIssued, ClientSecrets},
};
use customer_identity_domain::client::{ClientAuthentication, ClientSettings};
use identity_core_application::ports::opaque_token::{
    OpaqueTokenProtector, TokenContext, TokenPurpose,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Safe raw registration projection; never selects verifier bytes.
#[derive(sqlx::FromRow)]
struct ClientRow {
    /// Explicit admission policy.
    admission: String,
    /// Client identifier.
    id: Uuid,
    /// Owning directory.
    identity_directory_id: Uuid,
    /// Display name.
    name: String,
    /// Online eligibility.
    enabled: bool,
    /// Token endpoint authentication method.
    authentication: String,
    /// Interactive grant availability.
    authorization_code: bool,
    /// Refresh grant availability.
    refresh_token: bool,
    /// Machine grant availability.
    client_credentials: bool,
    /// Mandatory PKCE policy.
    require_pkce: bool,
    /// Proof-of-possession policy.
    require_dpop: bool,
    /// Explicit organization binding policy.
    require_organization: bool,
    /// Exact redirect allowlist.
    redirect_uris: Vec<String>,
    /// Exact logout destinations.
    post_logout_redirect_uris: Vec<String>,
    /// Allowed intrinsic protocol scopes.
    oidc_scopes: Vec<String>,
    /// Secret existence metadata only.
    has_secret: bool,
    /// Current optimistic revision.
    revision: i64,
}
/// Reads one live registration and its bounded scope identities.
pub(crate) async fn client(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<Client, Error> {
    let row=sqlx::query_as::<_,ClientRow>("SELECT admission,id,identity_directory_id,name,enabled,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,require_organization,redirect_uris,post_logout_redirect_uris,oidc_scopes,(secret_verifier IS NOT NULL) AS has_secret,revision FROM customer_clients WHERE identity_directory_id=$1 AND id=$2 AND NOT retired").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
    let ids:Vec<Uuid>=sqlx::query_scalar("SELECT scope_id FROM customer_client_scopes WHERE identity_directory_id=$1 AND client_id=$2 ORDER BY scope_id LIMIT 101").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_all(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let settings = ClientSettings {
        admission: customer_identity_domain::client::ClientAdmission::parse(&row.admission)
            .map_err(|_| Error::Unavailable)?,
        name: row.name,
        enabled: row.enabled,
        authentication: ClientAuthentication::parse(&row.authentication)
            .map_err(|_| Error::Unavailable)?,
        authorization_code: row.authorization_code,
        refresh_token: row.refresh_token,
        client_credentials: row.client_credentials,
        require_pkce: row.require_pkce,
        require_dpop: row.require_dpop,
        require_organization: row.require_organization,
        redirect_uris: row.redirect_uris,
        post_logout_redirect_uris: row.post_logout_redirect_uris,
        oidc_scopes: row.oidc_scopes,
        scope_ids: ids.into_iter().map(IdentityId::from_uuid).collect(),
    };
    settings.validate().map_err(|_| Error::Unavailable)?;
    Ok(Client {
        id: IdentityId::from_uuid(row.id),
        directory: IdentityDirectoryId::from_uuid(row.identity_directory_id),
        settings,
        has_secret: row.has_secret,
        revision: row.revision as u64,
    })
}
/// Authorization and terminal directory gate are evaluated within the security lock.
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
            "clients.write"
        } else {
            "clients.read"
        },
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
/// Validates same-directory nonretired scope/resource identities before replacing allowances.
async fn allowances(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
    ids: &[IdentityId],
) -> Result<(), Error> {
    for scope in ids {
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_resource_scopes s JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE s.identity_directory_id=$1 AND s.id=$2 AND NOT s.retired AND NOT r.retired)").bind(directory.as_uuid()).bind(scope.as_uuid()).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        if !exists {
            return Err(Error::NotFound);
        }
    }
    let keep: Vec<Uuid> = ids.iter().map(|id| *id.as_uuid()).collect();
    sqlx::query(
        "DELETE FROM customer_client_scopes WHERE identity_directory_id=$1 AND client_id=$2 AND NOT (scope_id=ANY($3))",
    )
    .bind(directory.as_uuid())
    .bind(id.as_uuid())
    .bind(&keep)
    .execute(&mut **tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    for scope in ids {
        sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) VALUES($1,$2,$3) ON CONFLICT(identity_directory_id,client_id,scope_id) DO NOTHING").bind(directory.as_uuid()).bind(id.as_uuid()).bind(scope.as_uuid()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    }
    Ok(())
}
/// Revision increment must fit the database's signed integer.
fn revision(value: u64) -> Result<(), Error> {
    if value == 0 || value >= i64::MAX as u64 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}
impl ClientAdministration for PgIdentityStore {
    async fn create_client(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        value: ClientSettings,
    ) -> Result<Client, Error> {
        value.validate().map_err(|_| Error::Invalid)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let id = IdentityId::from_uuid(Uuid::new_v4());
        sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,enabled,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes,require_organization,admission) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(&value.name).bind(value.enabled).bind(value.authentication.as_str()).bind(value.authorization_code).bind(value.refresh_token).bind(value.client_credentials).bind(value.require_pkce).bind(value.require_dpop).bind(&value.redirect_uris).bind(&value.post_logout_redirect_uris).bind(&value.oidc_scopes).bind(value.require_organization).bind(value.admission.as_str()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        allowances(&mut tx, directory, id, &value.scope_ids).await?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "client.created",
            *id.as_uuid(),
            1,
        )
        .await?;
        let result = client(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn read_client(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<Client, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        let result = client(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn list_clients(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Client>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, false).await?;
        let ids:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM customer_clients WHERE identity_directory_id=$1 AND NOT retired AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3").bind(directory.as_uuid()).bind(after.map(|id|*id.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut result = Vec::with_capacity(ids.len());
        for id in ids {
            result.push(client(&mut tx, directory, IdentityId::from_uuid(id)).await?);
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn update_client(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
        value: ClientSettings,
    ) -> Result<Client, Error> {
        revision(expected)?;
        value.validate().map_err(|_| Error::Invalid)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let prior = client(&mut tx, directory, id).await?;
        if prior.revision != expected
            || (prior.has_secret && value.authentication == ClientAuthentication::None)
        {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_clients SET name=$3,enabled=$4,authentication=$5,authorization_code=$6,refresh_token=$7,client_credentials=$8,require_pkce=$9,require_dpop=$10,redirect_uris=$11,post_logout_redirect_uris=$12,oidc_scopes=$13,require_organization=$14,admission=$15,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(&value.name).bind(value.enabled).bind(value.authentication.as_str()).bind(value.authorization_code).bind(value.refresh_token).bind(value.client_credentials).bind(value.require_pkce).bind(value.require_dpop).bind(&value.redirect_uris).bind(&value.post_logout_redirect_uris).bind(&value.oidc_scopes).bind(value.require_organization).bind(value.admission.as_str()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        allowances(&mut tx, directory, id, &value.scope_ids).await?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "client.updated",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        let result = client(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn retire_client(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
    ) -> Result<(), Error> {
        revision(expected)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        if client(&mut tx, directory, id).await?.revision != expected {
            return Err(Error::Conflict);
        }
        let assigned: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_client_assignments WHERE identity_directory_id=$1 AND client_id=$2)").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if assigned {
            return Err(Error::Conflict);
        }
        allowances(&mut tx, directory, id, &[]).await?;
        sqlx::query("UPDATE customer_clients SET retired=true,enabled=false,secret_verifier=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "client.retired",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
}
impl ClientSecrets for PgIdentityStore {
    async fn rotate_client_secret(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
        expected: u64,
    ) -> Result<ClientSecretIssued, Error> {
        revision(expected)?;
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize(&mut tx, actor, directory, true).await?;
        let prior = client(&mut tx, directory, id).await?;
        if prior.revision != expected
            || prior.settings.authentication != ClientAuthentication::ClientSecretBasic
        {
            return Err(Error::Conflict);
        }
        let context = TokenContext {
            scope: IdentityScope::Application {
                directory_id: directory,
            },
            subject: id,
            purpose: TokenPurpose::ClientSecret,
        };
        let protector = self.protector(context.scope);
        let secret = protector.generate().map_err(|_| Error::Unavailable)?;
        let verifier = protector.derive(context, &secret);
        sqlx::query("UPDATE customer_clients SET secret_verifier=$3,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(verifier.expose_bytes().as_slice()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "client.secret_rotated",
            *id.as_uuid(),
            expected as i64 + 1,
        )
        .await?;
        let result = client(&mut tx, directory, id).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(ClientSecretIssued {
            client: result,
            secret,
        })
    }
}
