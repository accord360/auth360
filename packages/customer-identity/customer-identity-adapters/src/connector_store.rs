//! Customer-owned connected-app configuration and write-only secret custody.
use crate::vault_store::{BorrowedEnvelope, PRODUCT, connector_context};
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
    vault_config::VaultCustody,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    connector::*,
};
use identity_core_adapters::vault_envelope::{ConnectionSecretKind, VaultEnvelope};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use std::sync::Arc;
use uuid::Uuid;
/// Atomic configuration adapter; credentials use independent vault custody.
pub struct PgConnectorStore {
    pub(crate) identities: PgIdentityStore,
    pub(crate) deployment: Uuid,
    pub(crate) custody: Arc<VaultCustody>,
}
#[derive(sqlx::FromRow)]
struct Row {
    resource_server_id: Uuid,
    action_scope_id: Uuid,
    id: Uuid,
    name: String,
    kind: String,
    configuration: Option<String>,
    client_id: String,
    enabled: bool,
    has_secret: bool,
    revision: i64,
}
impl Row {
    fn dto(self) -> Connector {
        Connector {
            resource_server_id: IdentityId::from_uuid(self.resource_server_id),
            action_scope_id: IdentityId::from_uuid(self.action_scope_id),
            id: IdentityId::from_uuid(self.id),
            name: self.name,
            kind: self.kind,
            configuration: self.configuration,
            client_id: self.client_id,
            enabled: self.enabled,
            has_secret: self.has_secret,
            revision: self.revision as u64,
        }
    }
}
impl Connectors for PgConnectorStore {
    async fn connectors(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
    ) -> Result<Vec<Connector>, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "connectors.read").await?;
        let rows:Vec<Row>=sqlx::query_as("SELECT resource_server_id,action_scope_id,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision FROM customer_connector_registrations WHERE identity_directory_id=$1 AND NOT retired ORDER BY id LIMIT 101").bind(directory.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if rows.len() > 100 {
            return Err(Error::Unavailable);
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows.into_iter().map(Row::dto).collect())
    }
    async fn connector(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<Connector, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "connectors.read").await?;
        let row:Row=sqlx::query_as("SELECT resource_server_id,action_scope_id,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
    async fn configure_connector(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: Option<IdentityId>,
        input: ConfigureConnector,
    ) -> Result<Connector, Error> {
        customer_identity_domain::connector::validate_registration(
            &input.name,
            &input.client_id,
            input.client_secret.as_deref(),
        )
        .map_err(|_| Error::Invalid)?;
        let scopes = match input.kind.as_str() {
            "google_calendar" if input.configuration.is_none() => {
                vec![identity_core_adapters::google_calendar::FREEBUSY_SCOPE.to_owned()]
            }
            "oauth2" | "salesforce" => {
                let config: identity_core_adapters::oauth_connector::OAuthConfiguration =
                    serde_json::from_str(input.configuration.as_deref().ok_or(Error::Invalid)?)
                        .map_err(|_| Error::Invalid)?;
                config.validate().map_err(|_| Error::Invalid)?;
                if input.kind == "salesforce" {
                    let origin = reqwest::Url::parse(&config.authorization_url)
                        .map_err(|_| Error::Invalid)?
                        .origin()
                        .ascii_serialization();
                    if config
                        != identity_core_adapters::oauth_connector::OAuthConfiguration::salesforce(
                            &origin,
                        )
                        .map_err(|_| Error::Invalid)?
                    {
                        return Err(Error::Invalid);
                    }
                }
                config.scopes
            }
            _ => return Err(Error::Invalid),
        };
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "connectors.write").await?;
        if let Some(id) = id {
            let retired: bool = sqlx::query_scalar("SELECT retired FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
            if retired {
                return Err(Error::Conflict);
            }
        }

        let exists = id.is_some();
        if !exists {
            authorize_directory(&mut tx, actor, *directory.as_uuid(), "resources.write").await?;
        }
        let id = id.unwrap_or_else(|| IdentityId::from_uuid(Uuid::new_v4()));
        if exists {
            let present: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2)")
                .bind(directory.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !present {
                return Err(Error::NotFound);
            }
        }
        let cipher = match input.client_secret {
            Some(secret) => Some(
                VaultEnvelope::new(BorrowedEnvelope(self.custody.as_ref()))
                    .seal(
                        connector_context(
                            PRODUCT,
                            self.deployment,
                            IdentityScope::Application {
                                directory_id: directory,
                            },
                            *id.as_uuid(),
                        ),
                        ConnectionSecretKind::Connector,
                        secret.as_bytes(),
                    )
                    .await
                    .map_err(|_| Error::Unavailable)?,
            ),
            None => None,
        };
        let row: Option<Row> = if exists {
            let revision = input
                .expected_revision
                .and_then(|v| i64::try_from(v).ok())
                .ok_or(Error::Invalid)?;
            sqlx::query_as("UPDATE customer_connector_registrations SET name=$3,secret_ciphertext=coalesce($4,secret_ciphertext),enabled=$5,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND revision=$6 AND client_id=$7 AND kind=$8 AND configuration IS NOT DISTINCT FROM $9 AND (NOT $5 OR coalesce($4,secret_ciphertext) IS NOT NULL) RETURNING resource_server_id,action_scope_id,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision").bind(directory.as_uuid()).bind(id.as_uuid()).bind(input.name.trim()).bind(cipher).bind(input.enabled).bind(revision).bind(input.client_id).bind(input.kind).bind(input.configuration).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?
        } else {
            if input.expected_revision.is_some() || (input.enabled && cipher.is_none()) {
                return Err(Error::Invalid);
            }
            sqlx::query_as("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,secret_ciphertext,enabled,configuration,required_scopes) VALUES($1,$2,$3,$7,$4,$5,$6,$8,$9) RETURNING resource_server_id,action_scope_id,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision").bind(directory.as_uuid()).bind(id.as_uuid()).bind(input.name.trim()).bind(input.client_id).bind(cipher).bind(input.enabled).bind(input.kind).bind(input.configuration).bind(scopes).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?
        };
        let row = row.ok_or(Error::Conflict)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "connector.configured",
            *id.as_uuid(),
            row.revision,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
}

/// Loads immutable, non-secret provider routing from the scoped registration.
pub(crate) async fn provider(
    pool: &sqlx::PgPool,
    directory: Uuid,
    connector: Uuid,
) -> Result<identity_core_adapters::oauth_connector::OAuthConnector, Error> {
    let config:Option<String>=sqlx::query_scalar("SELECT configuration FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory).bind(connector).fetch_optional(pool).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
    let config = config
        .map(|v| serde_json::from_str(&v).map_err(|_| Error::Unavailable))
        .transpose()?;
    identity_core_adapters::oauth_connector::OAuthConnector::new(config)
        .map_err(|_| Error::Unavailable)
}
