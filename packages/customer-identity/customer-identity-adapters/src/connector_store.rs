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
struct ConnectedAppRow {
    id: Uuid,
    kind: String,
    name: String,
    configuration_count: i64,
}
#[derive(sqlx::FromRow)]
struct Row {
    connected_app_id: Uuid,
    required_scopes: Vec<String>,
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
            connected_app_id: IdentityId::from_uuid(self.connected_app_id),
            scopes: self.required_scopes,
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
    async fn search_connectors(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        search: ConnectorSearch,
    ) -> Result<ConnectorSearchPage, Error> {
        if !(1..=100).contains(&search.limit)
            || search.query.len() > 128
            || search.kind.as_deref().is_some_and(|kind| {
                !["google_calendar", "google_gmail", "salesforce", "oauth2"].contains(&kind)
            })
        {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "connectors.read").await?;
        if let Some(parent) = search.connected_app {
            let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connected_apps WHERE identity_directory_id=$1 AND id=$2)").bind(directory.as_uuid()).bind(parent.as_uuid()).fetch_one(&mut *tx).await.map_err(|_| Error::Unavailable)?;
            if !exists {
                return Err(Error::NotFound);
            }
        }
        let mut rows: Vec<Row> = sqlx::query_as("SELECT connected_app_id,required_scopes,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision FROM customer_connector_registrations WHERE identity_directory_id=$1 AND NOT retired AND ($2::text IS NULL OR kind=$2) AND (strpos(lower(name),lower($3))>0 OR strpos(id::text,lower($3))>0) AND ($4::uuid IS NULL OR id>$4) AND ($6::uuid IS NULL OR connected_app_id=$6) ORDER BY id LIMIT $5")
            .bind(directory.as_uuid()).bind(search.kind.as_deref()).bind(search.query.trim()).bind(search.after.map(|id| *id.as_uuid())).bind(i64::from(search.limit)+1).bind(search.connected_app.map(|id|*id.as_uuid())).fetch_all(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        let next = if rows.len() > usize::from(search.limit) {
            rows.truncate(usize::from(search.limit));
            rows.last().map(|row| IdentityId::from_uuid(row.id))
        } else {
            None
        };
        let apps: Vec<ConnectedAppRow> = sqlx::query_as("SELECT a.id,a.kind,a.name,count(c.id) AS configuration_count FROM customer_connected_apps a LEFT JOIN customer_connector_registrations c ON c.identity_directory_id=a.identity_directory_id AND c.connected_app_id=a.id AND NOT c.retired WHERE a.identity_directory_id=$1 GROUP BY a.id,a.kind,a.name ORDER BY a.name,a.id").bind(directory.as_uuid()).fetch_all(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(ConnectorSearchPage {
            provider_counts: apps
                .iter()
                .map(|app| (app.kind.clone(), app.configuration_count as u64))
                .collect(),
            connected_apps: apps
                .into_iter()
                .map(|app| ConnectedApp {
                    id: IdentityId::from_uuid(app.id),
                    kind: app.kind,
                    name: app.name,
                    configuration_count: app.configuration_count as u64,
                })
                .collect(),
            items: rows.into_iter().map(Row::dto).collect(),
            next,
        })
    }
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
        let rows:Vec<Row>=sqlx::query_as("SELECT connected_app_id,required_scopes,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision FROM customer_connector_registrations WHERE identity_directory_id=$1 AND NOT retired ORDER BY id LIMIT 101").bind(directory.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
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
        let row:Row=sqlx::query_as("SELECT connected_app_id,required_scopes,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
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
            "google_calendar" | "google_gmail" if input.configuration.is_none() => {
                let defaults = if input.kind == "google_calendar" {
                    vec![
                        "openid".into(),
                        identity_core_adapters::google_calendar::FREEBUSY_SCOPE.into(),
                    ]
                } else {
                    vec![
                        "openid".into(),
                        "https://www.googleapis.com/auth/gmail.readonly".into(),
                        "https://www.googleapis.com/auth/gmail.compose".into(),
                    ]
                };
                let scopes = input.scopes.clone().unwrap_or(defaults);
                if !scopes.iter().any(|s| s == "openid") {
                    return Err(Error::Invalid);
                }
                scopes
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
                    let mut preset =
                        identity_core_adapters::oauth_connector::OAuthConfiguration::salesforce(
                            &origin,
                        )
                        .map_err(|_| Error::Invalid)?;
                    preset.scopes = config.scopes.clone();
                    preset.read_url = config.read_url.clone();
                    preset.response_fields = config.response_fields.clone();
                    if config != preset {
                        return Err(Error::Invalid);
                    }
                }
                input.scopes.clone().unwrap_or(config.scopes)
            }
            _ => return Err(Error::Invalid),
        };
        let scopes = identity_core_domain::provider_scope::ProviderScopes::new(scopes)
            .map_err(|_| Error::Invalid)?
            .values();
        if let Some(requested) = &input.scopes {
            let requested =
                identity_core_domain::provider_scope::ProviderScopes::new(requested.clone())
                    .map_err(|_| Error::Invalid)?;
            if requested.values() != scopes {
                return Err(Error::Invalid);
            }
        }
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
            sqlx::query_as("UPDATE customer_connector_registrations SET name=$3,secret_ciphertext=coalesce($4,secret_ciphertext),enabled=$5,required_scopes=CASE WHEN $11 THEN $10 ELSE required_scopes END,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND revision=$6 AND client_id=$7 AND kind=$8 AND configuration IS NOT DISTINCT FROM $9 AND (NOT $5 OR coalesce($4,secret_ciphertext) IS NOT NULL) RETURNING connected_app_id,required_scopes,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision").bind(directory.as_uuid()).bind(id.as_uuid()).bind(input.name.trim()).bind(cipher).bind(input.enabled).bind(revision).bind(input.client_id).bind(input.kind).bind(input.configuration).bind(&scopes).bind(input.scopes.is_some()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?
        } else {
            if input.expected_revision.is_some() || (input.enabled && cipher.is_none()) {
                return Err(Error::Invalid);
            }
            sqlx::query_as("INSERT INTO customer_connector_registrations(identity_directory_id,id,name,kind,client_id,secret_ciphertext,enabled,configuration,required_scopes) VALUES($1,$2,$3,$7,$4,$5,$6,$8,$9) RETURNING connected_app_id,required_scopes,id,name,kind,configuration,client_id,enabled,secret_ciphertext IS NOT NULL AS has_secret,revision").bind(directory.as_uuid()).bind(id.as_uuid()).bind(input.name.trim()).bind(input.client_id).bind(cipher).bind(input.enabled).bind(input.kind).bind(input.configuration).bind(scopes).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?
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
    let config = provider_configuration(pool, directory, connector).await?;
    identity_core_adapters::oauth_connector::OAuthConnector::new(Some(config))
        .map_err(|_| Error::Unavailable)
}

/// Resolves authorization configuration without any business-action adapter.
pub(crate) async fn provider_configuration(
    pool: &sqlx::PgPool,
    directory: Uuid,
    connector: Uuid,
) -> Result<identity_core_adapters::oauth_connector::OAuthConfiguration, Error> {
    use identity_core_adapters::oauth_connector::OAuthConfiguration;
    let row: Option<(String, Option<String>, Vec<String>)> = sqlx::query_as(
        "SELECT kind,configuration,required_scopes FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2 AND NOT retired"
    ).bind(directory).bind(connector).fetch_optional(pool).await.map_err(|_| Error::Unavailable)?;
    let (kind, configuration, scopes) = row.ok_or(Error::NotFound)?;
    match kind.as_str() {
        "google_calendar" | "google_gmail" => {
            let mut scopes = scopes;
            if !scopes.iter().any(|s| s == "openid") {
                scopes.push("openid".into());
            }
            OAuthConfiguration::google(scopes).map_err(|_| Error::Unavailable)
        }
        _ => {
            let mut config: OAuthConfiguration =
                serde_json::from_str(configuration.as_deref().ok_or(Error::Unavailable)?)
                    .map_err(|_| Error::Unavailable)?;
            // Routing JSON is immutable; the editable scope catalog is authoritative.
            config.scopes = scopes;
            config.validate().map_err(|_| Error::Unavailable)?;
            Ok(config)
        }
    }
}
