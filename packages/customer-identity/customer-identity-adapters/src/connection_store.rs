//! Owner-filtered safe connection reads; neither administrator nor known IDs confer access.
use crate::identity_store::PgIdentityStore;
use customer_identity_application::{
    administration::AdministrationError as Error,
    connection::{Connection, Connections},
};
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use uuid::Uuid;
#[derive(sqlx::FromRow)]
struct Row {
    last_connected_at_seconds: Option<i64>,
    provider_tokens_obtained: i64,
    access_deliveries: i64,
    account_email: Option<String>,
    kind: String,
    granted_scopes: Vec<String>,
    id: Uuid,
    name: String,
    connector_id: Uuid,
    upstream_subject: String,
    status: String,
    upstream_revocation: String,
    consent_generation: i64,
    revision: i64,
}
impl Row {
    fn dto(self) -> Connection {
        Connection {
            last_connected_at_seconds: self.last_connected_at_seconds,
            provider_tokens_obtained: self.provider_tokens_obtained as u64,
            access_deliveries: self.access_deliveries as u64,
            account_email: self.account_email,
            account_label_supported: matches!(
                self.kind.as_str(),
                "google_calendar" | "google_gmail"
            ),
            scopes: self.granted_scopes,
            id: IdentityId::from_uuid(self.id),
            name: self.name,
            connector_id: IdentityId::from_uuid(self.connector_id),
            account_subject: self.upstream_subject,
            status: self.status,
            upstream_revocation: self.upstream_revocation,
            generation: self.consent_generation as u64,
            revision: self.revision as u64,
        }
    }
}
const PROJECTION: &str = "SELECT activity.last_connected_at_seconds,activity.provider_tokens_obtained,delivery.access_deliveries,coalesce(c.account_email,(SELECT CASE WHEN count(DISTINCT sibling.account_email)=1 THEN min(sibling.account_email) END FROM customer_connections sibling WHERE sibling.identity_directory_id=c.identity_directory_id AND sibling.user_id=c.user_id AND sibling.connector_id=c.connector_id AND sibling.upstream_subject=c.upstream_subject)) AS account_email,p.kind,c.granted_scopes,c.id,p.name,c.connector_id,c.upstream_subject,CASE WHEN c.status='disconnected' THEN c.status WHEN NOT p.enabled OR NOT d.allow_agent_delegation OR d.status<>'active' THEN 'disabled' ELSE c.status END AS status,c.upstream_revocation,c.consent_generation,c.revision FROM customer_connections c JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(c.identity_directory_id,c.connector_id) JOIN identity_directories d ON d.id=c.identity_directory_id LEFT JOIN LATERAL (SELECT max(floor(extract(epoch FROM a.created_at))::bigint) FILTER (WHERE a.action='connection.connected') AS last_connected_at_seconds,count(*) FILTER (WHERE a.action IN ('connection.connected','connection.refresh_finished')) AS provider_tokens_obtained FROM customer_identity_audit a WHERE a.identity_directory_id=c.identity_directory_id AND a.user_id=c.user_id AND a.target_id IN (SELECT sibling.id FROM customer_connections sibling WHERE sibling.identity_directory_id=c.identity_directory_id AND sibling.user_id=c.user_id AND sibling.connector_id=c.connector_id AND sibling.upstream_subject=c.upstream_subject)) activity ON true LEFT JOIN LATERAL (SELECT count(*) AS access_deliveries FROM customer_protocol_audit a JOIN customer_provider_authorizations g ON (g.identity_directory_id,g.id,g.user_id)=(a.identity_directory_id,a.target_id,a.user_id) WHERE a.identity_directory_id=c.identity_directory_id AND a.user_id=c.user_id AND g.connection_id IN (SELECT sibling.id FROM customer_connections sibling WHERE sibling.identity_directory_id=c.identity_directory_id AND sibling.user_id=c.user_id AND sibling.connector_id=c.connector_id AND sibling.upstream_subject=c.upstream_subject) AND a.action='provider_authorization.credential_delivered') delivery ON true";
impl Connections for PgIdentityStore {
    async fn available_connectors(
        &self,
        directory: IdentityDirectoryId,
        token: &SessionToken,
    ) -> Result<Vec<customer_identity_application::connection::AvailableConnector>, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        self.actor(
            &mut tx,
            IdentityScope::Application {
                directory_id: directory,
            },
            token,
            false,
        )
        .await?;
        let rows:Vec<(Uuid,String)>=sqlx::query_as("SELECT c.id,c.name FROM customer_connector_registrations c JOIN identity_directories d ON d.id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.enabled AND c.secret_ciphertext IS NOT NULL AND d.status='active' AND d.allow_agent_delegation ORDER BY c.name,c.id LIMIT 100")
            .bind(directory.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(
                |(id, name)| customer_identity_application::connection::AvailableConnector {
                    id: IdentityId::from_uuid(id),
                    name,
                },
            )
            .collect())
    }

    async fn connections(
        &self,
        directory: IdentityDirectoryId,
        token: &SessionToken,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<Connection>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: directory,
                },
                token,
                false,
            )
            .await?;
        let rows:Vec<Row>=sqlx::query_as(&format!("{PROJECTION} WHERE c.identity_directory_id=$1 AND c.user_id=$2 AND ($3::uuid IS NULL OR c.id>$3) ORDER BY c.id LIMIT $4")).bind(directory.as_uuid()).bind(actor.owner).bind(after.map(|v|*v.as_uuid())).bind(i64::from(limit)).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows.into_iter().map(Row::dto).collect())
    }
    async fn connection(
        &self,
        directory: IdentityDirectoryId,
        token: &SessionToken,
        id: IdentityId,
    ) -> Result<Connection, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: directory,
                },
                token,
                false,
            )
            .await?;
        let row: Row = sqlx::query_as(&format!(
            "{PROJECTION} WHERE c.identity_directory_id=$1 AND c.user_id=$2 AND c.id=$3"
        ))
        .bind(directory.as_uuid())
        .bind(actor.owner)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotFound)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
}
