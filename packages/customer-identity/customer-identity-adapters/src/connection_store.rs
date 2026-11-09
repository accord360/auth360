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
const PROJECTION: &str = "SELECT c.account_email,p.kind,c.granted_scopes,c.id,p.name,c.connector_id,c.upstream_subject,CASE WHEN c.status='disconnected' THEN c.status WHEN NOT p.enabled OR NOT d.allow_agent_delegation OR d.status<>'active' THEN 'disabled' ELSE c.status END AS status,c.upstream_revocation,c.consent_generation,c.revision FROM customer_connections c JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(c.identity_directory_id,c.connector_id) JOIN identity_directories d ON d.id=c.identity_directory_id";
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
