//! Owner-filtered grant views and serialized revocation; no provider credentials.
use crate::identity_store::PgIdentityStore;
use customer_identity_application::{
    administration::AdministrationError as Error, agent_access::*,
};
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::*;
use uuid::Uuid;
#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    name: String,
    service: String,
    upstream_subject: String,
    action: String,
    status: String,
    expires_at_seconds: i64,
    call_limit: i32,
    admitted_calls: i32,
    last_outcome: Option<String>,
}
impl Row {
    fn view(self) -> AgentAccess {
        AgentAccess {
            id: IdentityId::from_uuid(self.id),
            name: self.name,
            service: self.service,
            account_subject: self.upstream_subject,
            action: self.action,
            status: self.status,
            expires_at: self.expires_at_seconds,
            call_limit: self.call_limit as u32,
            admitted_calls: self.admitted_calls as u32,
            last_outcome: self.last_outcome,
        }
    }
}
const SELECT: &str = "SELECT g.id,a.name,p.name AS service,c.upstream_subject,g.action,CASE WHEN g.revoked THEN 'revoked' WHEN g.expires_at_seconds<=floor(extract(epoch FROM clock_timestamp())) THEN 'expired' WHEN g.admitted_calls>=g.call_limit THEN 'exhausted' WHEN c.status<>'ready' OR c.consent_generation<>g.connection_generation THEN 'reconnect_required' WHEN NOT a.enabled OR NOT b.enabled OR NOT p.enabled OR NOT d.allow_agent_delegation OR a.mapping_revision<>g.mapping_revision OR u.security_revision<>g.security_revision OR NOT cl.enabled OR cl.retired OR NOT s.enabled OR s.retired OR NOT r.enabled OR r.retired THEN 'disabled' ELSE 'active' END AS status,g.expires_at_seconds,g.call_limit,g.admitted_calls,(SELECT CASE WHEN e.outcome='admitted' THEN 'outcome_unknown' ELSE e.outcome END FROM customer_agent_executions e WHERE (e.identity_directory_id,e.grant_id)=(g.identity_directory_id,g.id) ORDER BY e.created_at DESC,e.id DESC LIMIT 1) AS last_outcome FROM customer_agent_grants g JOIN customer_agents a ON (a.identity_directory_id,a.id)=(g.identity_directory_id,g.agent_id) JOIN customer_connections c ON (c.identity_directory_id,c.id,c.user_id)=(g.identity_directory_id,g.connection_id,g.user_id) JOIN customer_agent_bindings b ON (b.identity_directory_id,b.agent_id,b.connector_id)=(a.identity_directory_id,a.id,c.connector_id) JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(c.identity_directory_id,c.connector_id) JOIN identity_directories d ON d.id=g.identity_directory_id JOIN customer_users u ON (u.identity_directory_id,u.id)=(g.identity_directory_id,g.user_id) JOIN customer_clients cl ON (cl.identity_directory_id,cl.id)=(g.identity_directory_id,g.client_id) JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(a.identity_directory_id,b.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id)";
impl AgentAccessManagement for PgIdentityStore {
    async fn agent_access(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<AgentAccess>, Error> {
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
                session,
                false,
            )
            .await?;
        let rows:Vec<Row>=sqlx::query_as(&format!("{SELECT} WHERE g.identity_directory_id=$1 AND g.user_id=$2 AND ($3::uuid IS NULL OR g.id>$3) ORDER BY g.id LIMIT $4")).bind(directory.as_uuid()).bind(actor.owner).bind(after.map(|v|*v.as_uuid())).bind(i64::from(limit)).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows.into_iter().map(Row::view).collect())
    }
    async fn agent_access_detail(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        id: IdentityId,
    ) -> Result<AgentAccess, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: directory,
                },
                session,
                false,
            )
            .await?;
        let row: Row = sqlx::query_as(&format!(
            "{SELECT} WHERE g.identity_directory_id=$1 AND g.user_id=$2 AND g.id=$3"
        ))
        .bind(directory.as_uuid())
        .bind(actor.owner)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotFound)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.view())
    }
    async fn revoke_agent_access(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        id: IdentityId,
    ) -> Result<(), Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: directory,
                },
                session,
                false,
            )
            .await?;
        let client:Uuid=sqlx::query_scalar("UPDATE customer_agent_grants SET revoked=true WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 RETURNING client_id").bind(directory.as_uuid()).bind(id.as_uuid()).bind(actor.owner).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
        sqlx::query("UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND (id=(SELECT oauth_grant_id FROM customer_agent_grants WHERE identity_directory_id=$1 AND id=$2) OR id IN (SELECT oauth_grant_id FROM customer_agent_oauth_families WHERE identity_directory_id=$1 AND delegation_id=$2))").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'agent.consent_revoked',$5)").bind(directory.as_uuid()).bind(Uuid::new_v4()).bind(client).bind(actor.owner).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
}
