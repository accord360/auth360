//! Frozen agent requests and atomic composition of shared consent rules.
use customer_identity_application::{
    interaction::{AgentConsentView, ConsentConnection, ConsentDecision},
    protocol::ProtocolError as Error,
};
use identity_core_application::delegation::{ConsentFinalizer, DelegationError, DelegationPolicy};
use identity_core_domain::{delegation::*, identity::*};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Server-owned snapshot, never accepted from a form or authorization parameter.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
pub(crate) struct Snapshot {
    pub id: Uuid,
    pub name: String,
    pub connector_id: Uuid,
    pub scope_id: Uuid,
    pub scope_name: String,
    pub audience: String,
    pub mapping_revision: i64,
    pub revision: i64,
    pub connector_revision: i64,
    pub directory_revision: i64,
    #[serde(default = "initial_revision")]
    pub binding_revision: i64,
    #[serde(default = "calendar_action")]
    pub action: String,
}
fn calendar_action() -> String {
    "calendar.availability.read".into()
}
fn initial_revision() -> i64 {
    1
}
/// Derives the eligible mapping entirely from current product-owned registration.
pub(crate) async fn current(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    client: Uuid,
    connector: Uuid,
) -> Result<Snapshot, Error> {
    sqlx::query_as("SELECT a.id,a.name,b.connector_id,b.scope_id,(r.slug || ':' || s.name) AS scope_name,b.audience,a.mapping_revision,a.revision,p.revision AS connector_revision,d.revision AS directory_revision,b.revision AS binding_revision,b.action FROM customer_agents a JOIN customer_agent_bindings b ON (b.identity_directory_id,b.agent_id)=(a.identity_directory_id,a.id) JOIN customer_clients c ON (c.identity_directory_id,c.id)=(a.identity_directory_id,a.client_id) JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(a.identity_directory_id,b.connector_id) JOIN identity_directories d ON d.id=a.identity_directory_id JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(a.identity_directory_id,b.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) JOIN customer_client_scopes cs ON (cs.identity_directory_id,cs.client_id,cs.scope_id)=(a.identity_directory_id,a.client_id,b.scope_id) WHERE a.identity_directory_id=$1 AND a.client_id=$2 AND a.enabled AND b.enabled AND b.connector_id=$3 AND c.enabled AND NOT c.retired AND c.authentication='client_secret_basic' AND c.secret_verifier IS NOT NULL AND c.authorization_code AND c.require_pkce AND NOT c.client_credentials AND p.enabled AND p.secret_ciphertext IS NOT NULL AND d.status='active' AND d.allow_agent_delegation AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired AND r.audience=b.audience")
        .bind(directory.as_uuid()).bind(client).bind(connector).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidRequest)
}
/// Checks the immutable request against the current registration before presentation/approval.
pub(crate) async fn validate(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    client: Uuid,
    frozen: &Snapshot,
) -> Result<(), Error> {
    if &current(tx, directory, client, frozen.connector_id).await? != frozen {
        return Err(Error::InvalidRequest);
    }
    Ok(())
}
/// Lists only eligible accounts belonging to the already bound customer.
pub(crate) async fn view(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    snapshot: &Snapshot,
    owner: Option<Uuid>,
) -> Result<AgentConsentView, Error> {
    let rows:Vec<(Uuid,String,i64)>=sqlx::query_as("SELECT id,upstream_subject,consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND user_id=$2 AND connector_id=$3 AND status='ready' AND (SELECT required_scopes FROM customer_connector_registrations p WHERE p.identity_directory_id=customer_connections.identity_directory_id AND p.id=customer_connections.connector_id) <@ granted_scopes ORDER BY id LIMIT 100").bind(directory.as_uuid()).bind(owner).bind(snapshot.connector_id).fetch_all(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let configuration: Option<String> = sqlx::query_scalar("SELECT configuration FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(snapshot.connector_id).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let response_fields = configuration
        .map(|c| {
            serde_json::from_str::<identity_core_adapters::oauth_connector::OAuthConfiguration>(&c)
                .map(|c| c.response_fields)
        })
        .transpose()
        .map_err(|_| Error::Unavailable)?
        .unwrap_or_default();
    Ok(AgentConsentView {
        response_fields,
        service: sqlx::query_scalar("SELECT name FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(snapshot.connector_id).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?,
        action:snapshot.action.clone(),
        name: snapshot.name.clone(),
        connector: IdentityId::from_uuid(snapshot.connector_id),
        connections: rows
            .into_iter()
            .map(|(id, subject, generation)| ConsentConnection {
                id: IdentityId::from_uuid(id),
                subject,
                generation: generation as u64,
            })
            .collect(),
    })
}
/// Constructs a current binding only after checking ownership and displayed generation.
async fn binding(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    owner: Uuid,
    security: i64,
    snapshot: &Snapshot,
    connection: Uuid,
    generation: u64,
) -> Result<ConsentBinding, Error> {
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connections WHERE identity_directory_id=$1 AND user_id=$2 AND id=$3 AND connector_id=$4 AND consent_generation=$5 AND status='ready' AND (SELECT required_scopes FROM customer_connector_registrations p WHERE p.identity_directory_id=customer_connections.identity_directory_id AND p.id=customer_connections.connector_id) <@ granted_scopes)").bind(directory.as_uuid()).bind(owner).bind(connection).bind(snapshot.connector_id).bind(i64::try_from(generation).map_err(|_|Error::InvalidRequest)?).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if !valid {
        return Err(Error::InvalidRequest);
    }
    let deployment: Uuid = sqlx::query_scalar("SELECT deployment_id FROM customer_installation")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    Ok(ConsentBinding {
        context: DelegationContext {
            product: crate::vault_store::PRODUCT,
            deployment,
            owner: IdentityRef::new(
                IdentityId::from_uuid(owner),
                IdentityScope::Application {
                    directory_id: directory,
                },
            ),
        },
        agent: AgentId::from_uuid(snapshot.id),
        connection: ConnectionId::from_uuid(connection),
        connection_generation: generation,
        security_revision: security as u64,
        mapping_revision: snapshot.mapping_revision as u64,
        audience: snapshot.audience.clone(),
        scopes: vec![snapshot.scope_name.clone()],
    })
}
/// Holds the caller's serialized security transaction through core finalization.
struct Writer<'a, 'c> {
    tx: tokio::sync::Mutex<&'a mut Transaction<'c, Postgres>>,
    directory: IdentityDirectoryId,
    client: Uuid,
    oauth: Uuid,
    snapshot: Snapshot,
    grant: Delegation,
}
impl DelegationPolicy for Writer<'_, '_> {
    async fn current_binding(&self, id: DelegationId) -> Result<ConsentBinding, DelegationError> {
        if id != self.grant.id {
            return Err(DelegationError::Denied);
        }
        let mut tx = self.tx.lock().await;
        validate(&mut tx, self.directory, self.client, &self.snapshot)
            .await
            .map_err(|_| DelegationError::Denied)?;
        binding(
            &mut tx,
            self.directory,
            *self.grant.binding.context.owner.id().as_uuid(),
            self.grant.binding.security_revision as i64,
            &self.snapshot,
            *self.grant.binding.connection.as_uuid(),
            self.grant.binding.connection_generation,
        )
        .await
        .map_err(|_| DelegationError::Denied)
    }
}
impl ConsentFinalizer for Writer<'_, '_> {
    async fn commit_consent(&self, grant: &Delegation) -> Result<(), DelegationError> {
        if grant != &self.grant {
            return Err(DelegationError::Denied);
        }
        let mut tx = self.tx.lock().await;
        sqlx::query("INSERT INTO customer_agent_grants(identity_directory_id,id,user_id,agent_id,client_id,oauth_grant_id,connection_id,connection_generation,security_revision,mapping_revision,audience,scope_name,action,created_at_seconds,expires_at_seconds,call_limit) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$16,$13,$14,$15)")
            .bind(self.directory.as_uuid()).bind(grant.id.as_uuid()).bind(grant.binding.context.owner.id().as_uuid()).bind(grant.binding.agent.as_uuid()).bind(self.client).bind(self.oauth).bind(grant.binding.connection.as_uuid()).bind(grant.binding.connection_generation as i64).bind(grant.binding.security_revision as i64).bind(grant.binding.mapping_revision as i64).bind(&grant.binding.audience).bind(&self.snapshot.scope_name).bind(grant.created_at.as_second()).bind(grant.expires_at.as_second()).bind(grant.call_limit as i32).bind(&self.snapshot.action).execute(&mut ***tx).await.map_err(|_|DelegationError::Dependency(identity_core_application::ports::error::DependencyError::Unavailable))?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'agent.consent_granted',$5)").bind(self.directory.as_uuid()).bind(Uuid::new_v4()).bind(self.client).bind(grant.binding.context.owner.id().as_uuid()).bind(grant.id.as_uuid()).execute(&mut ***tx).await.map_err(|_|DelegationError::Dependency(identity_core_application::ports::error::DependencyError::Unavailable))?;
        Ok(())
    }
}
/// Product limits are enforced before composing the shared pure consent evaluator.
pub(crate) fn lifetime(decision: &ConsentDecision) -> Result<(u32, u32), Error> {
    let seconds = decision.duration_seconds.unwrap_or(3600);
    let calls = decision.call_limit.unwrap_or(20);
    if !(1..=86400).contains(&seconds) || !(1..=20).contains(&calls) {
        return Err(Error::InvalidRequest);
    }
    Ok((seconds, calls))
}
/// Adds the delegation to an existing, still-uncommitted code/consent transaction.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    client: Uuid,
    owner: Uuid,
    security: i64,
    oauth: Uuid,
    snapshot: &Snapshot,
    decision: &ConsentDecision,
    expires: i64,
) -> Result<(), Error> {
    let (_, calls) = lifetime(decision)?;
    let bound = binding(
        tx,
        directory,
        owner,
        security,
        snapshot,
        *decision.connection.ok_or(Error::InvalidRequest)?.as_uuid(),
        decision.generation.ok_or(Error::InvalidRequest)?,
    )
    .await?;
    let grant = Delegation {
        id: DelegationId::from_uuid(Uuid::new_v4()),
        binding: bound,
        created_at: jiff::Timestamp::now(),
        expires_at: jiff::Timestamp::from_second(expires).map_err(|_| Error::InvalidRequest)?,
        call_limit: calls,
        admitted_calls: 0,
        revoked: false,
    };
    let writer = Writer {
        tx: tokio::sync::Mutex::new(tx),
        directory,
        client,
        oauth,
        snapshot: snapshot.clone(),
        grant: grant.clone(),
    };
    struct Clock;
    impl identity_core_application::ports::clock::Clock for Clock {
        fn now(&self) -> jiff::Timestamp {
            jiff::Timestamp::now()
        }
    }
    identity_core_application::delegation::finalize_consent(&writer, &writer, &Clock, &grant)
        .await
        .map_err(|e| match e {
            DelegationError::Dependency(_) => Error::Unavailable,
            _ => Error::InvalidRequest,
        })
}
