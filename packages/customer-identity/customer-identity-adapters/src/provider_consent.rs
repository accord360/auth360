//! Provider-defined scope consent; business actions are implemented by consuming applications.
use customer_identity_application::{
    interaction::{AgentConsentView, ConsentConnection, ConsentDecision},
    protocol::ProtocolError as Error,
};
use identity_core_domain::{
    identity::{IdentityDirectoryId, IdentityId},
    provider_scope::ProviderScopes,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Server-frozen registration and requested upstream permission set.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
pub(crate) struct Snapshot {
    pub client_id: Uuid,
    pub name: String,
    pub connector_id: Uuid,
    pub provider_scopes: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub binding_revision: i64,
    pub connector_revision: i64,
    pub directory_revision: i64,
}

/// Reads only a currently eligible confidential client's explicitly configured provider allowance.
pub(crate) async fn current(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    client: Uuid,
    connector: Uuid,
    requested: &str,
) -> Result<Snapshot, Error> {
    let scopes = ProviderScopes::new(
        requested
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect(),
    )
    .map_err(|_| Error::InvalidScope)?;
    let mut snapshot: Snapshot = sqlx::query_as(
        "SELECT b.client_id,c.name,b.connector_id,ARRAY[]::text[] AS provider_scopes,b.allowed_scopes,b.revision AS binding_revision,p.revision AS connector_revision,d.revision AS directory_revision FROM customer_provider_bindings b JOIN customer_clients c ON (c.identity_directory_id,c.id)=(b.identity_directory_id,b.client_id) JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(b.identity_directory_id,b.connector_id) JOIN identity_directories d ON d.id=b.identity_directory_id WHERE b.identity_directory_id=$1 AND b.client_id=$2 AND b.connector_id=$3 AND b.enabled AND c.enabled AND NOT c.retired AND c.authentication='client_secret_basic' AND c.secret_verifier IS NOT NULL AND c.authorization_code AND c.require_pkce AND NOT c.client_credentials AND NOT EXISTS(SELECT 1 FROM customer_agents a WHERE a.identity_directory_id=c.identity_directory_id AND a.client_id=c.id AND (NOT a.enabled OR a.retired)) AND p.enabled AND NOT p.retired AND p.secret_ciphertext IS NOT NULL AND d.status='active' AND d.allow_agent_delegation"
    ).bind(directory.as_uuid()).bind(client).bind(connector).fetch_optional(&mut **tx).await.map_err(|_| Error::Unavailable)?.ok_or(Error::InvalidRequest)?;
    let allowance =
        ProviderScopes::new(snapshot.allowed_scopes.clone()).map_err(|_| Error::Unavailable)?;
    let catalog: Vec<String> = sqlx::query_scalar("SELECT required_scopes FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2")
        .bind(directory.as_uuid()).bind(connector).fetch_one(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    let kind:String=sqlx::query_scalar("SELECT kind FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(connector).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if matches!(kind.as_str(), "google_calendar" | "google_gmail")
        && !scopes.values().iter().any(|s| s == "openid")
    {
        return Err(Error::InvalidScope);
    }
    let catalog = ProviderScopes::new(catalog).map_err(|_| Error::Unavailable)?;
    if !scopes.is_subset_of(&allowance) || !scopes.is_subset_of(&catalog) {
        return Err(Error::InvalidScope);
    }
    snapshot.provider_scopes = scopes.values();
    snapshot.allowed_scopes = allowance.values();
    Ok(snapshot)
}

pub(crate) async fn validate(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    client: Uuid,
    frozen: &Snapshot,
) -> Result<(), Error> {
    if &current(
        tx,
        directory,
        client,
        frozen.connector_id,
        &frozen.provider_scopes.join(" "),
    )
    .await?
        != frozen
    {
        return Err(Error::InvalidRequest);
    }
    Ok(())
}

pub(crate) async fn view(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    snapshot: &Snapshot,
    owner: Option<Uuid>,
) -> Result<AgentConsentView, Error> {
    // A broad opaque token is never made narrow by filtering its displayed metadata.
    let rows: Vec<(Uuid,String,i64)> = sqlx::query_as("SELECT id,upstream_subject,consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND user_id=$2 AND connector_id=$3 AND status='ready' AND $4::text[] <@ granted_scopes AND granted_scopes <@ $4::text[] ORDER BY id LIMIT 100")
        .bind(directory.as_uuid()).bind(owner).bind(snapshot.connector_id).bind(&snapshot.provider_scopes).fetch_all(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    let service = sqlx::query_scalar("SELECT name FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2")
        .bind(directory.as_uuid()).bind(snapshot.connector_id).fetch_one(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    Ok(AgentConsentView {
        service,
        provider_scopes: snapshot.provider_scopes.clone(),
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

/// Provider authorization has expiry, not a pretend budget of downstream API calls.
pub(crate) fn lifetime(decision: &ConsentDecision) -> Result<(u32, u32), Error> {
    let duration = decision.duration_seconds.unwrap_or(3600);
    if !(1..=86400).contains(&duration) || decision.call_limit.is_some() {
        return Err(Error::InvalidRequest);
    }
    Ok((duration, 0))
}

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
    lifetime(decision)?;
    validate(tx, directory, client, snapshot).await?;
    let connection = decision.connection.ok_or(Error::InvalidRequest)?;
    let generation = i64::try_from(decision.generation.ok_or(Error::InvalidRequest)?)
        .map_err(|_| Error::InvalidRequest)?;
    let valid: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND connector_id=$4 AND consent_generation=$5 AND status='ready' AND granted_scopes <@ $6::text[] AND $6::text[] <@ granted_scopes)")
        .bind(directory.as_uuid()).bind(connection.as_uuid()).bind(owner).bind(snapshot.connector_id).bind(generation).bind(&snapshot.provider_scopes).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if !valid {
        return Err(Error::InvalidScope);
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_provider_authorizations(identity_directory_id,id,user_id,client_id,connector_id,connection_id,connection_generation,binding_revision,connector_revision,security_revision,approved_scopes,oauth_grant_id,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)")
        .bind(directory.as_uuid()).bind(id).bind(owner).bind(client).bind(snapshot.connector_id).bind(connection.as_uuid()).bind(generation).bind(snapshot.binding_revision).bind(snapshot.connector_revision).bind(security).bind(&snapshot.provider_scopes).bind(oauth).bind(expires).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'provider_authorization.consented',$5)")
        .bind(directory.as_uuid()).bind(Uuid::new_v4()).bind(client).bind(owner).bind(id).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
