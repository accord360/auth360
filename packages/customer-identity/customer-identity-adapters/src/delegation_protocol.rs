//! Online delegation checks shared by code exchange, refresh and access-token validation.
use customer_identity_application::protocol::ProtocolError as Error;
use identity_core_domain::identity::IdentityDirectoryId;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Rechecks consent against current customer, agent, connector and connection state.
/// Ordinary OAuth grants without a delegation retain their existing validation path.
pub(crate) async fn validate_grant(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    oauth_grant: Uuid,
) -> Result<(), Error> {
    let eligible: Option<bool> = sqlx::query_scalar(
        "SELECT NOT g.revoked AND g.created_at_seconds<=floor(extract(epoch FROM clock_timestamp())) AND g.expires_at_seconds>floor(extract(epoch FROM clock_timestamp())) AND g.admitted_calls<g.call_limit AND d.status='active' AND d.allow_agent_delegation AND u.status='active' AND u.security_revision=g.security_revision AND a.enabled AND b.enabled AND a.mapping_revision=g.mapping_revision AND a.client_id=g.client_id AND b.audience=g.audience AND b.action=g.action AND c.status='ready' AND c.consent_generation=g.connection_generation AND c.connector_id=b.connector_id AND p.enabled AND p.secret_ciphertext IS NOT NULL AND p.required_scopes <@ c.granted_scopes FROM customer_agent_grants g JOIN identity_directories d ON d.id=g.identity_directory_id JOIN customer_users u ON (u.identity_directory_id,u.id)=(g.identity_directory_id,g.user_id) JOIN customer_agents a ON (a.identity_directory_id,a.id)=(g.identity_directory_id,g.agent_id) JOIN customer_connections c ON (c.identity_directory_id,c.id,c.user_id)=(g.identity_directory_id,g.connection_id,g.user_id) JOIN customer_agent_bindings b ON (b.identity_directory_id,b.agent_id,b.connector_id)=(a.identity_directory_id,a.id,c.connector_id) JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(c.identity_directory_id,c.connector_id) WHERE g.identity_directory_id=$1 AND (g.oauth_grant_id=$2 OR g.id=(SELECT delegation_id FROM customer_agent_oauth_families WHERE identity_directory_id=$1 AND oauth_grant_id=$2))"
    ).bind(directory.as_uuid()).bind(oauth_grant).fetch_optional(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    if eligible == Some(false) {
        return Err(Error::InvalidGrant);
    }
    crate::provider_broker::grant_authorization(tx, directory, oauth_grant).await?;
    Ok(())
}
