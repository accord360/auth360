//! Confidential-backend provider authorization. No business API actions execute here.
use customer_identity_application::protocol::ProtocolError as Error;
use identity_core_domain::identity::IdentityDirectoryId;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Resolves and validates an immutable provider grant or its OAuth token family.
/// Ordinary first-party OAuth grants have no provider authority and return None.
pub(crate) async fn grant_authorization(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    oauth: Uuid,
) -> Result<Option<Uuid>, Error> {
    let row: Option<(Uuid,bool)> = sqlx::query_as(
        "SELECT g.id,NOT g.revoked AND g.expires_at_seconds>floor(extract(epoch FROM clock_timestamp())) AND d.status='active' AND d.allow_agent_delegation AND u.status='active' AND u.security_revision=g.security_revision AND cl.enabled AND NOT cl.retired AND cl.authentication='client_secret_basic' AND cl.authorization_code AND cl.require_pkce AND NOT cl.client_credentials AND cl.secret_verifier IS NOT NULL AND NOT EXISTS(SELECT 1 FROM customer_agents a WHERE a.identity_directory_id=g.identity_directory_id AND a.client_id=g.client_id AND (NOT a.enabled OR a.retired)) AND b.enabled AND b.revision=g.binding_revision AND p.enabled AND NOT p.retired AND p.revision=g.connector_revision AND p.secret_ciphertext IS NOT NULL AND cn.status='ready' AND cn.connector_id=g.connector_id AND cn.consent_generation=g.connection_generation AND g.approved_scopes <@ b.allowed_scopes AND g.approved_scopes <@ p.required_scopes FROM customer_provider_authorizations g JOIN identity_directories d ON d.id=g.identity_directory_id JOIN customer_users u ON (u.identity_directory_id,u.id)=(g.identity_directory_id,g.user_id) JOIN customer_clients cl ON (cl.identity_directory_id,cl.id)=(g.identity_directory_id,g.client_id) JOIN customer_provider_bindings b ON (b.identity_directory_id,b.client_id,b.connector_id)=(g.identity_directory_id,g.client_id,g.connector_id) JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(g.identity_directory_id,g.connector_id) JOIN customer_connections cn ON (cn.identity_directory_id,cn.id,cn.user_id)=(g.identity_directory_id,g.connection_id,g.user_id) WHERE g.identity_directory_id=$1 AND (g.oauth_grant_id=$2 OR g.id=(SELECT authorization_id FROM customer_provider_oauth_families WHERE identity_directory_id=$1 AND oauth_grant_id=$2))"
    ).bind(directory.as_uuid()).bind(oauth).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    match row {
        Some((id, true)) => Ok(Some(id)),
        Some((_, false)) => Err(Error::InvalidGrant),
        None => Ok(None),
    }
}
