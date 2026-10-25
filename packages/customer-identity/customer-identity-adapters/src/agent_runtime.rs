//! Delegated runtime authentication reuses current local OAuth authority.
use crate::{
    signing_store::PgSigningStore,
    token_inspection::{AccessSelection, validate_access},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use customer_identity_application::{
    agent_runtime::{AgentRuntimeAuthentication, RuntimeAuthentication, RuntimePrincipal},
    protocol::ProtocolError as Error,
};
use identity_core_domain::{
    delegation::{AgentId, ConnectionId, DelegationId},
    identity::IdentityId,
};
use uuid::Uuid;

impl AgentRuntimeAuthentication for PgSigningStore {
    async fn authenticate_runtime(
        &self,
        request: RuntimeAuthentication<'_>,
    ) -> Result<RuntimePrincipal, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let result = authenticate_runtime_tx(&mut tx, &request, true).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
}
/// Revalidates the original request inside final admission; only the initial
/// authentication consumes its proof. This capability is private to product adapters.
pub(crate) async fn authenticate_runtime_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    request: &RuntimeAuthentication<'_>,
    consume: bool,
) -> Result<RuntimePrincipal, Error> {
    if request.access_token.len() > 16384 || request.audience.is_empty() {
        return Err(Error::InvalidGrant);
    }
    // This is a lookup hint only; validate_access verifies the signature,
    // persisted ownership and current authority before using any claims.
    let payload = request
        .access_token
        .split('.')
        .nth(1)
        .ok_or(Error::InvalidGrant)?;
    let claims: serde_json::Value =
        serde_json::from_slice(&B64.decode(payload).map_err(|_| Error::InvalidGrant)?)
            .map_err(|_| Error::InvalidGrant)?;
    let client = claims["client_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(Error::InvalidGrant)?;
    let access = validate_access(
        tx,
        &AccessSelection {
            directory: request.directory,
            client: IdentityId::from_uuid(client),
            token: request.access_token,
        },
    )
    .await?
    .ok_or(Error::InvalidGrant)?;
    let customer = access.user.ok_or(Error::InvalidGrant)?;
    if access.session.is_none()
        || !access
            .metadata
            .audiences
            .iter()
            .any(|a| a == request.audience)
    {
        return Err(Error::InvalidGrant);
    }
    let row: Option<(Uuid,Uuid,Uuid,String)> = sqlx::query_as(
            "SELECT g.id,g.agent_id,g.connection_id,(r.slug || ':' || s.name) FROM customer_agent_grants g JOIN customer_agents a ON (a.identity_directory_id,a.id,a.client_id)=(g.identity_directory_id,g.agent_id,g.client_id) JOIN customer_connections cn ON (cn.identity_directory_id,cn.id,cn.user_id)=(g.identity_directory_id,g.connection_id,g.user_id) JOIN customer_agent_bindings b ON (b.identity_directory_id,b.agent_id,b.connector_id)=(a.identity_directory_id,a.id,cn.connector_id) JOIN customer_clients c ON (c.identity_directory_id,c.id)=(g.identity_directory_id,g.client_id) JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(a.identity_directory_id,b.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE g.identity_directory_id=$1 AND (g.oauth_grant_id=$2 OR g.id=(SELECT delegation_id FROM customer_agent_oauth_families WHERE identity_directory_id=$1 AND oauth_grant_id=$2)) AND g.user_id=$3 AND g.client_id=$4 AND g.audience=$5 AND b.audience=$5 AND r.audience=$5 AND c.authentication='client_secret_basic' AND c.secret_verifier IS NOT NULL AND c.authorization_code AND c.require_pkce AND (NOT c.require_dpop OR $6) AND NOT c.client_credentials AND a.enabled AND b.enabled AND g.scope_name=(r.slug || ':' || s.name) AND NOT g.revoked AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired"
        ).bind(request.directory.as_uuid()).bind(access.grant).bind(customer).bind(client).bind(request.audience).bind(access.metadata.proof_thumbprint.is_some()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    let (delegation, agent, connection, scope) = row.ok_or(Error::InvalidGrant)?;
    if !access
        .metadata
        .scope
        .split_ascii_whitespace()
        .any(|s| s == scope)
    {
        return Err(Error::InvalidScope);
    }
    match access.metadata.proof_thumbprint.as_deref() {
        Some(expected) => {
            if !request.proof_scheme {
                return Err(Error::InvalidProof);
            }
            let proof = crate::dpop::verify(
                request.dpop.ok_or(Error::InvalidProof)?,
                "POST",
                request.endpoint,
                Some(request.access_token),
                jiff::Timestamp::now().as_second(),
            )?;
            if proof.thumbprint != expected {
                return Err(Error::InvalidProof);
            }
            if consume {
                crate::protocol_store::consume_proof(tx, *request.directory.as_uuid(), &proof)
                    .await?;
            }
        }
        None if request.proof_scheme || request.dpop.is_some() => {
            return Err(Error::InvalidProof);
        }
        None => {}
    }
    Ok(RuntimePrincipal {
        customer: IdentityId::from_uuid(customer),
        client: IdentityId::from_uuid(client),
        agent: AgentId::from_uuid(agent),
        delegation: DelegationId::from_uuid(delegation),
        connection: ConnectionId::from_uuid(connection),
        scope,
    })
}
