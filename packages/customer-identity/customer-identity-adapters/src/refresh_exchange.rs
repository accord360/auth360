//! Atomic refresh rotation preserving predecessor ceilings and original proof binding.
use crate::{
    protocol_store::consume_proof,
    signing_store::PgSigningStore,
    user_tokens::{UserTokenInput, issue},
};
use customer_identity_application::protocol::{
    IssuedToken, ProtocolError as Error, RefreshExchange, RefreshTokenIssuer,
};
use identity_core_application::{
    ports::opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use uuid::Uuid;
/// Stored predecessor and family binding; no plaintext bearer is persisted.
#[derive(sqlx::FromRow)]
struct RefreshRow {
    /// Immutable family.
    grant_id: Uuid,
    /// Purpose-bound verifier.
    verifier: Vec<u8>,
    /// Already rotated predecessor.
    consumed: bool,
    /// Current family revocation.
    revoked: bool,
    /// Predecessor scope ceiling.
    scope_ids: Vec<Uuid>,
    /// Predecessor intrinsic ceiling.
    oidc_scopes: Vec<String>,
    /// Current family user.
    user_id: Uuid,
    /// Original session.
    session_id: Uuid,
    /// Original user security revision.
    security_revision: i64,
    /// Original RP nonce.
    nonce: Option<String>,
    /// Original proof binding.
    dpop_jkt: Option<String>,
    /// Absolute family/refresh expiry.
    expires: i64,
}
impl RefreshTokenIssuer for PgSigningStore {
    async fn exchange_refresh(&self, request: RefreshExchange<'_>) -> Result<IssuedToken, Error> {
        if request.refresh_token.len() > 256 || request.scope.is_some_and(|s| s.len() > 8192) {
            return Err(Error::InvalidGrant);
        }
        let (id, secret) = request
            .refresh_token
            .split_once('.')
            .ok_or(Error::InvalidGrant)?;
        let id = Uuid::parse_str(id).map_err(|_| Error::InvalidGrant)?;
        let secret = SessionToken::new(secret.into()).map_err(|_| Error::InvalidGrant)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let client = crate::client_store::client(&mut tx, request.directory, request.client)
            .await
            .map_err(|_| Error::InvalidClient)?;
        if !client.settings.enabled
            || !client.settings.authorization_code
            || !client.settings.refresh_token
        {
            return Err(Error::InvalidClient);
        }
        let scope = IdentityScope::Application {
            directory_id: request.directory,
        };
        let protector = self.identities.protector(scope);
        match (client.settings.authentication, request.secret) {
            (customer_identity_domain::client::ClientAuthentication::None, None) => {}
            (
                customer_identity_domain::client::ClientAuthentication::ClientSecretBasic,
                Some(secret),
            ) => {
                let bytes:Option<Vec<u8>>=sqlx::query_scalar("SELECT secret_verifier FROM customer_clients WHERE identity_directory_id=$1 AND id=$2").bind(request.directory.as_uuid()).bind(request.client.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                let bytes: [u8; 32] = bytes
                    .ok_or(Error::InvalidClient)?
                    .try_into()
                    .map_err(|_| Error::Unavailable)?;
                if !protector.verify(
                    TokenContext {
                        scope,
                        subject: request.client,
                        purpose: TokenPurpose::ClientSecret,
                    },
                    secret,
                    &TokenVerifier::from_bytes(bytes),
                ) {
                    return Err(Error::InvalidClient);
                }
            }
            _ => return Err(Error::InvalidClient),
        }
        let issuer: String = sqlx::query_scalar(
            "SELECT issuer FROM identity_directories WHERE id=$1 AND status='active'",
        )
        .bind(request.directory.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::InvalidGrant)?;
        let row:RefreshRow=sqlx::query_as("SELECT t.grant_id,t.verifier,t.consumed,g.revoked,t.scope_ids,t.oidc_scopes,g.user_id,g.session_id,g.security_revision,g.nonce,g.dpop_jkt,LEAST(t.expires_at_seconds,g.expires_at_seconds) AS expires FROM customer_oauth_refresh_tokens t JOIN customer_oauth_grants g ON (g.identity_directory_id,g.id)=(t.identity_directory_id,t.grant_id) WHERE t.identity_directory_id=$1 AND t.id=$2 AND t.client_id=$3 AND g.user_id IS NOT NULL").bind(request.directory.as_uuid()).bind(id).bind(request.client.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidGrant)?;
        let bytes: [u8; 32] = row.verifier.try_into().map_err(|_| Error::Unavailable)?;
        if !protector.verify(
            TokenContext {
                scope,
                subject: IdentityId::from_uuid(id),
                purpose: TokenPurpose::Refresh,
            },
            &secret,
            &TokenVerifier::from_bytes(bytes),
        ) {
            return Err(Error::InvalidGrant);
        }
        let now = jiff::Timestamp::now().as_second();
        let proof = request
            .dpop
            .map(|proof| {
                crate::dpop::verify(proof, "POST", &format!("{issuer}/oauth/token"), None, now)
            })
            .transpose()?;
        if row.dpop_jkt.as_deref() != proof.as_ref().map(|p| p.thumbprint.as_str())
            || (client.settings.require_dpop && proof.is_none())
        {
            return Err(Error::InvalidProof);
        }
        if row.consumed {
            let changed=sqlx::query("UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND id=$2 AND NOT revoked").bind(request.directory.as_uuid()).bind(row.grant_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
            if changed == 1 {
                sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'refresh.replay_revoked',$5)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(request.client.as_uuid()).bind(row.user_id).bind(row.grant_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            }
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Err(Error::InvalidGrant);
        }
        if let Some(proof) = &proof {
            consume_proof(&mut tx, *request.directory.as_uuid(), proof).await?;
        }
        if row.revoked || row.expires <= now {
            return Err(Error::InvalidGrant);
        }
        let session:Option<(i64,i64,String,String)>=sqlx::query_as("SELECT s.issued_at_seconds,s.expires_at_seconds,u.display_name,i.normalized_identifier FROM customer_user_sessions s JOIN customer_users u ON (u.identity_directory_id,u.id)=(s.identity_directory_id,s.user_id) JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE s.identity_directory_id=$1 AND s.id=$2 AND s.user_id=$3 AND NOT s.revoked AND s.security_revision=u.security_revision AND u.security_revision=$4 AND u.status='active' AND i.verified AND s.issued_at_seconds<=$5 AND s.expires_at_seconds>$5").bind(request.directory.as_uuid()).bind(row.session_id).bind(row.user_id).bind(row.security_revision).bind(now).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (auth_time, session_expires, name, email) = session.ok_or(Error::InvalidGrant)?;
        crate::session_evidence::validate_client(
            &mut tx,
            request.directory,
            *request.client.as_uuid(),
            row.session_id,
        )
        .await?;
        crate::delegation_protocol::validate_grant(&mut tx, request.directory, row.grant_id)
            .await?;
        crate::organization_protocol::validate_grant(&mut tx, request.directory, row.grant_id)
            .await?;
        let mut ceilings:Vec<(Uuid,Uuid,String,String)>=sqlx::query_as("SELECT scope_id,resource_id,audience,qualified_name FROM customer_oauth_grant_scopes WHERE identity_directory_id=$1 AND grant_id=$2 AND scope_id=ANY($3) ORDER BY scope_id LIMIT 101").bind(request.directory.as_uuid()).bind(row.grant_id).bind(&row.scope_ids).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if ceilings.len() != row.scope_ids.len() || ceilings.len() > 100 {
            return Err(Error::InvalidGrant);
        }
        let mut oidc = row.oidc_scopes;
        if let Some(requested) = request.scope {
            let names: Vec<_> = requested.split_ascii_whitespace().collect();
            if names.len() > 103
                || names.iter().collect::<std::collections::HashSet<_>>().len() != names.len()
                || names.iter().any(|name| {
                    !oidc.iter().any(|s| s == name) && !ceilings.iter().any(|c| c.3 == *name)
                })
            {
                return Err(Error::InvalidScope);
            }
            ceilings.retain(|c| names.contains(&c.3.as_str()));
            oidc.retain(|s| names.contains(&s.as_str()));
        }
        if oidc
            .iter()
            .any(|s| !client.settings.oidc_scopes.contains(s))
        {
            return Err(Error::InvalidGrant);
        }
        let authority = crate::authority_store::resolve(
            &mut tx,
            request.directory,
            IdentityId::from_uuid(row.user_id),
            request.client,
        )
        .await
        .map_err(|_| Error::InvalidGrant)?;
        let ids: Vec<_> = ceilings
            .iter()
            .map(|c| IdentityId::from_uuid(c.0))
            .collect();
        let current = authority
            .authorize_requested(&ids)
            .map_err(|_| Error::InvalidGrant)?;
        if !ceilings.iter().all(|old| {
            current.iter().any(|new| {
                old.0 == *new.id.as_uuid()
                    && old.1 == *new.resource.as_uuid()
                    && old.2 == new.audience
                    && old.3 == new.name
            })
        }) {
            return Err(Error::InvalidGrant);
        }
        let issued = issue(
            self,
            &mut tx,
            UserTokenInput {
                directory: request.directory,
                client: request.client,
                grant: row.grant_id,
                user: row.user_id,
                session: row.session_id,
                issuer: &issuer,
                ceilings: &ceilings,
                oidc_scopes: &oidc,
                nonce: row.nonce.as_deref(),
                auth_time,
                name: &name,
                email: &email,
                grant_expires: row.expires.min(session_expires),
                thumbprint: row.dpop_jkt.as_deref(),
                refresh: true,
            },
        )
        .await?;
        let successor = issued
            .refresh_token
            .as_ref()
            .and_then(|s| s.split_once('.'))
            .and_then(|(id, _)| Uuid::parse_str(id).ok())
            .ok_or(Error::Unavailable)?;
        sqlx::query("UPDATE customer_oauth_refresh_tokens SET consumed=true,successor_id=$3 WHERE identity_directory_id=$1 AND id=$2").bind(request.directory.as_uuid()).bind(id).bind(successor).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'refresh.rotated',$5)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(request.client.as_uuid()).bind(row.user_id).bind(row.grant_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(issued)
    }
}
