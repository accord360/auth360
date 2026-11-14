//! Single-use authorization-code exchange with immutable ceilings and current authority.
use crate::{protocol_store::consume_proof, signing_store::PgSigningStore};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use customer_identity_application::protocol::{
    CodeExchange, CodeTokenIssuer, IssuedToken, ProtocolError as Error,
};
use identity_core_application::{
    ports::opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use sha2::{Digest, Sha256};
use uuid::Uuid;
/// Joined code and original consent ceiling, never exposed over HTTP.
#[derive(sqlx::FromRow)]
struct CodeRow {
    /// Consent grant identity.
    grant_id: Uuid,
    /// Purpose-bound code verifier.
    verifier: Vec<u8>,
    /// Registered original redirect.
    redirect_uri: String,
    /// Original S256 challenge.
    pkce_challenge: String,
    /// One-use state.
    consumed: bool,
    /// Short code expiry.
    code_expires: i64,
    /// Issued family, retained for replay revocation.
    exchanged_grant_id: Option<Uuid>,
    /// Original human principal.
    user_id: Uuid,
    /// Original authenticated session.
    session_id: Uuid,
    /// Security revision from consent.
    security_revision: i64,
    /// Intrinsic grant ceiling.
    oidc_scopes: Vec<String>,
    /// RP nonce.
    nonce: Option<String>,
    /// Grant lifecycle ceiling.
    grant_expires: i64,
    /// Original grant revocation.
    revoked: bool,
}
impl CodeTokenIssuer for PgSigningStore {
    async fn exchange_code(&self, request: CodeExchange<'_>) -> Result<IssuedToken, Error> {
        if request.code.len() > 256
            || !(43..=128).contains(&request.verifier.len())
            || !request
                .verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return Err(Error::InvalidGrant);
        }
        let (id, secret) = request.code.split_once('.').ok_or(Error::InvalidGrant)?;
        let id = Uuid::parse_str(id).map_err(|_| Error::InvalidGrant)?;
        let code_secret = SessionToken::new(secret.into()).map_err(|_| Error::InvalidGrant)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let client = crate::client_store::client(&mut tx, request.directory, request.client)
            .await
            .map_err(|_| Error::InvalidClient)?;
        if !client.settings.enabled || !client.settings.authorization_code {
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
        let row:CodeRow=sqlx::query_as("SELECT c.grant_id,c.verifier,c.redirect_uri,c.pkce_challenge,c.consumed,c.expires_at_seconds AS code_expires,c.exchanged_grant_id,g.user_id,g.session_id,g.security_revision,g.oidc_scopes,g.nonce,g.expires_at_seconds AS grant_expires,g.revoked FROM customer_oauth_codes c JOIN customer_oauth_grants g ON (g.identity_directory_id,g.id)=(c.identity_directory_id,c.grant_id) WHERE c.identity_directory_id=$1 AND c.id=$2 AND c.client_id=$3 AND g.user_id IS NOT NULL").bind(request.directory.as_uuid()).bind(id).bind(request.client.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidGrant)?;
        let bytes: [u8; 32] = row.verifier.try_into().map_err(|_| Error::Unavailable)?;
        if !protector.verify(
            TokenContext {
                scope,
                subject: IdentityId::from_uuid(id),
                purpose: TokenPurpose::AuthorizationCode,
            },
            &code_secret,
            &TokenVerifier::from_bytes(bytes),
        ) || row.redirect_uri != request.redirect_uri
            || !client
                .settings
                .redirect_uris
                .iter()
                .any(|u| u == request.redirect_uri)
            || row.pkce_challenge != B64.encode(Sha256::digest(request.verifier.as_bytes()))
        {
            return Err(Error::InvalidGrant);
        }
        if row.consumed {
            if let Some(family) = row.exchanged_grant_id {
                let changed=sqlx::query("UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND id=$2 AND NOT revoked").bind(request.directory.as_uuid()).bind(family).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
                if changed == 1 {
                    sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'code.replay_revoked',$5)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(request.client.as_uuid()).bind(row.user_id).bind(family).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                }
                tx.commit().await.map_err(|_| Error::Unavailable)?;
            }
            return Err(Error::InvalidGrant);
        }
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
        let now = jiff::Timestamp::now().as_second();
        if row.revoked
            || row.code_expires <= now
            || row.grant_expires <= now
            || row
                .oidc_scopes
                .iter()
                .any(|s| !client.settings.oidc_scopes.contains(s))
        {
            return Err(Error::InvalidGrant);
        }
        let session:Option<(i64,i64,String,String)>=sqlx::query_as("SELECT s.issued_at_seconds,s.expires_at_seconds,u.display_name,i.normalized_identifier FROM customer_user_sessions s JOIN customer_users u ON (u.identity_directory_id,u.id)=(s.identity_directory_id,s.user_id) JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE s.identity_directory_id=$1 AND s.id=$2 AND s.user_id=$3 AND NOT s.revoked AND s.security_revision=u.security_revision AND u.security_revision=$4 AND u.status='active' AND i.verified AND s.issued_at_seconds<=$5 AND s.expires_at_seconds>$5").bind(request.directory.as_uuid()).bind(row.session_id).bind(row.user_id).bind(row.security_revision).bind(now).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (auth_time, session_expires, name, email) = session.ok_or(Error::InvalidGrant)?;
        let ceilings:Vec<(Uuid,Uuid,String,String)>=sqlx::query_as("SELECT scope_id,resource_id,audience,qualified_name FROM customer_oauth_grant_scopes WHERE identity_directory_id=$1 AND grant_id=$2 ORDER BY scope_id LIMIT 101").bind(request.directory.as_uuid()).bind(row.grant_id).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if ceilings.len() > 100 {
            return Err(Error::Unavailable);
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
        let proof = request
            .dpop
            .map(|proof| {
                crate::dpop::verify(proof, "POST", &format!("{issuer}/oauth/token"), None, now)
            })
            .transpose()?;
        if client.settings.require_dpop && proof.is_none() {
            return Err(Error::InvalidProof);
        }
        if let Some(proof) = &proof {
            consume_proof(&mut tx, *request.directory.as_uuid(), proof).await?;
        }
        let grant = Uuid::new_v4();
        let grant_expires = row.grant_expires.min(session_expires);
        let thumbprint = proof.as_ref().map(|p| p.thumbprint.as_str());
        sqlx::query("INSERT INTO customer_oauth_grants(identity_directory_id,id,client_id,user_id,session_id,security_revision,oidc_scopes,nonce,dpop_jkt,expires_at_seconds,organization_id,membership_revision,organization_revision) SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,organization_id,membership_revision,organization_revision FROM customer_oauth_grants WHERE identity_directory_id=$1 AND id=$11").bind(request.directory.as_uuid()).bind(grant).bind(request.client.as_uuid()).bind(row.user_id).bind(row.session_id).bind(row.security_revision).bind(&row.oidc_scopes).bind(&row.nonce).bind(thumbprint).bind(grant_expires).bind(row.grant_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        // Code exchange creates a new local family; preserve its immutable delegation.
        sqlx::query("INSERT INTO customer_agent_oauth_families(identity_directory_id,oauth_grant_id,delegation_id,client_id,user_id) SELECT identity_directory_id,$3,id,client_id,user_id FROM customer_agent_grants WHERE identity_directory_id=$1 AND oauth_grant_id=$2")
            .bind(request.directory.as_uuid()).bind(row.grant_id).bind(grant)
            .execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_provider_oauth_families(identity_directory_id,oauth_grant_id,authorization_id,client_id,user_id) SELECT identity_directory_id,$3,id,client_id,user_id FROM customer_provider_authorizations WHERE identity_directory_id=$1 AND oauth_grant_id=$2")
            .bind(request.directory.as_uuid()).bind(row.grant_id).bind(grant).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        for item in &ceilings {
            sqlx::query("INSERT INTO customer_oauth_grant_scopes(identity_directory_id,grant_id,scope_id,resource_id,audience,qualified_name) VALUES($1,$2,$3,$4,$5,$6)").bind(request.directory.as_uuid()).bind(grant).bind(item.0).bind(item.1).bind(&item.2).bind(&item.3).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        let issued = crate::user_tokens::issue(
            self,
            &mut tx,
            crate::user_tokens::UserTokenInput {
                directory: request.directory,
                client: request.client,
                grant,
                user: row.user_id,
                session: row.session_id,
                issuer: &issuer,
                ceilings: &ceilings,
                oidc_scopes: &row.oidc_scopes,
                nonce: row.nonce.as_deref(),
                auth_time,
                name: &name,
                email: &email,
                grant_expires,
                thumbprint,
                refresh: client.settings.refresh_token,
            },
        )
        .await?;
        sqlx::query("UPDATE customer_oauth_codes SET consumed=true,exchanged_grant_id=$3 WHERE identity_directory_id=$1 AND id=$2").bind(request.directory.as_uuid()).bind(id).bind(grant).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND id=$2").bind(request.directory.as_uuid()).bind(row.grant_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'code.exchanged',$5)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(request.client.as_uuid()).bind(row.user_id).bind(grant).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(issued)
    }
}
