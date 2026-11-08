//! Atomic protocol issuance using current client policy and explicitly selected custody.
use crate::{
    dpop,
    signing_store::{PgSigningStore, key_context},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use customer_identity_application::protocol::{
    IssuedToken, MachineGrant, MachineTokenIssuer, ProtocolError as Error,
};
use identity_core_application::ports::{
    opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    signing::{Es256Signer, SigningMaterial},
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Safe current client credential projection, never exposed in transport DTOs.
#[derive(sqlx::FromRow)]
struct MachineClient {
    /// Immutable configured issuer.
    issuer: String,
    /// Configured token authentication method.
    authentication: String,
    /// Explicit machine grant permission.
    client_credentials: bool,
    /// Whether an absent proof must be rejected.
    require_dpop: bool,
    /// Purpose-bound secret verifier.
    secret_verifier: Option<Vec<u8>>,
}
/// Stores a validated proof exactly once across replicas.
pub(crate) async fn consume_proof(
    tx: &mut Transaction<'_, Postgres>,
    directory: Uuid,
    proof: &dpop::VerifiedProof,
) -> Result<(), Error> {
    let changed=sqlx::query("INSERT INTO customer_dpop_replays(identity_directory_id,proof_digest,expires_at_seconds) VALUES($1,$2,$3) ON CONFLICT DO NOTHING").bind(directory).bind(&proof.replay_digest).bind(proof.expires_at).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
    if changed != 1 {
        return Err(Error::InvalidProof);
    }
    Ok(())
}
/// Signs the trusted claims with the active owned key and records its latest required overlap.
pub(crate) async fn sign_claims(
    store: &PgSigningStore,
    tx: &mut Transaction<'_, Postgres>,
    directory: identity_core_domain::identity::IdentityDirectoryId,
    claims: &serde_json::Value,
    expires: i64,
) -> Result<(Uuid, String), Error> {
    sign_token(store, tx, directory, claims, expires, "at+jwt").await
}
/// Signs a server-selected JWT type; callers cannot negotiate algorithms.
pub(crate) async fn sign_token(
    store: &PgSigningStore,
    tx: &mut Transaction<'_, Postgres>,
    directory: identity_core_domain::identity::IdentityDirectoryId,
    claims: &serde_json::Value,
    expires: i64,
    token_type: &str,
) -> Result<(Uuid, String), Error> {
    let row:Option<(Uuid,String,Vec<u8>,Vec<u8>)>=sqlx::query_as("SELECT id,backend,public_key,protected_material FROM customer_signing_keys WHERE identity_directory_id=$1 AND status='active'").bind(directory.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let (id, backend, public_key, protected) = row.ok_or(Error::Unavailable)?;
    if backend != store.custody.name() {
        return Err(Error::Unavailable);
    }
    let header =
        B64.encode(serde_json::json!({"typ":token_type,"alg":"ES256","kid":id}).to_string());
    let payload = B64.encode(serde_json::to_vec(claims).map_err(|_| Error::Unavailable)?);
    let message = format!("{header}.{payload}");
    let signature = store
        .custody
        .sign(
            key_context(directory, IdentityId::from_uuid(id)),
            &SigningMaterial {
                public_key,
                protected,
            },
            message.as_bytes(),
        )
        .await
        .map_err(|_| Error::Unavailable)?;
    sqlx::query("UPDATE customer_signing_keys SET last_issued_expires_at=GREATEST(COALESCE(last_issued_expires_at,0),$3) WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id).bind(expires).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok((id, format!("{message}.{}", B64.encode(signature))))
}
impl MachineTokenIssuer for PgSigningStore {
    async fn issue_machine(&self, request: MachineGrant<'_>) -> Result<IssuedToken, Error> {
        if request.scope.len() > 8192 {
            return Err(Error::InvalidScope);
        }
        let names: Vec<_> = request.scope.split_ascii_whitespace().collect();
        if names.is_empty()
            || names.len() > 100
            || names.iter().collect::<std::collections::HashSet<_>>().len() != names.len()
        {
            return Err(Error::InvalidScope);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let client:MachineClient=sqlx::query_as("SELECT d.issuer,c.authentication,c.client_credentials,c.require_dpop,c.secret_verifier FROM customer_clients c JOIN identity_directories d ON d.id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.id=$2 AND c.enabled AND NOT c.retired AND d.status='active'").bind(request.directory.as_uuid()).bind(request.client.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidClient)?;
        if client.authentication != "client_secret_basic" || !client.client_credentials {
            return Err(Error::InvalidClient);
        }
        let verifier: [u8; 32] = client
            .secret_verifier
            .ok_or(Error::InvalidClient)?
            .try_into()
            .map_err(|_| Error::Unavailable)?;
        let scope = IdentityScope::Application {
            directory_id: request.directory,
        };
        if !self.identities.protector(scope).verify(
            TokenContext {
                scope,
                subject: request.client,
                purpose: TokenPurpose::ClientSecret,
            },
            request.secret,
            &TokenVerifier::from_bytes(verifier),
        ) {
            return Err(Error::InvalidClient);
        }
        let now = jiff::Timestamp::now().as_second();
        let proof = request
            .dpop
            .map(|proof| {
                dpop::verify(
                    proof,
                    "POST",
                    &format!("{}/oauth/token", client.issuer),
                    None,
                    now,
                )
            })
            .transpose()?;
        if client.require_dpop && proof.is_none() {
            return Err(Error::InvalidProof);
        }
        if let Some(proof) = &proof {
            consume_proof(&mut tx, *request.directory.as_uuid(), proof).await?;
        }
        let allowed:Vec<(Uuid,Uuid,String,String)>=sqlx::query_as("SELECT s.id,r.id,r.audience,(r.slug || ':' || s.name) FROM customer_client_scopes cs JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(cs.identity_directory_id,cs.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE cs.identity_directory_id=$1 AND cs.client_id=$2 AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired ORDER BY s.id LIMIT 101").bind(request.directory.as_uuid()).bind(request.client.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if allowed.len() > 100 {
            return Err(Error::Unavailable);
        }
        let approved: Vec<_> = names
            .iter()
            .map(|name| {
                allowed
                    .iter()
                    .find(|row| row.3 == *name)
                    .ok_or(Error::InvalidScope)
            })
            .collect::<Result<_, _>>()?;
        let grant = Uuid::new_v4();
        let token = Uuid::new_v4();
        let expires = now + 900;
        let thumbprint = proof.as_ref().map(|p| p.thumbprint.as_str());
        sqlx::query("INSERT INTO customer_oauth_grants(identity_directory_id,id,client_id,oidc_scopes,dpop_jkt,expires_at_seconds) VALUES($1,$2,$3,'{}',$4,$5)").bind(request.directory.as_uuid()).bind(grant).bind(request.client.as_uuid()).bind(thumbprint).bind(expires).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut audiences = Vec::new();
        let mut ids = Vec::new();
        for row in &approved {
            sqlx::query("INSERT INTO customer_oauth_grant_scopes(identity_directory_id,grant_id,scope_id,resource_id,audience,qualified_name) VALUES($1,$2,$3,$4,$5,$6)").bind(request.directory.as_uuid()).bind(grant).bind(row.0).bind(row.1).bind(&row.2).bind(&row.3).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            ids.push(row.0);
            audiences.push(row.2.clone());
        }
        audiences.sort();
        audiences.dedup();
        let scope = names.join(" ");
        let mut claims = serde_json::json!({"iss":client.issuer,"sub":request.client.as_uuid(),"client_id":request.client.as_uuid(),"aud":audiences,"iat":now,"exp":expires,"jti":token,"scope":scope});
        if let Some(jkt) = thumbprint {
            claims["cnf"] = serde_json::json!({"jkt":jkt});
        }
        let (key, access_token) =
            sign_claims(self, &mut tx, request.directory, &claims, expires).await?;
        sqlx::query("INSERT INTO customer_oauth_access_tokens(identity_directory_id,id,grant_id,client_id,signing_key_id,scope_ids,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,'{}',$7)").bind(request.directory.as_uuid()).bind(token).bind(grant).bind(request.client.as_uuid()).bind(key).bind(&ids).bind(expires).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,action,target_id) VALUES($1,$2,$3,'token.machine_issued',$4)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(request.client.as_uuid()).bind(token).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(IssuedToken {
            provider_authorization_id: None,
            access_token,
            id_token: None,
            refresh_token: None,
            proof_bound: proof.is_some(),
            expires_in: 900,
            scope,
        })
    }
}

impl customer_identity_application::protocol::ProtocolReadinessReader for PgSigningStore {
    async fn protocol_readiness(
        &self,
        directory: identity_core_domain::identity::IdentityDirectoryId,
    ) -> Result<customer_identity_application::protocol::ProtocolReadiness, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let issuer: String = sqlx::query_scalar(
            "SELECT issuer FROM identity_directories WHERE id=$1 AND status='active'",
        )
        .bind(directory.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::InvalidRequest)?;
        let machine:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_clients c JOIN customer_client_scopes cs ON (cs.identity_directory_id,cs.client_id)=(c.identity_directory_id,c.id) JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(cs.identity_directory_id,cs.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE c.identity_directory_id=$1 AND c.enabled AND NOT c.retired AND c.client_credentials AND c.authentication='client_secret_basic' AND c.secret_verifier IS NOT NULL AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired)").bind(directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (interactive,refresh,public_client,confidential_client,oidc):(bool,bool,bool,bool,bool)=sqlx::query_as("SELECT count(*)>0,coalesce(bool_or(c.refresh_token),false),coalesce(bool_or(c.authentication='none'),false),coalesce(bool_or(c.authentication='client_secret_basic'),false),coalesce(bool_or('openid'=ANY(c.oidc_scopes)),false) FROM customer_clients c WHERE c.identity_directory_id=$1 AND c.enabled AND NOT c.retired AND c.authorization_code AND cardinality(c.redirect_uris)>0 AND (c.authentication='none' OR (c.authentication='client_secret_basic' AND c.secret_verifier IS NOT NULL)) AND (cardinality(c.oidc_scopes)>0 OR EXISTS(SELECT 1 FROM customer_client_scopes cs JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(cs.identity_directory_id,cs.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE cs.identity_directory_id=c.identity_directory_id AND cs.client_id=c.id AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired))").bind(directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let key:Option<(Uuid,String,Vec<u8>,Vec<u8>)>=sqlx::query_as("SELECT id,backend,public_key,protected_material FROM customer_signing_keys WHERE identity_directory_id=$1 AND status='active'").bind(directory.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let usable = if let Some((id, backend, public_key, protected)) = key {
            backend == self.custody.name()
                && self
                    .custody
                    .sign(
                        key_context(directory, IdentityId::from_uuid(id)),
                        &SigningMaterial {
                            public_key,
                            protected,
                        },
                        b"customer-protocol-readiness-v1",
                    )
                    .await
                    .is_ok()
        } else {
            false
        };
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(customer_identity_application::protocol::ProtocolReadiness {
            issuer,
            machine: machine && usable,
            interactive: interactive && usable && self.ui_origin.is_some(),
            oidc: oidc && usable && self.ui_origin.is_some(),
            refresh: refresh && usable && self.ui_origin.is_some(),
            public_client: public_client && usable && self.ui_origin.is_some(),
            confidential_client: usable
                && (machine || (confidential_client && self.ui_origin.is_some())),
        })
    }
}
