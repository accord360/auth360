//! Online token checks join persisted grants with current directory/client/resource authority.
use crate::signing_store::PgSigningStore;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use customer_identity_application::protocol::{
    ActiveToken, InspectToken, ProtocolError as Error, TokenInspection,
};
use identity_core_application::ports::opaque_token::{
    OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Authenticates live confidential ownership before looking at token validity.
pub(crate) async fn authenticate(
    store: &PgSigningStore,
    tx: &mut Transaction<'_, Postgres>,
    request: &InspectToken<'_>,
    allow_public: bool,
) -> Result<(), Error> {
    if allow_public && request.secret.is_none() {
        let public:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_clients c JOIN identity_directories d ON d.id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.id=$2 AND c.enabled AND NOT c.retired AND c.authentication='none' AND d.status='active')").bind(request.directory.as_uuid()).bind(request.client.as_uuid()).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        return if public {
            Ok(())
        } else {
            Err(Error::InvalidClient)
        };
    }
    let verifier:Option<Vec<u8>>=sqlx::query_scalar("SELECT secret_verifier FROM customer_clients c JOIN identity_directories d ON d.id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.id=$2 AND c.enabled AND NOT c.retired AND c.authentication='client_secret_basic' AND d.status='active'").bind(request.directory.as_uuid()).bind(request.client.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.flatten();
    let verifier: [u8; 32] = verifier
        .ok_or(Error::InvalidClient)?
        .try_into()
        .map_err(|_| Error::Unavailable)?;
    let scope = IdentityScope::Application {
        directory_id: request.directory,
    };
    if !store.identities.protector(scope).verify(
        TokenContext {
            scope,
            subject: request.client,
            purpose: TokenPurpose::ClientSecret,
        },
        request.secret.ok_or(Error::InvalidClient)?,
        &TokenVerifier::from_bytes(verifier),
    ) {
        return Err(Error::InvalidClient);
    }
    Ok(())
}
/// Cryptographically validated token identifier. Invalid token syntax is non-disclosing.
async fn token_id(
    tx: &mut Transaction<'_, Postgres>,
    request: &AccessSelection<'_>,
) -> Result<Option<Uuid>, Error> {
    if request.token.len() > 16384 {
        return Ok(None);
    }
    let parts: Vec<_> = request.token.split('.').collect();
    if parts.len() != 3 {
        return Ok(None);
    }
    let parse = |part: &str| {
        B64.decode(part)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    };
    let Some(header) = parse(parts[0]) else {
        return Ok(None);
    };
    let Some(claims) = parse(parts[1]) else {
        return Ok(None);
    };
    if header["alg"] != "ES256" || header["typ"] != "at+jwt" {
        return Ok(None);
    }
    let Some(key) = header["kid"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
        return Ok(None);
    };
    let Some(id) = claims["jti"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
        return Ok(None);
    };
    let row:Option<(Vec<u8>,String)>=sqlx::query_as("SELECT k.public_key,d.issuer FROM customer_oauth_access_tokens t JOIN customer_signing_keys k ON (k.identity_directory_id,k.id)=(t.identity_directory_id,t.signing_key_id) JOIN identity_directories d ON d.id=t.identity_directory_id WHERE t.identity_directory_id=$1 AND t.id=$2 AND t.client_id=$3 AND t.signing_key_id=$4").bind(request.directory.as_uuid()).bind(id).bind(request.client.as_uuid()).bind(key).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let Some((public, issuer)) = row else {
        return Ok(None);
    };
    if claims["iss"] != issuer || claims["client_id"] != request.client.as_uuid().to_string() {
        return Ok(None);
    }
    let Ok(signature) = B64.decode(parts[2]) else {
        return Ok(None);
    };
    if identity_core_adapters::signing::verify_es256(
        &public,
        format!("{}.{}", parts[0], parts[1]).as_bytes(),
        &signature,
    )
    .is_err()
    {
        return Ok(None);
    }
    Ok(Some(id))
}
/// Active persisted token state; no JWT claims are trusted for online authorization.
#[derive(sqlx::FromRow)]
struct TokenRow {
    /// Immutable owning grant.
    grant_id: Uuid,
    /// Optional human principal.
    user_id: Option<Uuid>,
    /// Optional human session.
    session_id: Option<Uuid>,
    /// Security revision captured by the grant.
    security_revision: Option<i64>,
    /// Immutable issuer.
    issuer: String,
    /// Token's narrowed scope identities.
    scope_ids: Vec<Uuid>,
    /// Narrowed intrinsic scopes.
    oidc_scopes: Vec<String>,
    /// Exact expiry.
    expires_at_seconds: i64,
    /// Proof binding.
    dpop_jkt: Option<String>,
}
impl TokenInspection for PgSigningStore {
    async fn introspect(&self, request: InspectToken<'_>) -> Result<Option<ActiveToken>, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authenticate(self, &mut tx, &request, false).await?;
        let result = validate_access(
            &mut tx,
            &AccessSelection {
                directory: request.directory,
                client: request.client,
                token: request.token,
            },
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result.map(|access| access.metadata))
    }

    async fn revoke_token(&self, request: InspectToken<'_>) -> Result<(), Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        authenticate(self, &mut tx, &request, true).await?;
        if let Some(id) = token_id(
            &mut tx,
            &AccessSelection {
                directory: request.directory,
                client: request.client,
                token: request.token,
            },
        )
        .await?
        {
            let changed=sqlx::query("UPDATE customer_oauth_access_tokens SET revoked=true WHERE identity_directory_id=$1 AND id=$2 AND NOT revoked").bind(request.directory.as_uuid()).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
            if changed == 1 {
                sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,action,target_id) VALUES($1,$2,$3,'token.revoked',$4)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(request.client.as_uuid()).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            }
        }
        if request.token.len() <= 256
            && let Some((id, secret)) = request.token.split_once('.')
            && let (Ok(id), Ok(secret)) = (
                Uuid::parse_str(id),
                identity_core_application::session::token::SessionToken::new(secret.into()),
            )
        {
            let row:Option<(Uuid,Vec<u8>)>=sqlx::query_as("SELECT grant_id,verifier FROM customer_oauth_refresh_tokens WHERE identity_directory_id=$1 AND id=$2 AND client_id=$3").bind(request.directory.as_uuid()).bind(id).bind(request.client.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if let Some((grant, bytes)) = row {
                let bytes: [u8; 32] = bytes.try_into().map_err(|_| Error::Unavailable)?;
                let scope = IdentityScope::Application {
                    directory_id: request.directory,
                };
                if self.identities.protector(scope).verify(
                    TokenContext {
                        scope,
                        subject: IdentityId::from_uuid(id),
                        purpose: TokenPurpose::Refresh,
                    },
                    &secret,
                    &TokenVerifier::from_bytes(bytes),
                ) {
                    let changed=sqlx::query("UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND id=$2 AND NOT revoked").bind(request.directory.as_uuid()).bind(grant).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
                    if changed == 1 {
                        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,action,target_id) VALUES($1,$2,$3,'refresh.revoked',$4)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(request.client.as_uuid()).bind(grant).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                    }
                }
            }
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}

/// Untrusted token selectors; signature and persisted ownership are always checked.
pub(crate) struct AccessSelection<'a> {
    /// Trusted route scope.
    pub directory: IdentityDirectoryId,
    /// Untrusted client selector until signature/ownership validation.
    pub client: IdentityId,
    /// Presented signed token.
    pub token: &'a str,
}
/// Current validated access with user-only evidence kept outside introspection DTOs.
pub(crate) struct ValidatedAccess {
    /// Persisted local grant, kept out of public introspection.
    pub grant: Uuid,
    /// Safe online projection.
    pub metadata: ActiveToken,
    /// Present only for human grants.
    pub user: Option<Uuid>,
    /// Original live session.
    pub session: Option<Uuid>,
    /// Current intrinsic scope subset.
    pub oidc_scopes: Vec<String>,
}
/// Shared online authority path for introspection and UserInfo.
pub(crate) async fn validate_access(
    tx: &mut Transaction<'_, Postgres>,
    request: &AccessSelection<'_>,
) -> Result<Option<ValidatedAccess>, Error> {
    let Some(id) = token_id(tx, request).await? else {
        return Ok(None);
    };
    let now = jiff::Timestamp::now().as_second();
    let row:Option<TokenRow>=sqlx::query_as("SELECT g.id AS grant_id,g.user_id,g.session_id,g.security_revision,d.issuer,t.scope_ids,t.oidc_scopes,t.expires_at_seconds,g.dpop_jkt FROM customer_oauth_access_tokens t JOIN customer_oauth_grants g ON (g.identity_directory_id,g.id)=(t.identity_directory_id,t.grant_id) JOIN identity_directories d ON d.id=t.identity_directory_id JOIN customer_clients c ON (c.identity_directory_id,c.id)=(t.identity_directory_id,t.client_id) WHERE c.enabled AND NOT c.retired AND t.oidc_scopes <@ c.oidc_scopes AND t.identity_directory_id=$1 AND t.id=$2 AND NOT t.revoked AND NOT g.revoked AND t.expires_at_seconds>$3 AND g.expires_at_seconds>$3 AND d.status='active'").bind(request.directory.as_uuid()).bind(id).bind(now).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let Some(row) = row else { return Ok(None) };
    if let Some(user) = row.user_id {
        let Some(session) = row.session_id else {
            return Ok(None);
        };
        match crate::session_evidence::validate_client(
            tx,
            request.directory,
            *request.client.as_uuid(),
            session,
        )
        .await
        {
            Ok(()) => {}
            Err(Error::Unavailable) => return Err(Error::Unavailable),
            Err(_) => return Ok(None),
        }

        let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_sessions s JOIN customer_users u ON (u.identity_directory_id,u.id)=(s.identity_directory_id,s.user_id) JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE i.verified AND s.identity_directory_id=$1 AND s.id=$2 AND s.user_id=$3 AND NOT s.revoked AND s.issued_at_seconds<=$4 AND s.expires_at_seconds>$4 AND s.security_revision=u.security_revision AND u.security_revision=$5 AND u.status='active')").bind(request.directory.as_uuid()).bind(row.session_id).bind(user).bind(now).bind(row.security_revision).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        if !valid {
            return Ok(None);
        }
        let authority = crate::authority_store::resolve(
            tx,
            request.directory,
            IdentityId::from_uuid(user),
            request.client,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        if authority
            .authorize_requested(
                &row.scope_ids
                    .iter()
                    .copied()
                    .map(IdentityId::from_uuid)
                    .collect::<Vec<_>>(),
            )
            .is_err()
        {
            return Ok(None);
        }
    }
    match crate::delegation_protocol::validate_grant(tx, request.directory, row.grant_id).await {
        Ok(()) => {}
        Err(Error::Unavailable) => return Err(Error::Unavailable),
        Err(_) => return Ok(None),
    }
    match crate::organization_protocol::validate_grant(tx, request.directory, row.grant_id).await {
        Ok(_) => {}
        Err(Error::Unavailable) => return Err(Error::Unavailable),
        Err(_) => return Ok(None),
    }
    let scopes:Vec<(String,String)>=sqlx::query_as("SELECT gs.qualified_name,gs.audience FROM customer_oauth_grant_scopes gs JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(gs.identity_directory_id,gs.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(gs.identity_directory_id,gs.resource_id) JOIN customer_client_scopes cs ON (cs.identity_directory_id,cs.scope_id)=(gs.identity_directory_id,gs.scope_id) WHERE gs.identity_directory_id=$1 AND gs.grant_id=$2 AND gs.scope_id=ANY($3) AND cs.client_id=$4 AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired AND gs.audience=r.audience AND gs.qualified_name=(r.slug || ':' || s.name) ORDER BY gs.scope_id LIMIT 101").bind(request.directory.as_uuid()).bind(row.grant_id).bind(&row.scope_ids).bind(request.client.as_uuid()).fetch_all(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if scopes.len() != row.scope_ids.len() {
        return Ok(None);
    }
    let mut audiences: Vec<_> = scopes.iter().map(|row| row.1.clone()).collect();
    if !row.oidc_scopes.is_empty() {
        audiences.push(format!("{}/oidc/userinfo", row.issuer));
    }
    match crate::provider_broker::grant_authorization(tx, request.directory, row.grant_id).await {
        Ok(Some(_)) => audiences.push(format!("{}/provider-authorizations", row.issuer)),
        Ok(None) => {}
        Err(Error::Unavailable) => return Err(Error::Unavailable),
        Err(_) => return Ok(None),
    }
    audiences.sort();
    audiences.dedup();
    let mut scope = scopes
        .iter()
        .map(|row| row.0.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    if !row.oidc_scopes.is_empty() {
        if !scope.is_empty() {
            scope.push(' ');
        }
        scope.push_str(&row.oidc_scopes.join(" "));
    }
    Ok(Some(ValidatedAccess {
        grant: row.grant_id,
        user: row.user_id,
        session: row.session_id,
        oidc_scopes: row.oidc_scopes,
        metadata: ActiveToken {
            client: request.client,
            subject: row.user_id.unwrap_or(*request.client.as_uuid()).to_string(),
            issuer: row.issuer,
            audiences,
            scope,
            expires_at: row.expires_at_seconds,
            proof_thumbprint: row.dpop_jkt,
        },
    }))
}
