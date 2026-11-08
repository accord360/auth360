//! Shared user-token construction, called only after transaction-local grant validation.
use crate::{
    protocol_store::{sign_claims, sign_token},
    signing_store::PgSigningStore,
};
use customer_identity_application::protocol::{IssuedToken, ProtocolError as Error};
use identity_core_application::ports::opaque_token::{
    OpaqueTokenProtector, TokenContext, TokenPurpose,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Current validated user grant inputs; this value itself grants no authority.
pub(crate) struct UserTokenInput<'a> {
    /// Trusted directory boundary.
    pub directory: IdentityDirectoryId,
    /// Registered client.
    pub client: IdentityId,
    /// Immutable persisted grant.
    pub grant: Uuid,
    /// Validated user.
    pub user: Uuid,
    /// Validated current session.
    pub session: Uuid,
    /// Exact issuer.
    pub issuer: &'a str,
    /// Current bounded scope subset.
    pub ceilings: &'a [(Uuid, Uuid, String, String)],
    /// Current intrinsic scope subset.
    pub oidc_scopes: &'a [String],
    /// Original RP nonce, if any.
    pub nonce: Option<&'a str>,
    /// Authenticated session creation time.
    pub auth_time: i64,
    /// Current profile name, emitted only under profile scope.
    pub name: &'a str,
    /// Current verified identifier, emitted only under email scope.
    pub email: &'a str,
    /// Immutable grant/session expiry ceiling.
    pub grant_expires: i64,
    /// Original proof binding, if any.
    pub thumbprint: Option<&'a str>,
    /// Whether current client policy permits rotating refresh issuance.
    pub refresh: bool,
}
/// Constructs signed tokens and persisted descendants without committing the caller's transaction.
pub(crate) async fn issue(
    store: &PgSigningStore,
    tx: &mut Transaction<'_, Postgres>,
    input: UserTokenInput<'_>,
) -> Result<IssuedToken, Error> {
    let now = jiff::Timestamp::now().as_second();
    let grant_expires = input.grant_expires;
    if grant_expires <= now {
        return Err(Error::InvalidGrant);
    }
    let expires = (now + 900).min(grant_expires);
    let issuer = input.issuer;
    let grant = input.grant;
    let thumbprint = input.thumbprint;
    let organization =
        crate::organization_protocol::validate_grant(tx, input.directory, grant).await?;
    let token = Uuid::new_v4();
    let scope = IdentityScope::Application {
        directory_id: input.directory,
    };
    let protector = store.identities.protector(scope);
    let mut audiences: Vec<_> = input.ceilings.iter().map(|c| c.2.clone()).collect();
    if !input.oidc_scopes.is_empty() {
        audiences.push(format!("{issuer}/oidc/userinfo"));
    }
    let provider_authorization =
        crate::provider_broker::grant_authorization(tx, input.directory, grant).await?;
    if provider_authorization.is_some() {
        audiences.push(format!("{issuer}/provider-authorizations"));
    }
    audiences.sort();
    audiences.dedup();
    let mut scopes: Vec<_> = input.ceilings.iter().map(|c| c.3.clone()).collect();
    scopes.extend(input.oidc_scopes.iter().cloned());
    let scope_text = scopes.join(" ");
    let mut claims = serde_json::json!({"iss":issuer,"sub":input.user,"client_id":input.client.as_uuid(),"aud":audiences,"iat":now,"exp":expires,"jti":token,"scope":scope_text,"sid":input.session});
    if let Some(org) = organization {
        claims["organization_id"] = serde_json::json!(org);
    }
    if let Some(jkt) = thumbprint {
        claims["cnf"] = serde_json::json!({"jkt":jkt});
    }
    let (key, access_token) = sign_claims(store, tx, input.directory, &claims, expires).await?;
    let id_token = if input.oidc_scopes.iter().any(|s| s == "openid") {
        let mut claims = serde_json::json!({"iss":issuer,"sub":input.user,"aud":input.client.as_uuid(),"iat":now,"exp":expires,"auth_time":input.auth_time,"sid":input.session});
        if let Some(org) = organization {
            claims["organization_id"] = serde_json::json!(org);
        }
        if let Some(nonce) = input.nonce {
            claims["nonce"] = nonce.to_owned().into();
        }
        if input.oidc_scopes.iter().any(|s| s == "profile") {
            claims["name"] = input.name.to_owned().into();
        }
        if input.oidc_scopes.iter().any(|s| s == "email") {
            claims["email"] = input.email.to_owned().into();
            claims["email_verified"] = true.into();
        }
        Some(
            sign_token(store, tx, input.directory, &claims, expires, "JWT")
                .await?
                .1,
        )
    } else {
        None
    };
    let scope_ids: Vec<_> = input.ceilings.iter().map(|c| c.0).collect();
    sqlx::query("INSERT INTO customer_oauth_access_tokens(identity_directory_id,id,grant_id,client_id,signing_key_id,scope_ids,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8)").bind(input.directory.as_uuid()).bind(token).bind(grant).bind(input.client.as_uuid()).bind(key).bind(&scope_ids).bind(input.oidc_scopes).bind(expires).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let refresh_token = if input.refresh {
        let id = IdentityId::from_uuid(Uuid::new_v4());
        let secret = protector.generate().map_err(|_| Error::Unavailable)?;
        let verifier = protector.derive(
            TokenContext {
                scope,
                subject: id,
                purpose: TokenPurpose::Refresh,
            },
            &secret,
        );
        sqlx::query("INSERT INTO customer_oauth_refresh_tokens(identity_directory_id,id,grant_id,client_id,verifier,scope_ids,oidc_scopes,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8)").bind(input.directory.as_uuid()).bind(id.as_uuid()).bind(grant).bind(input.client.as_uuid()).bind(verifier.expose_bytes().as_slice()).bind(&scope_ids).bind(input.oidc_scopes).bind(grant_expires).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        Some(format!("{}.{}", id.as_uuid(), secret.expose_secret()))
    } else {
        None
    };

    Ok(IssuedToken {
        provider_authorization_id: provider_authorization.map(IdentityId::from_uuid),
        access_token,
        id_token,
        refresh_token,
        proof_bound: thumbprint.is_some(),
        expires_in: (expires - now) as u32,
        scope: scope_text,
    })
}
