//! RP logout validates a signed client/session hint before mutation or redirect.
use crate::signing_store::PgSigningStore;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use customer_identity_application::protocol::{
    LogoutRequest, ProtocolError as Error, RelyingPartyLogout,
};
use uuid::Uuid;
impl RelyingPartyLogout for PgSigningStore {
    async fn logout(&self, request: LogoutRequest<'_>) -> Result<Option<String>, Error> {
        if request.id_token_hint.len() > 16384 || request.state.is_some_and(|s| s.len() > 2048) {
            return Err(Error::InvalidRequest);
        }
        let parts: Vec<_> = request.id_token_hint.split('.').collect();
        if parts.len() != 3 {
            return Err(Error::InvalidRequest);
        }
        let parse = |part: &str| -> Result<serde_json::Value, Error> {
            serde_json::from_slice(&B64.decode(part).map_err(|_| Error::InvalidRequest)?)
                .map_err(|_| Error::InvalidRequest)
        };
        let header = parse(parts[0])?;
        let claims = parse(parts[1])?;
        if header["alg"] != "ES256" || header["typ"] != "JWT" {
            return Err(Error::InvalidRequest);
        }
        let id = |value: &serde_json::Value| {
            value
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(Error::InvalidRequest)
        };
        let key = id(&header["kid"])?;
        let client = id(&claims["aud"])?;
        let user = id(&claims["sub"])?;
        let session = id(&claims["sid"])?;
        let now = jiff::Timestamp::now().as_second();
        let expiry = claims["exp"].as_i64().ok_or(Error::InvalidRequest)?;
        let issued = claims["iat"].as_i64().ok_or(Error::InvalidRequest)?;
        if expiry <= now
            || issued > now + 60
            || expiry <= issued
            || expiry.saturating_sub(issued) > 900
        {
            return Err(Error::InvalidRequest);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let key:Option<(Vec<u8>,String)>=sqlx::query_as("SELECT k.public_key,d.issuer FROM customer_signing_keys k JOIN identity_directories d ON d.id=k.identity_directory_id WHERE k.identity_directory_id=$1 AND k.id=$2").bind(request.directory.as_uuid()).bind(key).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (public, issuer) = key.ok_or(Error::InvalidRequest)?;
        if claims["iss"] != issuer {
            return Err(Error::InvalidRequest);
        }
        identity_core_adapters::signing::verify_es256(
            &public,
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &B64.decode(parts[2]).map_err(|_| Error::InvalidRequest)?,
        )
        .map_err(|_| Error::InvalidRequest)?;
        let destinations:Vec<String>=sqlx::query_scalar("SELECT post_logout_redirect_uris FROM customer_clients WHERE identity_directory_id=$1 AND id=$2 AND NOT retired").bind(request.directory.as_uuid()).bind(client).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidRequest)?;
        let destination = if let Some(uri) = request.post_logout_redirect_uri {
            if !destinations.iter().any(|registered| registered == uri) {
                return Err(Error::InvalidRequest);
            }
            let mut uri = url::Url::parse(uri).map_err(|_| Error::InvalidRequest)?;
            if let Some(state) = request.state {
                uri.query_pairs_mut().append_pair("state", state);
            }
            Some(uri.to_string())
        } else {
            None
        };
        let bound:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_oauth_grants WHERE identity_directory_id=$1 AND client_id=$2 AND user_id=$3 AND session_id=$4)").bind(request.directory.as_uuid()).bind(client).bind(user).bind(session).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if !bound {
            return Err(Error::InvalidRequest);
        }
        let changed=sqlx::query("UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND NOT revoked").bind(request.directory.as_uuid()).bind(session).bind(user).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
        if changed == 1 {
            sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'session.rp_logout',$5)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(client).bind(user).bind(session).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(destination)
    }
}
