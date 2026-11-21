//! OIDC UserInfo shares the same current authority checks as introspection.
use crate::{
    protocol_store::consume_proof,
    signing_store::PgSigningStore,
    token_inspection::{AccessSelection, validate_access},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use customer_identity_application::protocol::{
    ProtocolError as Error, UserInfoClaims, UserInfoReader, UserInfoRequest,
};
use identity_core_domain::identity::IdentityId;
use uuid::Uuid;
impl UserInfoReader for PgSigningStore {
    async fn user_info(&self, request: UserInfoRequest<'_>) -> Result<UserInfoClaims, Error> {
        if request.access_token.len() > 16384 {
            return Err(Error::InvalidGrant);
        }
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
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or(Error::InvalidGrant)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let access = validate_access(
            &mut tx,
            &AccessSelection {
                directory: request.directory,
                client: IdentityId::from_uuid(client),
                token: request.access_token,
            },
        )
        .await?
        .ok_or(Error::InvalidGrant)?;
        let user = access.user.ok_or(Error::InvalidGrant)?;
        if access.session.is_none() || !access.oidc_scopes.iter().any(|s| s == "openid") {
            return Err(Error::InvalidGrant);
        }
        match access.metadata.proof_thumbprint.as_deref() {
            Some(expected) => {
                if !request.proof_scheme {
                    return Err(Error::InvalidProof);
                }
                let proof = crate::dpop::verify(
                    request.dpop.ok_or(Error::InvalidProof)?,
                    "GET",
                    &format!("{}/oidc/userinfo", access.metadata.issuer),
                    Some(request.access_token),
                    jiff::Timestamp::now().as_second(),
                )?;
                if proof.thumbprint != expected {
                    return Err(Error::InvalidProof);
                }
                consume_proof(&mut tx, *request.directory.as_uuid(), &proof).await?;
            }
            None => {
                if request.proof_scheme || request.dpop.is_some() {
                    return Err(Error::InvalidProof);
                }
            }
        }
        let (name,email):(String,String)=sqlx::query_as("SELECT u.display_name,i.normalized_identifier FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE u.identity_directory_id=$1 AND u.id=$2 AND i.verified").bind(request.directory.as_uuid()).bind(user).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidGrant)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(UserInfoClaims {
            subject: IdentityId::from_uuid(user),
            name: access
                .oidc_scopes
                .iter()
                .any(|s| s == "profile")
                .then_some(name),
            email: access
                .oidc_scopes
                .iter()
                .any(|s| s == "email")
                .then_some(email),
        })
    }
}
