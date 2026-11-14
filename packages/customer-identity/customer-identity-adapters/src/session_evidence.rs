//! One current-evidence check for customer sessions across HTTP and protocol entry points.
use identity_core_application::ports::error::DependencyError;
use identity_core_domain::{identity::IdentityDirectoryId, session::AuthenticationEvidence};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Current persisted method and its transaction-local eligibility decision.
#[derive(sqlx::FromRow)]
struct EvidenceRow {
    /// External provider, absent for password/passkey sessions.
    external_provider_id: Option<Uuid>,
    /// External subject ownership link.
    external_link_id: Option<Uuid>,
    /// Accepted provider generation.
    provider_revision: Option<i64>,
    /// Accepted ownership-link generation.
    link_revision: Option<i64>,
    /// Accepted external policy generation.
    policy_revision: Option<i64>,
    /// Scoped credential reference, absent for other methods.
    passkey_credential_id: Option<Uuid>,
    /// Accepted passkey generation.
    passkey_revision: Option<i64>,
    /// Accepted passkey policy generation.
    passkey_policy_revision: Option<i64>,
    /// Current method status and policy, never a cached client assertion.
    valid: bool,
}
/// Stored authentication method and whether its exact evidence is still permitted.
pub(crate) async fn evidence(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    session: Uuid,
) -> Result<(AuthenticationEvidence, bool), DependencyError> {
    let row:EvidenceRow=sqlx::query_as("SELECT s.external_provider_id,s.external_link_id,s.provider_revision,s.link_revision,s.policy_revision,s.passkey_credential_id,s.passkey_revision,s.passkey_policy_revision,CASE WHEN s.passkey_credential_id IS NOT NULL THEN (k.status='active' AND k.revision=s.passkey_revision AND d.passkeys_allowed AND d.revision=s.passkey_policy_revision) IS TRUE WHEN s.external_provider_id IS NULL THEN (d.passwords_allowed AND NOT d.passkey_required AND NOT u.passkey_reauthentication_required) ELSE (NOT d.passkey_required AND NOT u.passkey_reauthentication_required AND p.enabled AND NOT p.retired AND l.active AND p.revision=s.provider_revision AND l.revision=s.link_revision AND d.revision=s.policy_revision AND l.issuer=p.issuer) IS TRUE END AS valid FROM customer_user_sessions s JOIN customer_users u ON (u.identity_directory_id,u.id)=(s.identity_directory_id,s.user_id) JOIN identity_directories d ON d.id=s.identity_directory_id LEFT JOIN customer_identity_providers p ON (p.identity_directory_id,p.id)=(s.identity_directory_id,s.external_provider_id) LEFT JOIN customer_external_links l ON (l.identity_directory_id,l.id,l.user_id,l.provider_id)=(s.identity_directory_id,s.external_link_id,s.user_id,s.external_provider_id) LEFT JOIN customer_passkeys k ON (k.identity_directory_id,k.id,k.user_id)=(s.identity_directory_id,s.passkey_credential_id,s.user_id) WHERE s.identity_directory_id=$1 AND s.id=$2").bind(directory.as_uuid()).bind(session).fetch_optional(&mut **tx).await.map_err(|_|DependencyError::Unavailable)?.ok_or(DependencyError::InvalidData)?;
    if let (Some(credential_id), Some(credential_revision), Some(policy_revision)) = (
        row.passkey_credential_id,
        row.passkey_revision,
        row.passkey_policy_revision,
    ) {
        if credential_revision <= 0 || policy_revision <= 0 || row.external_provider_id.is_some() {
            return Err(DependencyError::InvalidData);
        }
        return Ok((
            AuthenticationEvidence::Passkey {
                credential_id,
                credential_revision: credential_revision as u64,
                policy_revision: policy_revision as u64,
            },
            row.valid,
        ));
    }
    if row.passkey_credential_id.is_some()
        || row.passkey_revision.is_some()
        || row.passkey_policy_revision.is_some()
    {
        return Err(DependencyError::InvalidData);
    }
    let evidence = match (
        row.external_provider_id,
        row.external_link_id,
        row.provider_revision,
        row.link_revision,
        row.policy_revision,
    ) {
        (None, None, None, None, None) => AuthenticationEvidence::Password,
        (
            Some(provider_id),
            Some(link_id),
            Some(provider_revision),
            Some(link_revision),
            Some(policy_revision),
        ) => AuthenticationEvidence::External {
            provider_id,
            link_id,
            provider_revision: provider_revision as u64,
            link_revision: link_revision as u64,
            policy_revision: policy_revision as u64,
        },
        _ => return Err(DependencyError::InvalidData),
    };
    Ok((evidence, row.valid))
}
/// Protocol callers receive a sanitized invalid-grant decision for revoked method evidence.
pub(crate) async fn validate(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    session: Uuid,
) -> Result<(), customer_identity_application::protocol::ProtocolError> {
    let (_, valid) = evidence(tx, directory, session)
        .await
        .map_err(|_| customer_identity_application::protocol::ProtocolError::Unavailable)?;
    if valid {
        Ok(())
    } else {
        Err(customer_identity_application::protocol::ProtocolError::InvalidGrant)
    }
}

/// Applies the current application-specific method requirement at every online
/// human OAuth boundary; grants never widen a password/external session's evidence.
pub(crate) async fn validate_client(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    client: Uuid,
    session: Uuid,
) -> Result<(), customer_identity_application::protocol::ProtocolError> {
    use customer_identity_application::protocol::ProtocolError as Error;
    validate(tx, directory, session).await?;
    let required: bool = sqlx::query_scalar(
        "SELECT passkey_required FROM customer_clients WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(directory.as_uuid())
    .bind(client)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unavailable)?
    .ok_or(Error::InvalidGrant)?;
    if required {
        let (evidence, valid) = evidence(tx, directory, session)
            .await
            .map_err(|_| Error::Unavailable)?;
        if !valid || !matches!(evidence, AuthenticationEvidence::Passkey { .. }) {
            return Err(Error::InvalidGrant);
        }
    }
    Ok(())
}
