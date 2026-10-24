//! One current-evidence check for customer sessions across HTTP and protocol entry points.
use identity_core_application::ports::error::DependencyError;
use identity_core_domain::{identity::IdentityDirectoryId, session::AuthenticationEvidence};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Compact nullable database evidence projection plus current validity.
type EvidenceRow = (
    Option<Uuid>,
    Option<Uuid>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    bool,
);
/// Stored authentication method and whether its exact evidence is still permitted.
pub(crate) async fn evidence(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    session: Uuid,
) -> Result<(AuthenticationEvidence, bool), DependencyError> {
    let row:EvidenceRow=sqlx::query_as("SELECT s.external_provider_id,s.external_link_id,s.provider_revision,s.link_revision,s.policy_revision,CASE WHEN s.external_provider_id IS NULL THEN true ELSE (p.enabled AND NOT p.retired AND l.active AND p.revision=s.provider_revision AND l.revision=s.link_revision AND d.revision=s.policy_revision AND l.issuer=p.issuer) IS TRUE END FROM customer_user_sessions s JOIN identity_directories d ON d.id=s.identity_directory_id LEFT JOIN customer_identity_providers p ON (p.identity_directory_id,p.id)=(s.identity_directory_id,s.external_provider_id) LEFT JOIN customer_external_links l ON (l.identity_directory_id,l.id,l.user_id,l.provider_id)=(s.identity_directory_id,s.external_link_id,s.user_id,s.external_provider_id) WHERE s.identity_directory_id=$1 AND s.id=$2").bind(directory.as_uuid()).bind(session).fetch_optional(&mut **tx).await.map_err(|_|DependencyError::Unavailable)?.ok_or(DependencyError::InvalidData)?;
    let evidence = match (row.0, row.1, row.2, row.3, row.4) {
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
    Ok((evidence, row.5))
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
