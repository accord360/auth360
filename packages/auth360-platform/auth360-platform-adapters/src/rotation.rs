//! Offline, atomic envelope rewrapping with an operator-provided key ring.
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    opaque_token::{TokenContext, TokenPurpose},
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use sqlx::PgPool;
use uuid::Uuid;

/// Rewrap every nonempty envelope with the ring's primary key. Stop all writers
/// before invoking this operation. Table locks additionally prevent concurrent
/// writes during the transaction; any invalid envelope rolls back the whole run.
/// Returns only the count, never plaintext or ciphertext.
pub async fn rewrap(
    pool: &PgPool,
    installation: Uuid,
    envelope: &impl SecretEnvelope,
) -> Result<u64, &'static str> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "rotation database unavailable")?;
    sqlx::query("LOCK TABLE platform_login_transactions,platform_sessions,platform_deployment_secrets,platform_notification_outbox IN EXCLUSIVE MODE")
        .execute(&mut *tx).await.map_err(|_| "rotation lock unavailable")?;
    let actual: Uuid = sqlx::query_scalar("SELECT installation_id FROM platform_installation")
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| "installation unavailable")?;
    if actual != installation {
        return Err("installation mismatch");
    }
    let mut count = 0;
    for (table, id, subject, column, purpose) in [
        (
            "platform_login_transactions",
            "id",
            "$1::uuid",
            "protected_payload",
            TokenPurpose::ExternalState,
        ),
        (
            "platform_sessions",
            "id",
            "$1::uuid",
            "protected_tokens",
            TokenPurpose::ProviderSecret,
        ),
        (
            "platform_deployment_secrets",
            "deployment_id",
            "workspace_id",
            "protected_config",
            TokenPurpose::ProviderSecret,
        ),
        (
            "platform_deployment_secrets",
            "deployment_id",
            "workspace_id",
            "protected_handoff",
            TokenPurpose::ClientSecret,
        ),
        (
            "platform_notification_outbox",
            "id",
            "workspace_id",
            "protected_payload",
            TokenPurpose::Invitation,
        ),
    ] {
        let mut after = Uuid::nil();
        loop {
            // Identifiers are fixed constants above, never operator/request input.
            let query = format!(
                "SELECT {id},{subject},{column} FROM {table} WHERE {id}>$2 AND octet_length({column})>0 AND $1::uuid IS NOT NULL ORDER BY {id} LIMIT 100"
            );
            let rows: Vec<(Uuid, Uuid, Vec<u8>)> = sqlx::query_as(&query)
                .bind(installation)
                .bind(after)
                .fetch_all(&mut *tx)
                .await
                .map_err(|_| "rotation read failed")?;
            if rows.is_empty() {
                break;
            }
            for (record, subject, protected) in rows {
                let context = EnvelopeContext {
                    token: TokenContext {
                        scope: IdentityScope::Management,
                        subject: IdentityId::from_uuid(subject),
                        purpose,
                    },
                    record: IdentityId::from_uuid(record),
                };
                let plain = envelope
                    .open(context, &protected)
                    .await
                    .map_err(|_| "rotation decryption failed")?;
                let replacement = envelope
                    .seal(context, &plain)
                    .await
                    .map_err(|_| "rotation encryption failed")?;
                sqlx::query(&format!("UPDATE {table} SET {column}=$2 WHERE {id}=$1"))
                    .bind(record)
                    .bind(replacement)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| "rotation write failed")?;
                after = record;
                count += 1;
            }
        }
    }
    tx.commit().await.map_err(|_| "rotation commit failed")?;
    Ok(count)
}
