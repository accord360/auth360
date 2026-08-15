use serde::Serialize;
use sqlx::{Postgres, Transaction};

use crate::{domain::new_id, error::KernelError};

#[derive(Debug, Default, Serialize)]
pub struct AuditMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_codes: Option<Vec<String>>,
}

pub struct AuditEvent<'a> {
    pub realm_id: &'a str,
    pub event_type: &'a str,
    pub object_type: &'a str,
    pub object_id: &'a str,
    pub metadata: AuditMetadata,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AuditActor<'a> {
    pub operator_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub client_id: Option<&'a str>,
    pub correlation_id: Option<&'a str>,
    pub account_id: Option<&'a str>,
    pub workspace_user_id: Option<&'a str>,
    pub realm_subject_id: Option<&'a str>,
}

#[cfg(test)]
pub async fn append(
    transaction: &mut Transaction<'_, Postgres>,
    event: AuditEvent<'_>,
) -> Result<(), KernelError> {
    append_with_actor(transaction, event, AuditActor::default()).await
}

pub async fn append_with_actor(
    transaction: &mut Transaction<'_, Postgres>,
    event: AuditEvent<'_>,
    actor: AuditActor<'_>,
) -> Result<(), KernelError> {
    append_with_outcome(transaction, event, actor, "success").await
}

pub async fn append_with_outcome(
    transaction: &mut Transaction<'_, Postgres>,
    event: AuditEvent<'_>,
    actor: AuditActor<'_>,
    outcome: &'static str,
) -> Result<(), KernelError> {
    if !matches!(outcome, "success" | "failure" | "deny") {
        return Err(KernelError::Internal);
    }
    let metadata = serde_json::to_value(event.metadata).map_err(|_| KernelError::Internal)?;
    sqlx::query(
        "INSERT INTO audit_events
         (id, realm_id, event_type, object_type, object_id, outcome, metadata,
          actor_operator_id, actor_session_id, actor_client_id, correlation_id,
          workspace_id, actor_account_id, actor_workspace_user_id, actor_realm_subject_id)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                realm.workspace_id, $12, $13, $14
         FROM realms realm WHERE realm.id=$2",
    )
    .bind(new_id("aev"))
    .bind(event.realm_id)
    .bind(event.event_type)
    .bind(event.object_type)
    .bind(event.object_id)
    .bind(outcome)
    .bind(metadata)
    .bind(actor.operator_id)
    .bind(actor.session_id)
    .bind(actor.client_id)
    .bind(actor.correlation_id)
    .bind(actor.account_id)
    .bind(actor.workspace_user_id)
    .bind(actor.realm_subject_id)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}
