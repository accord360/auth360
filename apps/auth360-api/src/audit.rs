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
}

pub struct AuditEvent<'a> {
    pub realm_id: &'a str,
    pub event_type: &'a str,
    pub object_type: &'a str,
    pub object_id: &'a str,
    pub metadata: AuditMetadata,
}

pub async fn append(
    transaction: &mut Transaction<'_, Postgres>,
    event: AuditEvent<'_>,
) -> Result<(), KernelError> {
    let metadata = serde_json::to_value(event.metadata).map_err(|_| KernelError::Internal)?;
    sqlx::query(
        "INSERT INTO audit_events
         (id, realm_id, event_type, object_type, object_id, outcome, metadata)
         VALUES ($1, $2, $3, $4, $5, 'success', $6)",
    )
    .bind(new_id("aev"))
    .bind(event.realm_id)
    .bind(event.event_type)
    .bind(event.object_type)
    .bind(event.object_id)
    .bind(metadata)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}
