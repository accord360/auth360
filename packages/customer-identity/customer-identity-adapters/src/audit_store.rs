//! Exact-directory audit query over separate principal planes.
use crate::{directory_store::authorize_directory, identity_store::PgIdentityStore};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    audit::{AuditEvent, AuditReader},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use uuid::Uuid;
/// Safe common event fields, no protocol request or payload columns.
#[derive(sqlx::FromRow)]
struct Row {
    /// Event identity.
    id: Uuid,
    /// Static source plane.
    plane: String,
    /// Optional authenticated actor.
    actor: Option<Uuid>,
    /// Server-selected action.
    action: String,
    /// Non-secret resource.
    target_id: Uuid,
    /// Unix event time.
    occurred_at_seconds: i64,
}
impl AuditReader for PgIdentityStore {
    async fn audit_events(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<AuditEvent>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "audit.read").await?;
        let rows:Vec<Row>=sqlx::query_as("SELECT id,plane,actor,action,target_id,floor(extract(epoch FROM occurred_at))::bigint AS occurred_at_seconds FROM (SELECT id,'administrator' AS plane,administrator_id AS actor,action,target_id,occurred_at FROM customer_administration_audit WHERE identity_directory_id=$1 UNION ALL SELECT id,'customer',user_id,action,target_id,occurred_at FROM customer_identity_audit WHERE identity_directory_id=$1 UNION ALL SELECT id,'protocol',user_id,action,target_id,created_at FROM customer_protocol_audit WHERE identity_directory_id=$1 UNION ALL SELECT id,'federation',user_id,action,target_id,occurred_at FROM customer_federation_audit WHERE identity_directory_id=$1) events WHERE ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT $3").bind(directory.as_uuid()).bind(after.map(|v|*v.as_uuid())).bind(limit as i64).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let values = rows
            .into_iter()
            .map(|r| {
                Ok(AuditEvent {
                    id: IdentityId::from_uuid(r.id),
                    plane: match r.plane.as_str() {
                        "administrator" => "administrator",
                        "customer" => "customer",
                        "protocol" => "protocol",
                        "federation" => "federation",
                        _ => return Err(Error::Unavailable),
                    },
                    actor: r.actor.map(IdentityId::from_uuid),
                    action: r.action,
                    target: IdentityId::from_uuid(r.target_id),
                    occurred_at_seconds: r.occurred_at_seconds,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(values)
    }
}
