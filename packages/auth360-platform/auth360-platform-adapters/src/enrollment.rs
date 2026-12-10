//! Atomic enrollment after trusted OIDC validation. Email is never an identity key.
use crate::postgres::Unavailable;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Principal and its unique personal workspace.
#[derive(Debug, Eq, PartialEq)]
pub struct Enrollment {
    /// Stable local human principal.
    pub principal_id: Uuid,
    /// Personal workspace owned by that principal.
    pub workspace_id: Uuid,
}

/// Called only with issuer/subject from a validated human OIDC exchange, never
/// directly from an HTTP request body. Session creation will join this transaction
/// when the authentication adapter is wired.
pub async fn enroll_validated_human(
    pool: &PgPool,
    issuer: &str,
    subject: &str,
) -> Result<Enrollment, Unavailable> {
    let mut tx = pool.begin().await.map_err(|_| Unavailable)?;
    let enrollment = enroll_in_transaction(&mut tx, issuer, subject).await?;
    tx.commit().await.map_err(|_| Unavailable)?;
    Ok(enrollment)
}

/// Shared transaction seam for atomic session issuance after OIDC validation.
pub(crate) async fn enroll_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    issuer: &str,
    subject: &str,
) -> Result<Enrollment, Unavailable> {
    if issuer.is_empty() || subject.is_empty() || issuer.len() > 2048 || subject.len() > 255 {
        return Err(Unavailable);
    }

    // The conflict update serializes concurrent first login on the unique
    // issuer/subject pair without merging identities by email or display name.
    let (principal_id, enabled): (Uuid, bool) = sqlx::query_as(
        "INSERT INTO platform_principals(id, issuer, subject) VALUES ($1,$2,$3) ON CONFLICT (issuer,subject) DO UPDATE SET subject=EXCLUDED.subject RETURNING id, enabled"
    ).bind(Uuid::new_v4()).bind(issuer).bind(subject).fetch_one(&mut **tx).await.map_err(|_| Unavailable)?;
    if !enabled {
        return Err(Unavailable);
    }
    sqlx::query(
        "INSERT INTO platform_entitlement_accounts(principal_id) VALUES($1) ON CONFLICT DO NOTHING",
    )
    .bind(principal_id)
    .execute(&mut **tx)
    .await
    .map_err(|_| Unavailable)?;
    let existing: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM platform_workspaces WHERE personal_principal_id=$1")
            .bind(principal_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Unavailable)?;
    let workspace_id = if let Some(id) = existing {
        id
    } else {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO platform_workspaces(id,kind,personal_principal_id,name,sponsor_id) VALUES ($1,'personal',$2,'Personal workspace',$2)")
            .bind(id).bind(principal_id).execute(&mut **tx).await.map_err(|_| Unavailable)?;
        sqlx::query("INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'owner')")
            .bind(id).bind(principal_id).execute(&mut **tx).await.map_err(|_| Unavailable)?;
        sqlx::query("INSERT INTO platform_audit(id,workspace_id,actor_id,action,resource_id) VALUES($1,$2,$3,'workspace.created',$2)")
            .bind(Uuid::new_v4()).bind(id).bind(principal_id).execute(&mut **tx).await.map_err(|_| Unavailable)?;
        id
    };
    Ok(Enrollment {
        principal_id,
        workspace_id,
    })
}
