//! Durable leases and fenced progress for the trusted local provisioner.
use crate::deployments::{Error, authorize};
use auth360_platform_domain::Action;
use sqlx::PgPool;
use uuid::Uuid;

/// A current lease; its fence is checked on every persisted completion.
#[derive(sqlx::FromRow)]
pub struct Lease {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub deployment_id: Uuid,
    pub actor_id: Uuid,
    pub command: String,
    pub fence: i64,
    pub attempts: i32,
}
/// Claim at most two jobs globally, rechecking current initiator authority.
pub async fn claim(pool: &PgPool, worker: Uuid) -> Result<Option<Lease>, Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    sqlx::query("SELECT pg_advisory_xact_lock(36032001)")
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform_jobs WHERE status='leased' AND lease_until>now()",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if active >= 2 {
        return Ok(None);
    }
    let row:Option<Lease>=sqlx::query_as("SELECT id,workspace_id,deployment_id,actor_id,command,fence,attempts FROM platform_jobs WHERE (status='queued' OR (status='leased' AND lease_until<now())) AND available_at<=now() ORDER BY available_at,id LIMIT 1").fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let Some(mut lease) = row else {
        return Ok(None);
    };
    let admitted: bool =
        sqlx::query_scalar("SELECT external_started_at IS NOT NULL FROM platform_jobs WHERE id=$1")
            .bind(lease.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    let authorized = if admitted {
        Ok(auth360_platform_domain::Role::Owner)
    } else {
        authorize(
            &mut tx,
            lease.workspace_id,
            lease.actor_id,
            if lease.command == "retire" {
                Action::RetireDeployment
            } else {
                Action::OperateDeployment
            },
        )
        .await
    };
    let valid: Option<Uuid> = sqlx::query_scalar("SELECT id FROM platform_jobs WHERE id=$1 AND (status='queued' OR (status='leased' AND lease_until<now())) AND available_at<=now() FOR UPDATE SKIP LOCKED")
        .bind(lease.id).fetch_optional(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    if valid.is_none() {
        return Ok(None);
    }
    if matches!(authorized, Err(Error::Unavailable)) {
        return Err(Error::Unavailable);
    }
    if authorized.is_err() || lease.attempts >= 5 {
        sqlx::query("UPDATE platform_jobs SET status='failed',lease_owner=NULL,lease_until=NULL,updated_at=now() WHERE id=$1").bind(lease.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE platform_deployments SET status='failed',stage='failed',safe_error=$3,revision=revision+1,updated_at=now() WHERE workspace_id=$1 AND id=$2").bind(lease.workspace_id).bind(lease.deployment_id).bind(if authorized.is_err(){"authorization_revoked"}else{"retry_exhausted"}).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO platform_audit(id,workspace_id,actor_id,action,resource_id) VALUES($1,$2,$3,'deployment.job_denied',$4)").bind(Uuid::new_v4()).bind(lease.workspace_id).bind(lease.actor_id).bind(lease.deployment_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        return Ok(None);
    }
    lease.fence += 1;
    lease.attempts += 1;
    sqlx::query("UPDATE platform_jobs SET status='leased',lease_owner=$2,lease_until=now()+interval '120 seconds',fence=$3,attempts=$4,updated_at=now() WHERE id=$1").bind(lease.id).bind(worker).bind(lease.fence).bind(lease.attempts).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("UPDATE platform_deployments SET status=CASE WHEN status='requested' THEN 'provisioning' ELSE status END,stage='preparing',updated_at=now() WHERE workspace_id=$1 AND id=$2").bind(lease.workspace_id).bind(lease.deployment_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(Some(lease))
}
/// Renew before each bounded external stage. Expired workers cannot renew.
pub async fn renew(pool: &PgPool, lease: &Lease) -> Result<(), Error> {
    let changed=sqlx::query("UPDATE platform_jobs SET lease_until=now()+interval '120 seconds',updated_at=now() WHERE id=$1 AND fence=$2 AND status='leased' AND lease_until>now()").bind(lease.id).bind(lease.fence).execute(pool).await.map_err(|_|Error::Unavailable)?.rows_affected();
    if changed == 1 {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}
/// Commit observed completion or bounded retry with audit, only under this lease.
pub async fn finish(pool: &PgPool, lease: &Lease, succeeded: bool) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    let valid:Option<Uuid>=sqlx::query_scalar("SELECT id FROM platform_jobs WHERE id=$1 AND fence=$2 AND status='leased' AND lease_until>now() FOR UPDATE").bind(lease.id).bind(lease.fence).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    if valid.is_none() {
        return Err(Error::Conflict);
    }
    let retry = !succeeded && lease.attempts < 5;
    let job_status = if succeeded {
        "succeeded"
    } else if retry {
        "queued"
    } else {
        "failed"
    };
    let status = if succeeded {
        match lease.command.as_str() {
            "stop" => "stopped",
            "retire" => "retired",
            _ => "ready",
        }
    } else if retry {
        "provisioning"
    } else {
        "failed"
    };
    sqlx::query("UPDATE platform_jobs SET status=$3,lease_owner=NULL,lease_until=NULL,available_at=now()+interval '5 seconds',updated_at=now() WHERE id=$1 AND fence=$2").bind(lease.id).bind(lease.fence).bind(job_status).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("UPDATE platform_deployments SET status=$3,stage=$4,safe_error=$5,installed_version=CASE WHEN $6 THEN desired_version ELSE installed_version END,observed_at=CASE WHEN $6 THEN now() ELSE observed_at END,revision=revision+1,updated_at=now() WHERE workspace_id=$1 AND id=$2").bind(lease.workspace_id).bind(lease.deployment_id).bind(status).bind(if retry{"retrying"}else{status}).bind(if succeeded{None}else{Some("local_runtime_unavailable")}).bind(succeeded).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    if succeeded && status == "ready" {
        sqlx::query("UPDATE platform_deployment_secrets SET handoff_expires_at=now()+interval '15 minutes',updated_at=now() WHERE workspace_id=$1 AND deployment_id=$2 AND handoff_expires_at IS NULL AND protected_handoff IS NOT NULL").bind(lease.workspace_id).bind(lease.deployment_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    }
    sqlx::query("INSERT INTO platform_audit(id,workspace_id,actor_id,action,resource_id) VALUES($1,$2,$3,$4,$5)").bind(Uuid::new_v4()).bind(lease.workspace_id).bind(lease.actor_id).bind(if succeeded{"deployment.job_completed"}else{"deployment.job_failed"}).bind(lease.deployment_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(())
}

/// Record a bounded progress stage only while the current lease remains valid.
pub async fn stage(pool: &PgPool, lease: &Lease, value: &str) -> Result<(), Error> {
    if ![
        "preparing_secrets",
        "registering_compose",
        "starting_containers",
        "waiting_for_health",
        "stopping_containers",
        "retiring_runtime",
    ]
    .contains(&value)
    {
        return Err(Error::Invalid);
    }
    let changed=sqlx::query("UPDATE platform_deployments d SET stage=$4,updated_at=now() WHERE d.workspace_id=$1 AND d.id=$2 AND EXISTS(SELECT 1 FROM platform_jobs j WHERE j.id=$3 AND j.deployment_id=d.id AND j.fence=$5 AND j.status='leased' AND j.lease_until>now())").bind(lease.workspace_id).bind(lease.deployment_id).bind(lease.id).bind(value).bind(lease.fence).execute(pool).await.map_err(|_|Error::Unavailable)?.rows_affected();
    if changed == 1 {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}

/// Recheck authority at the first external effect, then persist admission so a
/// restarted worker can reconcile that operation after its initiator leaves.
pub async fn admit(pool: &PgPool, lease: &Lease) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    // Policy/account -> workspace -> job ordering also fences no-effect release.
    let established: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM platform_server_reservations WHERE deployment_id=$1 AND effects_started AND released_at IS NULL) OR EXISTS(SELECT 1 FROM platform_jobs WHERE deployment_id=$1 AND external_started_at IS NOT NULL)")
        .bind(lease.deployment_id).fetch_one(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    let account = if established {
        None
    } else {
        Some(crate::entitlements::lock(&mut tx, lease.workspace_id, None).await?)
    };
    sqlx::query("SELECT id FROM platform_workspaces WHERE id=$1 FOR UPDATE")
        .bind(lease.workspace_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    let admitted: Option<bool> = sqlx::query_scalar("SELECT external_started_at IS NOT NULL FROM platform_jobs WHERE id=$1 AND fence=$2 AND status='leased' AND lease_until>now() FOR UPDATE")
        .bind(lease.id).bind(lease.fence).fetch_optional(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    match admitted {
        None => return Err(Error::Conflict),
        Some(true) => {}
        Some(false) => {
            authorize(
                &mut tx,
                lease.workspace_id,
                lease.actor_id,
                if lease.command == "retire" {
                    Action::RetireDeployment
                } else {
                    Action::OperateDeployment
                },
            )
            .await?;
            if let Some(account) = &account
                && let Err(error) =
                    crate::entitlements::admit_worker(&mut tx, account, lease.deployment_id).await
            {
                if matches!(error, Error::EntitlementLimit | Error::PolicyUnavailable) {
                    sqlx::query("UPDATE platform_jobs SET status='queued',fence=fence+1,attempts=greatest(attempts-1,0),lease_owner=NULL,lease_until=NULL,available_at=now()+interval '30 seconds' WHERE id=$1").bind(lease.id).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
                    sqlx::query("UPDATE platform_deployments SET stage='policy_held',safe_error='entitlement_policy_held',updated_at=now() WHERE id=$1").bind(lease.deployment_id).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
                    tx.commit().await.map_err(|_| Error::Unavailable)?;
                }
                return Err(error);
            }
            sqlx::query(
                "UPDATE platform_jobs SET external_started_at=now(),updated_at=now() WHERE id=$1",
            )
            .bind(lease.id)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        }
    }
    tx.commit().await.map_err(|_| Error::Unavailable)
}
