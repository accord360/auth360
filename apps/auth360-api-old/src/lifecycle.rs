//! Context preflight and bounded, lineage-aware cleanup. No HTTP cleanup surface.
use crate::error::KernelError;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::PgPool;

const WORKER_LOCK: i64 = 0x41333630434c454e;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupMode {
    Disabled,
    DryRun,
    Apply,
}
impl CleanupMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::DryRun => "dry_run",
            Self::Apply => "apply",
        }
    }
}
#[derive(Debug, Clone)]
pub struct CleanupConfig {
    pub mode: CleanupMode,
    pub interval_seconds: u32,
    pub batch_size: u32,
    pub retention_days: u32,
}
impl Default for CleanupConfig {
    fn default() -> Self {
        Self {
            mode: CleanupMode::Disabled,
            interval_seconds: 300,
            batch_size: 100,
            retention_days: 30,
        }
    }
}
impl CleanupConfig {
    pub fn from_env() -> Result<Self, KernelError> {
        let mode = match std::env::var("AUTH360_IDENTITY_CLEANUP_MODE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("disabled") => CleanupMode::Disabled,
            Ok("dry_run") => CleanupMode::DryRun,
            Ok("apply") => CleanupMode::Apply,
            _ => {
                return Err(KernelError::configuration(
                    "AUTH360_IDENTITY_CLEANUP_MODE must be disabled, dry_run, or apply",
                ));
            }
        };
        let config = Self {
            mode,
            interval_seconds: crate::config::parse_u32(
                "AUTH360_IDENTITY_CLEANUP_INTERVAL_SECONDS",
                300,
                10,
                86400,
            )?,
            batch_size: crate::config::parse_u32(
                "AUTH360_IDENTITY_CLEANUP_BATCH_SIZE",
                100,
                1,
                1000,
            )?,
            retention_days: crate::config::parse_u32(
                "AUTH360_IDENTITY_CLEANUP_RETENTION_DAYS",
                30,
                1,
                3650,
            )?,
        };
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<(), KernelError> {
        if !(10..=86400).contains(&self.interval_seconds)
            || !(1..=1000).contains(&self.batch_size)
            || !(1..=3650).contains(&self.retention_days)
        {
            return Err(KernelError::configuration(
                "Invalid identity cleanup bounds",
            ));
        }
        Ok(())
    }
}
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct PreflightFinding {
    pub relationship: String,
    pub invalid_rows: i64,
}
pub async fn preflight(pool: &PgPool) -> Result<Vec<PreflightFinding>, KernelError> {
    Ok(
        sqlx::query_as(include_str!("../sql/identity-lifecycle-preflight.sql"))
            .fetch_all(pool)
            .await?,
    )
}
#[derive(Debug, Serialize)]
pub struct ClassReport {
    pub class: &'static str,
    pub eligible_rows: i64,
    pub deleted_rows: i64,
}
#[derive(Debug, Serialize)]
pub struct CleanupReport {
    pub mode: &'static str,
    pub at: DateTime<Utc>,
    pub row_budget: u32,
    pub skipped: Option<&'static str>,
    pub classes: Vec<ClassReport>,
}
struct Class {
    name: &'static str,
    table: &'static str,
    predicate: &'static str,
}
// Trusted constants only. A cutoff and a row limit are the only SQL bindings.
// Refresh generations are pruned only after the WHOLE family/session/access-token horizon.
const FAMILY_TERMINAL: &str = "GREATEST(f.created_at,COALESCE(f.revoked_at,f.created_at),s.expires_at,COALESCE((SELECT max(t.expires_at) FROM refresh_tokens t WHERE t.realm_id=f.realm_id AND t.family_id=f.id),f.created_at),COALESCE((SELECT max(i.access_token_expires_at) FROM issued_tokens i WHERE i.realm_id=f.realm_id AND i.refresh_family_id=f.id),f.created_at)) < $1";
fn classes() -> Vec<Class> {
    vec![
        Class {
            name: "management_authentication",
            table: "management_authentication_transactions",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.consumed_at,r.expires_at)) < $1",
        },
        Class {
            name: "realm_authentication",
            table: "realm_authentication_transactions",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.consumed_at,r.expires_at)) < $1",
        },
        Class {
            name: "interactions",
            table: "authorization_interactions",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.consumed_at,r.expires_at)) < $1 AND NOT EXISTS(SELECT 1 FROM realm_authentication_transactions t WHERE t.interaction_id=r.id)",
        },
        Class {
            name: "codes",
            table: "authorization_codes",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.consumed_at,r.expires_at)) < $1 AND NOT EXISTS(SELECT 1 FROM refresh_families f JOIN realm_user_sessions s ON s.realm_id=f.realm_id AND s.id=f.realm_user_session_id WHERE f.realm_id=r.realm_id AND f.client_id=r.client_id AND f.realm_user_session_id=r.realm_user_session_id AND NOT (__FAMILY_TERMINAL__))",
        },
        Class {
            name: "refresh_generations",
            table: "refresh_tokens",
            predicate: "EXISTS(SELECT 1 FROM refresh_families f JOIN realm_user_sessions s ON s.realm_id=f.realm_id AND s.id=f.realm_user_session_id WHERE f.realm_id=r.realm_id AND f.id=r.family_id AND __FAMILY_TERMINAL__)",
        },
        Class {
            name: "refresh_families",
            table: "refresh_families",
            predicate: "NOT EXISTS(SELECT 1 FROM refresh_tokens t WHERE t.family_id=r.id) AND EXISTS(SELECT 1 FROM refresh_families f JOIN realm_user_sessions s ON s.realm_id=f.realm_id AND s.id=f.realm_user_session_id WHERE f.id=r.id AND __FAMILY_TERMINAL__)",
        },
        Class {
            name: "consents",
            table: "consent_decisions",
            predicate: "(r.revoked_at < $1 OR (r.decision='deny' AND r.decided_at < $1))",
        },
        Class {
            name: "recoveries",
            table: "realm_credential_recoveries",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.consumed_at,r.expires_at)) < $1",
        },
        Class {
            name: "signups",
            table: "pending_user_signups",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.consumed_at,r.expires_at)) < $1",
        },
        Class {
            name: "invitations",
            table: "tenant_invitations",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.activated_at,r.expires_at),COALESCE(r.revoked_at,r.expires_at)) < $1",
        },
        Class {
            name: "management_attempts",
            table: "user_auth_attempts",
            predicate: "GREATEST(r.window_started_at,COALESCE(r.blocked_until,r.window_started_at)) < $1",
        },
        Class {
            name: "signup_attempts",
            table: "user_signup_attempts",
            predicate: "GREATEST(r.window_started_at,COALESCE(r.blocked_until,r.window_started_at)) < $1",
        },
        Class {
            name: "realm_attempts",
            table: "realm_user_auth_attempts",
            predicate: "GREATEST(r.window_started_at,COALESCE(r.blocked_until,r.window_started_at)) < $1",
        },
        Class {
            name: "management_sessions",
            table: "user_sessions",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.revoked_at,r.expires_at)) < $1 AND NOT EXISTS(SELECT 1 FROM plane_audit_events a WHERE a.actor_user_session_id=r.id) AND NOT EXISTS(SELECT 1 FROM identity_plane_provenance p WHERE p.new_kind='user_session' AND p.new_id=r.id) AND NOT EXISTS(SELECT 1 FROM management_authentication_transactions t WHERE t.session_id=r.id)",
        },
        Class {
            name: "realm_sessions",
            table: "realm_user_sessions",
            predicate: "r.expires_at < $1 AND GREATEST(r.expires_at,COALESCE(r.revoked_at,r.expires_at)) < $1 AND NOT EXISTS(SELECT 1 FROM plane_audit_events a WHERE a.actor_realm_user_session_id=r.id) AND NOT EXISTS(SELECT 1 FROM identity_plane_provenance p WHERE p.new_kind='realm_user_session' AND p.new_id=r.id) AND NOT EXISTS(SELECT 1 FROM realm_authentication_transactions t WHERE t.session_id=r.id) AND NOT EXISTS(SELECT 1 FROM authorization_interactions a WHERE a.realm_user_session_id=r.id) AND NOT EXISTS(SELECT 1 FROM authorization_codes a WHERE a.realm_user_session_id=r.id) AND NOT EXISTS(SELECT 1 FROM refresh_families f WHERE f.realm_user_session_id=r.id)",
        },
    ]
}
/// One atomic batch; restarting scans remaining candidates instead of relying on an offset.
pub async fn cleanup_once(
    pool: &PgPool,
    config: &CleanupConfig,
    now: DateTime<Utc>,
    apply: bool,
) -> Result<CleanupReport, KernelError> {
    run_batch(pool, config, now, apply, false).await
}
async fn run_batch(
    pool: &PgPool,
    config: &CleanupConfig,
    now: DateTime<Utc>,
    apply: bool,
    scheduled: bool,
) -> Result<CleanupReport, KernelError> {
    config.validate()?;
    let mut report = CleanupReport {
        mode: if apply { "apply" } else { "dry_run" },
        at: now,
        row_budget: config.batch_size,
        skipped: None,
        classes: Vec::new(),
    };
    let mut tx = pool.begin().await?;
    // Bound lock waiting and statement time independently of the normal request pool.
    sqlx::query("SET LOCAL lock_timeout='2s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout='10s'")
        .execute(&mut *tx)
        .await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(WORKER_LOCK)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        report.skipped = Some("locked");
        return Ok(report);
    }
    let (start,last):(i32,Option<DateTime<Utc>>)=sqlx::query_as("SELECT next_class,last_attempt_at FROM identity_cleanup_state WHERE singleton=TRUE FOR UPDATE").fetch_one(&mut *tx).await?;
    if scheduled
        && last
            .is_some_and(|last| last + Duration::seconds(i64::from(config.interval_seconds)) > now)
    {
        report.skipped = Some("not_due");
        return Ok(report);
    }
    let cutoff = now - Duration::days(i64::from(config.retention_days));
    let classes = classes();
    let start = (start as usize) % classes.len();
    let mut remaining = i64::from(config.batch_size);
    let mut next = (start + 1) % classes.len();
    for offset in 0..classes.len() {
        let index = (start + offset) % classes.len();
        let class = &classes[index];
        let predicate = class
            .predicate
            .replace("__FAMILY_TERMINAL__", FAMILY_TERMINAL);
        let sql = if apply {
            format!(
                "WITH candidates AS (SELECT r.ctid FROM {} r WHERE {} ORDER BY r.ctid LIMIT $2 FOR UPDATE OF r SKIP LOCKED) DELETE FROM {} r USING candidates c WHERE r.ctid=c.ctid",
                class.table, predicate, class.table
            )
        } else {
            format!(
                "SELECT count(*)::bigint FROM (SELECT r.ctid FROM {} r WHERE {} LIMIT $2) candidates",
                class.table, predicate
            )
        };
        let count = if apply {
            sqlx::query(&sql)
                .bind(cutoff)
                .bind(remaining)
                .execute(&mut *tx)
                .await?
                .rows_affected() as i64
        } else {
            sqlx::query_scalar::<_, i64>(&sql)
                .bind(cutoff)
                .bind(remaining)
                .fetch_one(&mut *tx)
                .await?
        };
        report.classes.push(ClassReport {
            class: class.name,
            eligible_rows: count,
            deleted_rows: if apply { count } else { 0 },
        });
        remaining -= count;
        if remaining == 0 {
            next = (index + 1) % classes.len();
            break;
        }
    }
    sqlx::query("UPDATE identity_cleanup_state SET mode=$1,next_class=$2,last_attempt_at=$3,last_success_at=$3,consecutive_failures=0,last_report=$4 WHERE singleton=TRUE")
        .bind(report.mode).bind(next as i32).bind(now).bind(serde_json::to_value(&report).map_err(|_|KernelError::Internal)?).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(report)
}
/// Called only by the API process. Cancellation drops an in-flight transaction and its lock.
pub async fn worker(
    pool: PgPool,
    config: CleanupConfig,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tracing::info!(
        mode = config.mode.as_str(),
        "identity cleanup worker configured"
    );
    if config.mode == CleanupMode::Disabled {
        return;
    }
    let mut failures = 0_u32;
    loop {
        let run = run_batch(
            &pool,
            &config,
            Utc::now(),
            config.mode == CleanupMode::Apply,
            true,
        );
        let result = tokio::select! {_ = shutdown.changed()=>return,result=run=>result};
        match result {
            Ok(report) => {
                failures = 0;
                if report.skipped.is_none() {
                    tracing::info!(
                        mode = report.mode,
                        rows = report.classes.iter().map(|c| c.eligible_rows).sum::<i64>(),
                        "identity cleanup batch complete"
                    );
                }
            }
            Err(error) => {
                failures = failures.saturating_add(1);
                tracing::error!(%error,"identity cleanup batch failed; authority checks remain enforced");
                let record_failure = tokio::time::timeout(std::time::Duration::from_secs(2), sqlx::query("UPDATE identity_cleanup_state SET last_attempt_at=NOW(),last_error_at=NOW(),consecutive_failures=consecutive_failures+1 WHERE singleton=TRUE").execute(&pool));
                tokio::select! { _ = shutdown.changed() => return, _ = record_failure => {} }
            }
        }
        let delay = u64::from(config.interval_seconds)
            .saturating_mul(1_u64 << failures.min(6))
            .min(86400);
        tokio::select! {_ = shutdown.changed()=>return,_ = tokio::time::sleep(std::time::Duration::from_secs(delay))=>{}}
    }
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod tests;
