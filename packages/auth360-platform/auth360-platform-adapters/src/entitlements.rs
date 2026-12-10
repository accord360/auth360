//! Account-wide retained reservations and trusted, audited operator procedures.
use crate::deployments::{Error, authorize};
use auth360_platform_domain::{Action, entitlements as policy};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Explicit installation policy. Missing policy blocks new creation.
#[derive(Debug, Deserialize, Serialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: i64,
    pub enabled: bool,
    pub paid_limit: Option<i32>,
    pub upgrade_url: Option<String>,
}
impl Policy {
    /// Validate without inventing a paid allowance or an upgrade destination.
    pub fn validate(&self) -> Result<(), Error> {
        if self.revision <= 0
            || self
                .paid_limit
                .is_some_and(|n| policy::limit("paid", Some(n)).is_none())
        {
            return Err(Error::Invalid);
        }
        if let Some(value) = &self.upgrade_url {
            let url = url::Url::parse(value).map_err(|_| Error::Invalid)?;
            if value.len() > 2048
                || url.scheme() != "https"
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
}
/// Safe snapshot with aggregate counts only, no other workspace or account IDs.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Summary {
    pub plan: String,
    pub eligible_products: Vec<String>,
    pub scope: String,
    pub used: i64,
    pub limit: i64,
    pub remaining: i64,
    pub over_limit: bool,
    pub policy_revision: i64,
    pub can_create: bool,
    pub reason: Option<String>,
    pub is_sponsor: bool,
    pub upgrade_url: Option<String>,
    pub observed_at: chrono::DateTime<chrono::Utc>,
}
/// Locked account and policy, acquired before workspace and capacity locks.
pub(crate) struct Account {
    pub id: Uuid,
    pub plan: String,
    pub policy: Option<Policy>,
}
/// Preflight authority without taking workspace locks before the account. Always recheck under locks.
pub(crate) async fn check_authority(
    tx: &mut Transaction<'_, Postgres>,
    workspace: Uuid,
    actor: Uuid,
    action: Action,
) -> Result<(), Error> {
    let role: Option<String> = sqlx::query_scalar("SELECT m.role FROM platform_memberships m JOIN platform_principals p ON p.id=m.principal_id WHERE m.workspace_id=$1 AND m.principal_id=$2 AND p.enabled")
        .bind(workspace).bind(actor).fetch_optional(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    let role = role
        .as_deref()
        .and_then(auth360_platform_domain::Role::parse)
        .ok_or(Error::NotFound)?;
    if !role.permits(action) {
        return Err(Error::Forbidden);
    }
    Ok(())
}
/// Resolve authority non-disclosingly before acquiring immutable sponsor/account locks.
pub(crate) async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    workspace: Uuid,
    actor: Option<Uuid>,
) -> Result<Account, Error> {
    let sponsor: Option<Option<Uuid>> = sqlx::query_scalar("SELECT w.sponsor_id FROM platform_workspaces w WHERE w.id=$1 AND ($2::uuid IS NULL OR EXISTS(SELECT 1 FROM platform_memberships m JOIN platform_principals p ON p.id=m.principal_id WHERE m.workspace_id=w.id AND m.principal_id=$2 AND p.enabled))")
        .bind(workspace).bind(actor).fetch_optional(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    let id = sponsor
        .ok_or(Error::NotFound)?
        .ok_or(Error::SponsorshipUnresolved)?;
    let policy = sqlx::query_as::<_, Policy>("SELECT revision,enabled,paid_limit,upgrade_url FROM platform_entitlement_policy WHERE singleton FOR SHARE")
        .fetch_optional(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    let plan = sqlx::query_scalar(
        "SELECT plan FROM platform_entitlement_accounts WHERE principal_id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| Error::PolicyUnavailable)?;
    Ok(Account { id, plan, policy })
}
impl Account {
    pub fn limit(&self) -> Result<i64, Error> {
        let current = self
            .policy
            .as_ref()
            .filter(|p| p.enabled)
            .ok_or(Error::PolicyUnavailable)?;
        policy::limit(&self.plan, current.paid_limit).ok_or(Error::PolicyUnavailable)
    }
    pub async fn used(&self, tx: &mut Transaction<'_, Postgres>) -> Result<i64, Error> {
        sqlx::query_scalar("SELECT count(*) FROM platform_server_reservations WHERE account_id=$1 AND released_at IS NULL")
            .bind(self.id).fetch_one(&mut **tx).await.map_err(|_| Error::Unavailable)
    }
    pub async fn admit(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
        if self.used(tx).await? >= self.limit()? {
            return Err(Error::EntitlementLimit);
        }
        Ok(())
    }
}
/// Match the independent capacity checks used by creation, without reserving a slot.
pub(crate) async fn capacity(
    tx: &mut Transaction<'_, Postgres>,
    workspace: Uuid,
) -> Result<bool, Error> {
    let (local, total): (i64, i64) = sqlx::query_as("SELECT count(*) FILTER(WHERE workspace_id=$1),count(*) FROM platform_deployments WHERE status<>'retired'")
        .bind(workspace).fetch_one(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    let available: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM generate_series(0,999) slot WHERE NOT EXISTS(SELECT 1 FROM platform_deployments WHERE api_port=32000+slot OR ui_port=33000+slot)) AND EXISTS(SELECT 1 FROM platform_runtime r WHERE singleton AND (backend='compose' OR (backend='kubernetes' AND EXISTS(SELECT 1 FROM platform_custody_profiles p WHERE NOT EXISTS(SELECT 1 FROM platform_deployments d WHERE d.custody_profile=p.id)))))")
        .fetch_one(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    Ok(local < 5 && total < 20 && available)
}
/// Authorized snapshot; unavailable policies never fabricate an effective Free plan.
pub async fn summary(pool: &PgPool, workspace: Uuid, actor: Uuid) -> Result<Summary, Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    let account = lock(&mut tx, workspace, Some(actor)).await?;
    let role = authorize(&mut tx, workspace, actor, Action::ReadStatus).await?;
    let limit = account.limit()?;
    let used = account.used(&mut tx).await?;
    let reason = if !role.permits(Action::OperateDeployment) {
        Some("forbidden")
    } else if used >= limit {
        Some("entitlement_limit_reached")
    } else if !capacity(&mut tx, workspace).await? {
        Some("capacity_unavailable")
    } else {
        None
    };
    let current = account.policy.as_ref().ok_or(Error::PolicyUnavailable)?;
    Ok(Summary {
        plan: account.plan,
        eligible_products: vec!["customer-identity".into()],
        scope: "sponsoring_account".into(),
        used,
        limit,
        remaining: policy::remaining(limit, used),
        over_limit: used > limit,
        policy_revision: current.revision,
        can_create: reason.is_none(),
        reason: reason.map(str::to_owned),
        is_sponsor: account.id == actor,
        upgrade_url: if account.id == actor {
            current.upgrade_url.clone()
        } else {
            None
        },
        observed_at: chrono::Utc::now(),
    })
}
/// Verify an unstarted reservation under current policy; established effects are retained.
pub(crate) async fn admit_worker(
    tx: &mut Transaction<'_, Postgres>,
    account: &Account,
    deployment: Uuid,
) -> Result<(), Error> {
    let row: Option<(Uuid, bool, bool, i64)> = sqlx::query_as("SELECT account_id,effects_started,released_at IS NOT NULL,admission_order FROM platform_server_reservations WHERE deployment_id=$1 FOR UPDATE")
        .bind(deployment).fetch_optional(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    let (charged, started, released, order) = row.ok_or(Error::PolicyUnavailable)?;
    if charged != account.id || released {
        return Err(Error::PolicyUnavailable);
    }
    if started {
        return Ok(());
    }
    let limit = account.limit()?;
    // Established effects take precedence; unstarted holds are ordered deterministically.
    let occupied: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_server_reservations WHERE account_id=$1 AND released_at IS NULL AND (effects_started OR admission_order<=$2)")
        .bind(account.id).bind(order).fetch_one(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    if occupied > limit {
        return Err(Error::EntitlementLimit);
    }
    sqlx::query("UPDATE platform_server_reservations SET effects_started=true,policy_revision=$2 WHERE deployment_id=$1")
        .bind(deployment).bind(account.policy.as_ref().ok_or(Error::PolicyUnavailable)?.revision)
        .execute(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    Ok(())
}
async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    operator: &str,
    action: &str,
    resource: Option<Uuid>,
    details: serde_json::Value,
) -> Result<(), Error> {
    if operator.trim().is_empty() || operator.len() > 200 {
        return Err(Error::Invalid);
    }
    sqlx::query("INSERT INTO platform_entitlement_audit(operator_reference,action,resource_id,details) VALUES($1,$2,$3,$4)")
        .bind(operator).bind(action).bind(resource).bind(details).execute(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    Ok(())
}
/// Trusted operator only: no HTTP route invokes administrative procedures.
pub async fn configure(pool: &PgPool, policy: Policy, operator: &str) -> Result<(), Error> {
    policy.validate()?;
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    sqlx::query("SELECT pg_advisory_xact_lock(36032002)")
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    let prior: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM platform_entitlement_policy WHERE singleton FOR UPDATE",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if prior.is_some_and(|n| policy.revision <= n) {
        return Err(Error::Conflict);
    }
    sqlx::query("INSERT INTO platform_entitlement_policy(singleton,revision,enabled,paid_limit,upgrade_url) VALUES(true,$1,$2,$3,$4) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,enabled=excluded.enabled,paid_limit=excluded.paid_limit,upgrade_url=excluded.upgrade_url")
        .bind(policy.revision).bind(policy.enabled).bind(policy.paid_limit).bind(&policy.upgrade_url).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    audit(
        &mut tx,
        operator,
        "policy.configured",
        None,
        serde_json::to_value(&policy).map_err(|_| Error::Invalid)?,
    )
    .await?;
    tx.commit().await.map_err(|_| Error::Unavailable)
}
/// Trusted assignment, serialized with admission. No automatic provisioning or suspension.
pub async fn assign(pool: &PgPool, account: Uuid, plan: &str, operator: &str) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    let current: Policy = sqlx::query_as("SELECT revision,enabled,paid_limit,upgrade_url FROM platform_entitlement_policy WHERE singleton FOR SHARE").fetch_one(&mut *tx).await.map_err(|_| Error::PolicyUnavailable)?;
    policy::limit(plan, current.paid_limit).ok_or(Error::Invalid)?;
    let changed = sqlx::query("UPDATE platform_entitlement_accounts SET plan=$2,revision=revision+1 WHERE principal_id=$1").bind(account).bind(plan).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?.rows_affected();
    if changed != 1 {
        return Err(Error::NotFound);
    }
    audit(
        &mut tx,
        operator,
        "account.assigned",
        Some(account),
        serde_json::json!({"plan":plan,"policy_revision":current.revision}),
    )
    .await?;
    tx.commit().await.map_err(|_| Error::Unavailable)
}
/// Explicit reviewed legacy mapping. It is idempotent and never transfers a sponsor.
pub async fn map_workspace(
    pool: &PgPool,
    workspace: Uuid,
    account: Uuid,
    operator: &str,
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    sqlx::query(
        "SELECT principal_id FROM platform_entitlement_accounts WHERE principal_id=$1 FOR UPDATE",
    )
    .bind(account)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| Error::NotFound)?;
    let prior: Option<Uuid> =
        sqlx::query_scalar("SELECT sponsor_id FROM platform_workspaces WHERE id=$1 FOR UPDATE")
            .bind(workspace)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::NotFound)?;
    if prior.is_some_and(|id| id != account) {
        return Err(Error::Conflict);
    }
    sqlx::query("UPDATE platform_workspaces SET sponsor_id=$2 WHERE id=$1")
        .bind(workspace)
        .bind(account)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    // Legacy effects are conservatively treated as established, including retired resources.
    sqlx::query("INSERT INTO platform_server_reservations(workspace_id,deployment_id,account_id,policy_revision,effects_started) SELECT workspace_id,id,$2,1,true FROM platform_deployments WHERE workspace_id=$1 ON CONFLICT(deployment_id) DO NOTHING")
        .bind(workspace).bind(account).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    audit(
        &mut tx,
        operator,
        "workspace.mapped",
        Some(workspace),
        serde_json::json!({"account":account}),
    )
    .await?;
    tx.commit().await.map_err(|_| Error::Unavailable)
}
/// Read-only inventory, including all retained resources and candidate historical sponsorship.
pub async fn inventory(pool: &PgPool) -> Result<serde_json::Value, Error> {
    sqlx::query_scalar("SELECT coalesce(jsonb_agg(row_to_json(i)), '[]'::jsonb) FROM (SELECT w.id AS workspace_id,w.kind,w.sponsor_id,w.personal_principal_id,a.plan,p.revision AS policy_revision,CASE WHEN a.plan='free' THEN 1 ELSE p.paid_limit END AS effective_limit,(SELECT array_agg(DISTINCT e.actor_id) FROM platform_audit e WHERE e.workspace_id=w.id AND e.action='workspace.created') AS recorded_creators,(SELECT count(*) FROM platform_deployments d WHERE d.workspace_id=w.id) AS retained_servers,(SELECT count(*) FROM platform_server_reservations r WHERE r.account_id=w.sponsor_id AND r.released_at IS NULL) AS account_used,(SELECT count(*) FROM platform_server_reservations r WHERE r.account_id=w.sponsor_id AND r.released_at IS NULL)>CASE WHEN a.plan='free' THEN 1 ELSE p.paid_limit END AS over_limit FROM platform_workspaces w LEFT JOIN platform_entitlement_accounts a ON a.principal_id=w.sponsor_id LEFT JOIN platform_entitlement_policy p ON p.singleton ORDER BY w.id) i")
        .fetch_one(pool).await.map_err(|_| Error::Unavailable)
}
/// Release only an intent durably proven never to have crossed the external-effect gate.
/// Profiles are conservatively retained; Kubernetes intents with a custody claim cannot release.
pub async fn release_no_effect(
    pool: &PgPool,
    workspace: Uuid,
    deployment: Uuid,
    operator: &str,
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    let account = lock(&mut tx, workspace, None).await?;
    sqlx::query("SELECT id FROM platform_workspaces WHERE id=$1 FOR UPDATE")
        .bind(workspace)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    let reservation: Option<(bool, bool)> = sqlx::query_as("SELECT effects_started,released_at IS NOT NULL FROM platform_server_reservations WHERE workspace_id=$1 AND deployment_id=$2 AND account_id=$3 FOR UPDATE")
        .bind(workspace).bind(deployment).bind(account.id).fetch_optional(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    let (started, released) = reservation.ok_or(Error::NotFound)?;
    if released {
        return Ok(());
    }
    let unsafe_effects: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM platform_jobs WHERE deployment_id=$1 AND external_started_at IS NOT NULL) OR EXISTS(SELECT 1 FROM platform_deployment_secrets WHERE deployment_id=$1) OR EXISTS(SELECT 1 FROM platform_deployments WHERE id=$1 AND (custody_profile IS NOT NULL OR observed_at IS NOT NULL OR installed_version IS NOT NULL OR custody_identity IS NOT NULL))")
        .bind(deployment).fetch_one(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    if started || unsafe_effects {
        return Err(Error::Conflict);
    }
    // Serialize against admit's workspace lock, invalidate even leased stale workers.
    sqlx::query("UPDATE platform_jobs SET status='failed',fence=fence+1,lease_owner=NULL,lease_until=NULL WHERE deployment_id=$1 AND status IN ('queued','leased')")
        .bind(deployment).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    sqlx::query("UPDATE platform_server_reservations SET released_at=now() WHERE deployment_id=$1")
        .bind(deployment)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    sqlx::query("UPDATE platform_deployments SET status='retired',desired_state='retired',stage='cancelled_before_effects',safe_error=NULL,revision=revision+1,updated_at=now() WHERE id=$1").bind(deployment).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    audit(
        &mut tx,
        operator,
        "reservation.released_no_effect",
        Some(deployment),
        serde_json::json!({"account":account.id}),
    )
    .await?;
    tx.commit().await.map_err(|_| Error::Unavailable)
}

/// Inventory an existing installation without running migrations or changing its policy.
pub async fn inventory_existing(url: &str, installation: Uuid) -> Result<serde_json::Value, Error> {
    use sqlx::ConnectOptions;
    let options: sqlx::postgres::PgConnectOptions = url.parse().map_err(|_| Error::Invalid)?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(
            options
                .disable_statement_logging()
                .options([("default_transaction_read_only", "on")]),
        )
        .await
        .map_err(|_| Error::Unavailable)?;
    let owned: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM platform_installation WHERE installation_id=$1 AND product='auth360-platform' AND schema_version=$2)")
        .bind(installation).bind(crate::postgres::SCHEMA_VERSION).fetch_one(&pool).await.map_err(|_| Error::Unavailable)?;
    if !owned {
        return Err(Error::Unavailable);
    }
    let result = inventory(&pool).await;
    pool.close().await;
    result
}
