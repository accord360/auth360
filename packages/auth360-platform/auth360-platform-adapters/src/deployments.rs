//! Durable deployment intent. No Docker effects occur in an API transaction.
use auth360_platform_domain::{
    Action, Role,
    deployment::{Command, Product, Status},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Safe typed errors without infrastructure diagnostics.
#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    NotFound,
    ProductUnavailable,
    Invalid,
    Conflict,
    Quota,
    EntitlementLimit,
    PolicyUnavailable,
    SponsorshipUnresolved,
    Unavailable,
}
/// Supported creation payload, with no image/command/mount inputs.
#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDeployment {
    /// Customer Identity only; catalog-only products fail before reservations.
    pub product: String,
    /// Human-readable name, never a Docker resource name.
    pub name: String,
    /// Independent product administrator identifier.
    pub administrator_identifier: String,
    /// Payload-bound retry key scoped to actor and workspace.
    pub idempotency_key: String,
}
/// Safe status view available to every current workspace member.
#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct Deployment {
    /// Scoped deployment identifier.
    pub id: Uuid,
    /// Display label.
    pub name: String,
    /// Stable catalog key.
    pub product: String,
    /// Current observed lifecycle.
    pub status: String,
    /// Persisted desired lifecycle.
    pub desired_state: String,
    /// Bounded worker stage.
    pub stage: String,
    /// Safe error code only.
    pub safe_error: Option<String>,
    /// Optimistic entity revision.
    pub revision: i64,
    /// Immutable provisioning backend.
    pub backend: String,
    /// Canonical API origin.
    pub api_origin: String,
    /// Canonical browser origin.
    pub ui_origin: String,
    /// Retained console mount.
    pub ui_base_path: String,
    /// Diagnostic reserved local API port.
    pub api_port: i32,
    /// Independent product console port.
    pub ui_port: i32,
    /// Most recent successful resource inspection.
    pub observed_at: Option<chrono::DateTime<chrono::Utc>>,
}
const PROJECTION: &str = "id,name,replace(product,'_','-') AS product,status,desired_state,stage,safe_error,revision,backend,api_origin,ui_origin,ui_base_path,api_port,ui_port,observed_at";
pub(crate) async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    workspace: Uuid,
    actor: Uuid,
    action: Action,
) -> Result<Role, Error> {
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM platform_workspaces WHERE id=$1 FOR UPDATE")
            .bind(workspace)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    if exists.is_none() {
        return Err(Error::NotFound);
    }
    let role:Option<String>=sqlx::query_scalar("SELECT m.role FROM platform_memberships m JOIN platform_principals p ON p.id=m.principal_id WHERE m.workspace_id=$1 AND m.principal_id=$2 AND p.enabled").bind(workspace).bind(actor).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let role = role
        .as_deref()
        .and_then(Role::parse)
        .ok_or(Error::NotFound)?;
    if !role.permits(action) {
        return Err(Error::Forbidden);
    }
    Ok(role)
}
async fn event(
    tx: &mut Transaction<'_, Postgres>,
    workspace: Uuid,
    actor: Uuid,
    id: Uuid,
    action: &str,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO platform_audit(id,workspace_id,actor_id,action,resource_id) VALUES($1,$2,$3,$4,$5)").bind(Uuid::new_v4()).bind(workspace).bind(actor).bind(action).bind(id).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
/// Atomically authorize, reserve quota/endpoints, bind idempotency and enqueue.
pub async fn create(
    pool: &PgPool,
    workspace: Uuid,
    actor: Uuid,
    input: CreateDeployment,
) -> Result<Uuid, Error> {
    let product = Product::parse(&input.product).ok_or(Error::NotFound)?;
    if !product.provisionable() {
        return Err(Error::ProductUnavailable);
    }
    let name = input.name.trim();
    let identifier = input.administrator_identifier.trim().to_lowercase();
    if name.is_empty()
        || name.chars().count() > 120
        || identifier.is_empty()
        || identifier.len() > 320
        || !identifier.contains('@')
        || !(8..=128).contains(&input.idempotency_key.len())
        || !input
            .idempotency_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::Invalid);
    }
    let hash = Sha256::digest(
        serde_json::to_vec(&(input.product.as_str(), name, identifier.as_str()))
            .map_err(|_| Error::Invalid)?,
    );
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    crate::entitlements::check_authority(&mut tx, workspace, actor, Action::OperateDeployment)
        .await?;
    let account = crate::entitlements::lock(&mut tx, workspace, Some(actor)).await?;
    authorize(&mut tx, workspace, actor, Action::OperateDeployment).await?;
    let prior:Option<(Vec<u8>,Uuid)>=sqlx::query_as("SELECT payload_hash,deployment_id FROM platform_deployment_requests WHERE workspace_id=$1 AND actor_id=$2 AND idempotency_key=$3").bind(workspace).bind(actor).bind(&input.idempotency_key).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    if let Some((prior, id)) = prior {
        if prior != hash.as_slice() {
            return Err(Error::Conflict);
        }
        return Ok(id);
    }
    account.admit(&mut tx).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(36032000)")
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    let (workspace_count,total):(i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE workspace_id=$1),count(*) FROM platform_deployments WHERE status<>'retired'").bind(workspace).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    if workspace_count >= 5 || total >= 20 {
        return Err(Error::Quota);
    }
    let slot:Option<i32>=sqlx::query_scalar("SELECT slot FROM generate_series(0,999) slot WHERE NOT EXISTS(SELECT 1 FROM platform_deployments WHERE api_port=32000+slot OR ui_port=33000+slot) ORDER BY slot LIMIT 1").fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let slot = slot.ok_or(Error::Quota)?;
    let id = Uuid::new_v4();
    let (backend, ui_origin, api_domain): (String, String, String) =
        sqlx::query_as("SELECT backend,ui_origin,api_domain FROM platform_runtime WHERE singleton")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    let profile: Option<Uuid> = if backend == "kubernetes" {
        Some(sqlx::query_scalar::<_,Uuid>("SELECT p.id FROM platform_custody_profiles p WHERE NOT EXISTS(SELECT 1 FROM platform_deployments d WHERE d.custody_profile=p.id) ORDER BY p.id LIMIT 1 FOR UPDATE").fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Quota)?)
    } else {
        None
    };
    let api_origin = if backend == "kubernetes" {
        format!("https://{id}.{api_domain}")
    } else {
        format!("http://localhost:{}", 32000 + slot)
    };
    let ui_origin = if backend == "kubernetes" {
        crate::runtime::customer_ui_origin(&ui_origin, id)?
    } else {
        ui_origin
    };
    let ui_base_path = format!("/customer-identity/{id}");
    sqlx::query("INSERT INTO platform_deployments(workspace_id,id,name,product,administrator_identifier,status,desired_state,desired_version,api_port,ui_port,backend,custody_profile,api_origin,ui_origin,ui_base_path) VALUES($1,$2,$3,'customer_identity',$4,'requested','running',$6,32000+$5,33000+$5,$7,$8,$9,$10,$11)").bind(workspace).bind(id).bind(name).bind(identifier).bind(slot).bind(if backend=="kubernetes" {"kubernetes-v1"} else {"local-v1"}).bind(backend).bind(profile).bind(api_origin).bind(ui_origin).bind(ui_base_path).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("INSERT INTO platform_server_reservations(workspace_id,deployment_id,account_id,policy_revision) VALUES($1,$2,$3,$4)")
        .bind(workspace).bind(id).bind(account.id).bind(account.policy.as_ref().ok_or(Error::PolicyUnavailable)?.revision)
        .execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
    sqlx::query("INSERT INTO platform_deployment_requests(workspace_id,actor_id,idempotency_key,payload_hash,deployment_id) VALUES($1,$2,$3,$4,$5)").bind(workspace).bind(actor).bind(input.idempotency_key).bind(hash.as_slice()).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("INSERT INTO platform_jobs(id,workspace_id,deployment_id,actor_id,command) VALUES($1,$2,$3,$4,'create')").bind(Uuid::new_v4()).bind(workspace).bind(id).bind(actor).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    event(&mut tx, workspace, actor, id, "deployment.requested").await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(id)
}
/// Scoped bounded status page. The next cursor is the final ID when 50 items return.
pub async fn list(
    pool: &PgPool,
    workspace: Uuid,
    actor: Uuid,
    after: Option<Uuid>,
) -> Result<Vec<Deployment>, Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    authorize(&mut tx, workspace, actor, Action::ReadStatus).await?;
    let rows=sqlx::query_as(&format!("SELECT {PROJECTION} FROM platform_deployments WHERE workspace_id=$1 AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT 50")).bind(workspace).bind(after).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(rows)
}
/// Sanitized configuration view; no bootstrap identifier, credentials or key paths.
#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct Configuration {
    pub id: Uuid,
    pub backend: String,
    pub desired_version: String,
    pub installed_version: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}
/// Detailed read is available to analysts and operators, never basic viewers.
pub async fn configuration(
    pool: &PgPool,
    workspace: Uuid,
    actor: Uuid,
    id: Uuid,
) -> Result<Configuration, Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    authorize(&mut tx, workspace, actor, Action::ReadConfiguration).await?;
    let value=sqlx::query_as("SELECT id,backend,desired_version,installed_version,created_at,updated_at FROM platform_deployments WHERE workspace_id=$1 AND id=$2").bind(workspace).bind(id).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
    Ok(value)
}
/// Admit a lifecycle command with an exact revision and durable job/audit record.
pub async fn command(
    pool: &PgPool,
    workspace: Uuid,
    actor: Uuid,
    id: Uuid,
    revision: i64,
    command: Command,
) -> Result<(), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    authorize(
        &mut tx,
        workspace,
        actor,
        if command == Command::Retire {
            Action::RetireDeployment
        } else {
            Action::OperateDeployment
        },
    )
    .await?;
    let row:Option<(String,i64,String)>=sqlx::query_as("SELECT status,revision,desired_state FROM platform_deployments WHERE workspace_id=$1 AND id=$2 FOR UPDATE").bind(workspace).bind(id).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let (status, current, previous_desired) = row.ok_or(Error::NotFound)?;
    if current != revision {
        return Err(Error::Conflict);
    }
    if command == Command::Retry && previous_desired == "retired" {
        authorize(&mut tx, workspace, actor, Action::RetireDeployment).await?;
    }
    let next = Status::parse(&status)
        .and_then(|status| status.command(command))
        .ok_or(Error::Conflict)?;
    let (operation, desired) = match command {
        Command::Start => ("start", "running"),
        Command::Stop => ("stop", "stopped"),
        Command::Retry if previous_desired == "retired" => ("retire", "retired"),
        Command::Retry if previous_desired == "stopped" => ("stop", "stopped"),
        Command::Retry => ("retry", "running"),
        Command::Retire => ("retire", "retired"),
    };
    let next = if command == Command::Retry && desired == "retired" {
        Status::Retiring
    } else if command == Command::Retry && desired == "stopped" {
        Status::Stopping
    } else {
        next
    };
    sqlx::query("UPDATE platform_deployments SET status=$3,desired_state=$4,stage='queued',safe_error=NULL,revision=revision+1,updated_at=now() WHERE workspace_id=$1 AND id=$2").bind(workspace).bind(id).bind(next.as_str()).bind(desired).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("INSERT INTO platform_jobs(id,workspace_id,deployment_id,actor_id,command) VALUES($1,$2,$3,$4,$5)").bind(Uuid::new_v4()).bind(workspace).bind(id).bind(actor).bind(operation).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    event(
        &mut tx,
        workspace,
        actor,
        id,
        &format!("deployment.{operation}_requested"),
    )
    .await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(())
}

/// Atomically consume an initial credential under current workspace authority.
/// The caller must render it only through the native no-store BFF handoff page.
pub async fn reveal(
    pool: &PgPool,
    envelope: &identity_core_adapters::envelope::LocalSecretEnvelope,
    workspace: Uuid,
    actor: Uuid,
    id: Uuid,
) -> Result<String, Error> {
    use identity_core_application::ports::{
        envelope::{EnvelopeContext, SecretEnvelope},
        opaque_token::{TokenContext, TokenPurpose},
    };
    use identity_core_domain::identity::{IdentityId, IdentityScope};
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    authorize(&mut tx, workspace, actor, Action::RevealInitialCredential).await?;
    let encrypted:Option<Vec<u8>>=sqlx::query_scalar("SELECT s.protected_handoff FROM platform_deployment_secrets s JOIN platform_deployments d ON (d.workspace_id,d.id)=(s.workspace_id,s.deployment_id) WHERE s.workspace_id=$1 AND s.deployment_id=$2 AND s.protected_handoff IS NOT NULL AND s.handoff_expires_at>now() AND s.handoff_consumed_by IS NULL AND d.status='ready' FOR UPDATE OF s")
        .bind(workspace).bind(id).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let encrypted = encrypted.ok_or(Error::Conflict)?;
    let password = envelope
        .open(
            EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Management,
                    subject: IdentityId::from_uuid(workspace),
                    purpose: TokenPurpose::ClientSecret,
                },
                record: IdentityId::from_uuid(id),
            },
            &encrypted,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
    let password = String::from_utf8(password).map_err(|_| Error::Unavailable)?;
    sqlx::query("UPDATE platform_deployment_secrets SET protected_handoff=NULL,handoff_consumed_by=$3,updated_at=now() WHERE workspace_id=$1 AND deployment_id=$2").bind(workspace).bind(id).bind(actor).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    event(&mut tx, workspace, actor, id, "deployment.handoff_consumed").await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(password)
}
