//! Serialized customer admission with reusable core rules and constrained provider I/O.
use crate::{
    agent_runtime::authenticate_runtime_tx,
    signing_store::PgSigningStore,
    vault_store::{PRODUCT, PgVaultStore},
};
use customer_identity_application::agent_runtime::{
    AgentRuntimeAuthentication, RuntimeAuthentication, RuntimePrincipal,
};
use identity_core_application::{
    connected_action::{BusyInterval, ConnectedActionExecutor, validate_window},
    delegation::*,
    ports::{clock::Clock, envelope::SecretEnvelope, error::DependencyError},
    vault::*,
};
use identity_core_domain::{delegation::*, identity::*};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Safe execution outcome; no provider response bodies or credentials.
pub struct ExecutionResult {
    /// New or previously recorded outcome.
    pub outcome: String,
    /// Returned only for this successful dispatch; never stored for replay.
    pub busy: Vec<BusyInterval>,
    /// Explicit configured scalar projection for service reads.
    pub fields: Vec<(String, String)>,
}
/// Fixed errors suitable for transport mapping.
#[derive(Debug)]
pub enum ExecutionError {
    Denied,
    Conflict,
    Reconnect,
    RetryLater,
    Unavailable,
    Invalid,
}
fn denied(_: impl std::fmt::Debug) -> ExecutionError {
    ExecutionError::Denied
}
fn dep(_: impl std::fmt::Debug) -> ExecutionError {
    ExecutionError::Unavailable
}
fn core_error(e: DelegationError) -> ExecutionError {
    match e {
        DelegationError::Conflict => ExecutionError::Conflict,
        DelegationError::Dependency(_) => ExecutionError::Unavailable,
        _ => ExecutionError::Denied,
    }
}
struct Now;
impl Clock for Now {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}
#[derive(sqlx::FromRow)]
struct GrantRow {
    id: Uuid,
    user_id: Uuid,
    agent_id: Uuid,
    connection_id: Uuid,
    connection_generation: i64,
    security_revision: i64,
    mapping_revision: i64,
    audience: String,
    scope_name: String,
    created_at_seconds: i64,
    expires_at_seconds: i64,
    call_limit: i32,
    admitted_calls: i32,
    revoked: bool,
}
async fn load(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    principal: &RuntimePrincipal,
) -> Result<Delegation, DelegationError> {
    let row:GrantRow=sqlx::query_as("SELECT id,user_id,agent_id,connection_id,connection_generation,security_revision,mapping_revision,audience,scope_name,created_at_seconds,expires_at_seconds,call_limit,admitted_calls,revoked FROM customer_agent_grants WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND client_id=$4 AND agent_id=$5 AND connection_id=$6")
        .bind(directory.as_uuid()).bind(principal.delegation.as_uuid()).bind(principal.customer.as_uuid()).bind(principal.client.as_uuid()).bind(principal.agent.as_uuid()).bind(principal.connection.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|DelegationError::Dependency(DependencyError::Unavailable))?.ok_or(DelegationError::Denied)?;
    let deployment: Uuid = sqlx::query_scalar("SELECT deployment_id FROM customer_installation")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| DelegationError::Dependency(DependencyError::Unavailable))?;
    Ok(Delegation {
        id: DelegationId::from_uuid(row.id),
        binding: ConsentBinding {
            context: DelegationContext {
                product: PRODUCT,
                deployment,
                owner: IdentityRef::new(
                    IdentityId::from_uuid(row.user_id),
                    IdentityScope::Application {
                        directory_id: directory,
                    },
                ),
            },
            agent: AgentId::from_uuid(row.agent_id),
            connection: ConnectionId::from_uuid(row.connection_id),
            connection_generation: row.connection_generation as u64,
            security_revision: row.security_revision as u64,
            mapping_revision: row.mapping_revision as u64,
            audience: row.audience,
            scopes: vec![row.scope_name],
        },
        created_at: Timestamp::from_second(row.created_at_seconds)
            .map_err(|_| DelegationError::Denied)?,
        expires_at: Timestamp::from_second(row.expires_at_seconds)
            .map_err(|_| DelegationError::Denied)?,
        call_limit: row.call_limit as u32,
        admitted_calls: row.admitted_calls as u32,
        revoked: row.revoked,
    })
}
/// Private store carries the original authenticated evidence, not request-body identity IDs.
struct AdmissionStore<'a> {
    signing: &'a PgSigningStore,
    request: &'a RuntimeAuthentication<'a>,
    principal: &'a RuntimePrincipal,
}
impl AdmissionStore<'_> {
    async fn current(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<Delegation, DelegationError> {
        let principal = authenticate_runtime_tx(tx, self.request, false)
            .await
            .map_err(|error| match error {
                customer_identity_application::protocol::ProtocolError::Unavailable => {
                    DelegationError::Dependency(DependencyError::Unavailable)
                }
                _ => DelegationError::Denied,
            })?;
        if principal.delegation != self.principal.delegation
            || principal.customer != self.principal.customer
            || principal.client != self.principal.client
        {
            return Err(DelegationError::Denied);
        }
        load(tx, self.request.directory, &principal).await
    }
}
impl DelegationPolicy for AdmissionStore<'_> {
    async fn current_binding(&self, id: DelegationId) -> Result<ConsentBinding, DelegationError> {
        if id != self.principal.delegation {
            return Err(DelegationError::Denied);
        }
        let mut tx = self.signing.identities.transaction().await?;
        let result = self.current(&mut tx).await?;
        tx.commit()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(result.binding)
    }
}
impl ExecutionAdmission for AdmissionStore<'_> {
    async fn load(&self, id: DelegationId) -> Result<Delegation, DelegationError> {
        if id != self.principal.delegation {
            return Err(DelegationError::Denied);
        }
        let mut tx = self.signing.identities.transaction().await?;
        let grant = self.current(&mut tx).await?;
        tx.commit()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(grant)
    }
    async fn admit(
        &self,
        expected: &Delegation,
        current: &ConsentBinding,
        scopes: &[String],
        operation: &str,
        digest: &[u8; 32],
        _now: Timestamp,
    ) -> Result<Admission, DelegationError> {
        let mut tx = self.signing.identities.transaction().await?;
        let grant = self.current(&mut tx).await?;
        if grant.id != expected.id || grant.binding != expected.binding || &grant.binding != current
        {
            return Err(DelegationError::Denied);
        }
        grant
            .check(current, scopes, Timestamp::now())
            .map_err(DelegationError::Rule)?;
        let previous:Option<Vec<u8>>=sqlx::query_scalar("SELECT arguments_digest FROM customer_agent_executions WHERE identity_directory_id=$1 AND grant_id=$2 AND operation_key=$3").bind(self.request.directory.as_uuid()).bind(grant.id.as_uuid()).bind(operation).fetch_optional(&mut *tx).await.map_err(|_|DependencyError::Unavailable)?;
        if let Some(previous) = previous {
            if previous != digest {
                return Err(DelegationError::Conflict);
            }
            tx.commit()
                .await
                .map_err(|_| DependencyError::Unavailable)?;
            return Ok(Admission::AlreadyRecorded);
        }
        let execution = Uuid::new_v4();
        sqlx::query("UPDATE customer_agent_grants SET admitted_calls=admitted_calls+1 WHERE identity_directory_id=$1 AND id=$2").bind(self.request.directory.as_uuid()).bind(grant.id.as_uuid()).execute(&mut *tx).await.map_err(|_|DependencyError::Unavailable)?;
        sqlx::query("INSERT INTO customer_agent_executions(identity_directory_id,id,grant_id,agent_id,user_id,operation_key,arguments_digest,action,outcome) VALUES($1,$2,$3,$4,$5,$6,$7,(SELECT action FROM customer_agent_grants WHERE identity_directory_id=$1 AND id=$3),'admitted')").bind(self.request.directory.as_uuid()).bind(execution).bind(grant.id.as_uuid()).bind(grant.binding.agent.as_uuid()).bind(grant.binding.context.owner.id().as_uuid()).bind(operation).bind(digest.as_slice()).execute(&mut *tx).await.map_err(|_|DependencyError::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'agent.execution_admitted',$5)").bind(self.request.directory.as_uuid()).bind(Uuid::new_v4()).bind(self.principal.client.as_uuid()).bind(self.principal.customer.as_uuid()).bind(execution).execute(&mut *tx).await.map_err(|_|DependencyError::Unavailable)?;
        tx.commit()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(Admission::Dispatch)
    }
}
/// Refreshes only after initial authorization, then serializes final admission with
/// revocation. Provider transport cannot choose an owner, calendar, URL or operation.
#[allow(clippy::too_many_arguments)]
pub async fn execute<E: SecretEnvelope, P: OAuthConnectionProvider + ConnectedActionExecutor>(
    signing: &PgSigningStore,
    vault: &PgVaultStore<E>,
    provider: &P,
    request: RuntimeAuthentication<'_>,
    operation: &str,
    start: Timestamp,
    end: Timestamp,
) -> Result<ExecutionResult, ExecutionError> {
    execute_action(
        signing,
        vault,
        provider,
        request,
        operation,
        "calendar.availability.read",
        start,
        end,
    )
    .await
}
/// Executes a server-selected action against the exact consented binding.
#[allow(clippy::too_many_arguments)]
pub async fn execute_action<
    E: SecretEnvelope,
    P: OAuthConnectionProvider + ConnectedActionExecutor,
>(
    signing: &PgSigningStore,
    vault: &PgVaultStore<E>,
    provider: &P,
    request: RuntimeAuthentication<'_>,
    operation: &str,
    action: &str,
    start: Timestamp,
    end: Timestamp,
) -> Result<ExecutionResult, ExecutionError> {
    if action == "calendar.availability.read" {
        validate_window(Timestamp::now(), start, end).map_err(|_| ExecutionError::Invalid)?;
    } else if action != "service.read" {
        return Err(ExecutionError::Invalid);
    }
    if operation.is_empty() || operation.len() > 128 || operation.chars().any(char::is_control) {
        return Err(ExecutionError::Invalid);
    }
    let principal = signing
        .authenticate_runtime(RuntimeAuthentication {
            directory: request.directory,
            access_token: request.access_token,
            audience: request.audience,
            endpoint: request.endpoint,
            proof_scheme: request.proof_scheme,
            dpop: request.dpop,
        })
        .await
        .map_err(|error| match error {
            customer_identity_application::protocol::ProtocolError::Unavailable => {
                ExecutionError::Unavailable
            }
            _ => ExecutionError::Denied,
        })?;
    let expected_action: String = sqlx::query_scalar(
        "SELECT action FROM customer_agent_grants WHERE identity_directory_id=$1 AND id=$2",
    )
    .bind(request.directory.as_uuid())
    .bind(principal.delegation.as_uuid())
    .fetch_one(&signing.identities.pool)
    .await
    .map_err(dep)?;
    if expected_action != action {
        return Err(ExecutionError::Denied);
    }
    use identity_core_application::{
        authentication::input::{AttemptSource, LoginIdentifier},
        ports::authentication::{AttemptError, AttemptLimiter},
    };
    let source = AttemptSource::new(format!("agent:{}", principal.agent.as_uuid()))
        .map_err(|_| ExecutionError::Invalid)?;
    let customer = LoginIdentifier::new(format!("agent-customer:{}", principal.customer.as_uuid()))
        .map_err(|_| ExecutionError::Invalid)?;
    signing
        .identities
        .consume(
            IdentityScope::Application {
                directory_id: request.directory,
            },
            &customer,
            &source,
        )
        .await
        .map_err(|error| match error {
            AttemptError::Denied => ExecutionError::RetryLater,
            AttemptError::Unavailable => ExecutionError::Unavailable,
        })?;
    let store = AdmissionStore {
        signing,
        request: &request,
        principal: &principal,
    };
    let grant = ExecutionAdmission::load(&store, principal.delegation)
        .await
        .map_err(core_error)?;
    grant
        .check(
            &grant.binding,
            std::slice::from_ref(&principal.scope),
            Timestamp::now(),
        )
        .map_err(denied)?;
    let context = VaultContext {
        owner: grant.binding.context,
        connection: grant.binding.connection,
        generation: grant.binding.connection_generation,
    };
    // A duplicate never refreshes or dispatches. Still requires current authority above.
    let digest: [u8; 32] = Sha256::digest(
        if action == "service.read" {
            action.to_owned()
        } else {
            format!("{action}\n{start}\n{end}")
        }
        .as_bytes(),
    )
    .into();
    {
        let mut tx = signing.identities.transaction().await.map_err(dep)?;
        store.current(&mut tx).await.map_err(core_error)?;
        let previous:Option<(Vec<u8>,String)>=sqlx::query_as("SELECT arguments_digest,outcome FROM customer_agent_executions WHERE identity_directory_id=$1 AND grant_id=$2 AND operation_key=$3").bind(request.directory.as_uuid()).bind(principal.delegation.as_uuid()).bind(operation).fetch_optional(&mut *tx).await.map_err(dep)?;
        if let Some((old, status)) = previous {
            if old != digest {
                return Err(ExecutionError::Conflict);
            }
            return Ok(ExecutionResult {
                outcome: if status == "admitted" {
                    "outcome_unknown".into()
                } else {
                    status
                },
                busy: vec![],
                fields: vec![],
            });
        }
    }
    let mut status = refresh_connection(vault, provider, context)
        .await
        .map_err(dep)?;
    for _ in 0..10 {
        if status != RefreshStatus::Busy {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        status = refresh_connection(vault, provider, context)
            .await
            .map_err(dep)?;
    }
    match status {
        RefreshStatus::Ready => {}
        RefreshStatus::ReconnectRequired => return Err(ExecutionError::Reconnect),
        RefreshStatus::Busy | RefreshStatus::RetryLater | RefreshStatus::RateLimited => {
            return Err(ExecutionError::RetryLater);
        }
        _ => return Err(ExecutionError::Denied),
    }
    match authorize_use(
        &store,
        &store,
        &Now,
        principal.delegation,
        std::slice::from_ref(&principal.scope),
        operation,
        &digest,
    )
    .await
    .map_err(core_error)?
    {
        Admission::AlreadyRecorded => {
            return Ok(ExecutionResult {
                outcome: "already_recorded".into(),
                busy: vec![],
                fields: vec![],
            });
        }
        Admission::Dispatch => {}
    }
    let result = match vault.access_after_admission(context).await {
        Ok(token) => {
            if action == "service.read" {
                provider.read(&token).await.map(|fields| (vec![], fields))
            } else {
                provider
                    .availability(&token, Timestamp::now(), start, end)
                    .await
                    .map(|busy| (busy, vec![]))
            }
        }
        Err(error) => Err(error),
    };
    let outcome = if result.is_ok() {
        "succeeded"
    } else {
        "outcome_unknown"
    };
    let completion=async {
        let mut tx=signing.identities.transaction().await?;
        let id:Uuid=sqlx::query_scalar("UPDATE customer_agent_executions SET outcome=$4 WHERE identity_directory_id=$1 AND grant_id=$2 AND operation_key=$3 AND outcome='admitted' RETURNING id").bind(request.directory.as_uuid()).bind(principal.delegation.as_uuid()).bind(operation).bind(outcome).fetch_one(&mut *tx).await.map_err(|_|DependencyError::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,$5,$6)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(principal.client.as_uuid()).bind(principal.customer.as_uuid()).bind(if result.is_ok(){"agent.execution_succeeded"}else{"agent.execution_outcome_unknown"}).bind(id).execute(&mut *tx).await.map_err(|_|DependencyError::Unavailable)?;
        tx.commit().await.map_err(|_|DependencyError::Unavailable)
    }.await;
    if completion.is_err() {
        return Ok(ExecutionResult {
            outcome: "outcome_unknown".into(),
            busy: vec![],
            fields: vec![],
        });
    }
    let (busy, fields) = result.unwrap_or_default();
    Ok(ExecutionResult {
        outcome: outcome.into(),
        busy,
        fields,
    })
}
