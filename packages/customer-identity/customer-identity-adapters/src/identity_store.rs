//! PostgreSQL implementations of the shared authentication/session atomic contracts.
use identity_core_adapters::opaque_token::HmacTokenProtector;
use identity_core_application::{
    authentication::{
        input::{AttemptSource, LoginIdentifier, PasswordHash},
        model::{IdentityState, PasswordSnapshot},
    },
    ports::{
        authentication::{
            AttemptError, AttemptLimiter, CredentialReader, IssueError, IssueSession, SessionIssuer,
        },
        error::DependencyError,
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
        session::SessionReader,
    },
    session::{model::SessionSnapshot, token::SessionToken},
};
use identity_core_domain::{
    credential::{Credential, CredentialId},
    identity::{IdentityId, IdentityRef, IdentityScope},
    session::{Session, SessionId},
};
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use uuid::Uuid;

/// All security mutations share this transaction lock before reading mutable authority.
/// This deliberately favors a simple correct serialization boundary over write throughput.
pub(crate) const SECURITY_LOCK: i64 = 4850184451194605650;
/// Adapter owns only this customer deployment's pool and plane-specific verifiers.
#[derive(Clone)]
pub struct PgIdentityStore {
    /// Independent deployment pool.
    pub(crate) pool: PgPool,
    /// Separate management key.
    admin: Arc<HmacTokenProtector>,
    /// Separate application key; directory scope is also authenticated.
    user: Arc<HmacTokenProtector>,
}
/// Shared infrastructure selected at the composition root.
impl PgIdentityStore {
    /// Injects distinct operator-owned keys; config validates equality and source rules.
    pub fn new(pool: PgPool, admin: &[u8; 32], user: &[u8; 32]) -> Self {
        Self {
            pool,
            admin: Arc::new(HmacTokenProtector::new(admin)),
            user: Arc::new(HmacTokenProtector::new(user)),
        }
    }
    /// Chooses protection by trusted route scope, never from a bearer claim.
    pub(crate) fn protector(&self, scope: IdentityScope) -> &HmacTokenProtector {
        match scope {
            IdentityScope::Management => &self.admin,
            IdentityScope::Application { .. } => &self.user,
        }
    }
    /// Acquires the shared mutation gate; bounded custody operations may occur before commit.
    pub(crate) async fn transaction(&self) -> Result<Transaction<'_, Postgres>, DependencyError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SECURITY_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(tx)
    }
}
/// Directory UUID binding; NULL selects management only in explicit management SQL.
pub(crate) fn directory(scope: IdentityScope) -> Option<Uuid> {
    match scope {
        IdentityScope::Management => None,
        IdentityScope::Application { directory_id } => Some(*directory_id.as_uuid()),
    }
}
/// Stable storage context bound to a specific identity.
pub(crate) fn context(scope: IdentityScope, id: Uuid) -> TokenContext {
    TokenContext {
        scope,
        subject: IdentityId::from_uuid(id),
        purpose: TokenPurpose::Session,
    }
}
/// Password snapshot row, deliberately without Debug/Serialize.
#[derive(sqlx::FromRow)]
struct PasswordRow {
    /// Current product policy permits password-only evidence.
    password_sufficient: bool,
    /// Owning account identifier.
    id: Uuid,
    /// Persisted exact-profile PHC.
    password_hash: String,
    /// Credential revision used by conditional issuance.
    credential_revision: i64,
    /// Account invalidation revision.
    security_revision: i64,
    /// Current eligibility including directory lifecycle and verification.
    eligible: bool,
    /// Relevant directory policy revision (one for administrators).
    policy_revision: i64,
}
/// Constant queries prevent a caller from selecting tables or escaping directory scope.
fn password_query(scope: IdentityScope, by_id: bool) -> String {
    let predicate = if by_id {
        "u.id::text=$2"
    } else {
        "i.normalized_identifier=$2"
    };
    match scope {
        IdentityScope::Management => format!(
            "SELECT true AS password_sufficient,u.id,c.password_hash,c.revision AS credential_revision,u.security_revision,(u.status='active') AS eligible,1::bigint AS policy_revision FROM customer_administrators u JOIN customer_administrator_credentials c ON c.administrator_id=u.id CROSS JOIN LATERAL (SELECT u.normalized_identifier) i WHERE $1::uuid IS NULL AND {predicate}"
        ),
        IdentityScope::Application { .. } => format!(
            "SELECT (d.passwords_allowed AND NOT d.passkey_required AND NOT u.passkey_reauthentication_required) AS password_sufficient,u.id,c.password_hash,c.revision AS credential_revision,u.security_revision,(u.status='active' AND i.verified AND d.status='active') AS eligible,d.revision AS policy_revision FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN customer_user_credentials c ON (c.identity_directory_id,c.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=u.identity_directory_id WHERE u.identity_directory_id=$1 AND {predicate}"
        ),
    }
}
/// Reads same-plane credential and eligibility in one authoritative snapshot.
impl CredentialReader for PgIdentityStore {
    /// Canonical lookup is identical to enrollment and limiter normalization.
    async fn find_password(
        &self,
        scope: IdentityScope,
        login: &LoginIdentifier,
    ) -> Result<Option<PasswordSnapshot>, DependencyError> {
        let row = sqlx::query_as::<_, PasswordRow>(&password_query(scope, false))
            .bind(directory(scope))
            .bind(login.as_str().trim().to_lowercase())
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        row.map(|r| {
            let identity = IdentityRef::new(IdentityId::from_uuid(r.id), scope);
            Ok(PasswordSnapshot {
                credential: Credential::new(CredentialId::from_uuid(r.id), identity),
                hash: PasswordHash::new(r.password_hash)
                    .map_err(|_| DependencyError::InvalidData)?,
                credential_revision: r.credential_revision as u64,
                identity: IdentityState {
                    identity,
                    eligible: r.eligible,
                    security_revision: r.security_revision as u64,
                },
                password_sufficient: r.password_sufficient,
                policy_revision: r.policy_revision as u64,
            })
        })
        .transpose()
    }
}
/// Inserts one allowlisted audit event on the same connection as its mutation.
pub(crate) async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    scope: IdentityScope,
    actor: Uuid,
    action: &'static str,
    target: Uuid,
    revision: i64,
) -> Result<(), DependencyError> {
    match scope {
        IdentityScope::Management => {
            sqlx::query("INSERT INTO customer_administration_audit(id,administrator_id,actor_kind,action,target_id,revision) VALUES ($1,$2,'administrator',$3,$4,$5)").bind(Uuid::new_v4()).bind(actor).bind(action).bind(target).bind(revision).execute(&mut **tx).await.map_err(|_|DependencyError::Unavailable)?;
        }
        IdentityScope::Application { directory_id } => {
            sqlx::query("INSERT INTO customer_identity_audit(identity_directory_id,id,user_id,action,target_id,revision) VALUES ($1,$2,$3,$4,$5,$6)").bind(directory_id.as_uuid()).bind(Uuid::new_v4()).bind(actor).bind(action).bind(target).bind(revision).execute(&mut **tx).await.map_err(|_|DependencyError::Unavailable)?;
        }
    }
    Ok(())
}
/// Rechecks current authority and commits only derived session material plus audit.
impl SessionIssuer for PgIdentityStore {
    /// No credential hash work occurs while holding the mutation lock.
    async fn issue(&self, request: IssueSession<'_>) -> Result<(), IssueError> {
        let scope = request.session.owner().scope();
        let owner = *request.session.owner().id().as_uuid();
        let mut tx = self
            .transaction()
            .await
            .map_err(|_| IssueError::Unavailable)?;
        let row = sqlx::query_as::<_, PasswordRow>(&password_query(scope, true))
            .bind(directory(scope))
            .bind(owner.to_string())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| IssueError::Unavailable)?
            .ok_or(IssueError::Rejected)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| IssueError::Unavailable)?;
        if !row.eligible
            || !row.password_sufficient
            || request.credential_id.as_uuid() != &owner
            || row.credential_revision as u64 != request.credential_revision
            || row.security_revision as u64 != request.security_revision
            || row.policy_revision as u64 != request.policy_revision
            || now < request.session.created_at().as_second()
            || now >= request.session.expires_at().as_second()
        {
            return Err(IssueError::Rejected);
        }
        let verifier = self
            .protector(scope)
            .derive(context(scope, owner), request.token);
        match scope {
            IdentityScope::Management => {
                sqlx::query("INSERT INTO customer_administrator_sessions(id,administrator_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds) VALUES ($1,$2,$3,$4,$5,$6)").bind(request.session.id().as_uuid()).bind(owner).bind(verifier.expose_bytes().as_slice()).bind(row.security_revision).bind(request.session.created_at().as_second()).bind(request.session.expires_at().as_second()).execute(&mut *tx).await.map_err(|_| IssueError::Unavailable)?;
            }
            IdentityScope::Application { directory_id } => {
                sqlx::query("INSERT INTO customer_user_sessions(identity_directory_id,id,user_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds) VALUES ($1,$2,$3,$4,$5,$6,$7)").bind(directory_id.as_uuid()).bind(request.session.id().as_uuid()).bind(owner).bind(verifier.expose_bytes().as_slice()).bind(row.security_revision).bind(request.session.created_at().as_second()).bind(request.session.expires_at().as_second()).execute(&mut *tx).await.map_err(|_| IssueError::Unavailable)?;
            }
        }
        audit(
            &mut tx,
            scope,
            owner,
            "session.issued",
            *request.session.id().as_uuid(),
            1,
        )
        .await
        .map_err(|_| IssueError::Unavailable)?;
        tx.commit().await.map_err(|_| IssueError::Unavailable)
    }
}
/// Session/current identity read model; secret material never leaves this module.
#[derive(sqlx::FromRow)]
pub(crate) struct SessionRow {
    /// Session record ID (never sufficient proof).
    pub id: Uuid,
    /// Scoped owner.
    pub owner: Uuid,
    /// Keyed verifier bytes.
    verifier: Vec<u8>,
    /// Account revision at issuance.
    pub issued_revision: i64,
    /// Account revision now.
    pub current_revision: i64,
    /// Inclusive lifetime start.
    pub created: i64,
    /// Exclusive expiry.
    pub expires: i64,
    /// Explicit revocation flag.
    pub revoked: bool,
    /// Current account/directory eligibility.
    pub eligible: bool,
    /// Administrator initial-credential restriction.
    pub must_rotate: bool,
}
/// Reads a session through an untrusted selector, then verifies the independent bearer.
impl PgIdentityStore {
    /// Supports atomic callers using the same transaction and serialization gate.
    pub(crate) async fn session_row(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: IdentityScope,
        token: &SessionToken,
    ) -> Result<Option<SessionRow>, DependencyError> {
        let Some((selector, secret)) = token.expose_secret().split_once('.') else {
            return Ok(None);
        };
        let Ok(id) = Uuid::parse_str(selector) else {
            return Ok(None);
        };
        let Ok(secret) = SessionToken::new(secret.to_owned()) else {
            return Ok(None);
        };
        let query = match scope {
            IdentityScope::Management => {
                "SELECT s.id,s.administrator_id AS owner,s.token_verifier AS verifier,s.security_revision AS issued_revision,u.security_revision AS current_revision,s.issued_at_seconds AS created,s.expires_at_seconds AS expires,s.revoked,(u.status='active') AS eligible,u.must_rotate_credential AS must_rotate,s.revision FROM customer_administrator_sessions s JOIN customer_administrators u ON u.id=s.administrator_id WHERE $1::uuid IS NULL AND s.id=$2"
            }
            IdentityScope::Application { .. } => {
                "SELECT s.id,s.user_id AS owner,s.token_verifier AS verifier,s.security_revision AS issued_revision,u.security_revision AS current_revision,s.issued_at_seconds AS created,s.expires_at_seconds AS expires,s.revoked,(u.status='active' AND d.status='active' AND i.verified) AS eligible,false AS must_rotate,s.revision FROM customer_user_sessions s JOIN customer_users u ON (u.identity_directory_id,u.id)=(s.identity_directory_id,s.user_id) JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=s.identity_directory_id WHERE s.identity_directory_id=$1 AND s.id=$2"
            }
        };
        let Some(mut row) = sqlx::query_as::<_, SessionRow>(query)
            .bind(directory(scope))
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| DependencyError::Unavailable)?
        else {
            return Ok(None);
        };
        let bytes: [u8; 32] = row
            .verifier
            .as_slice()
            .try_into()
            .map_err(|_| DependencyError::InvalidData)?;
        if !self.protector(scope).verify(
            context(scope, row.owner),
            &secret,
            &TokenVerifier::from_bytes(bytes),
        ) {
            return Ok(None);
        }
        if let IdentityScope::Application { directory_id } = scope {
            row.eligible &= crate::session_evidence::evidence(tx, directory_id, row.id)
                .await?
                .1;
        }
        Ok(Some(row))
    }
}
/// Resolves current eligibility and cryptographic evidence, never a cached claim.
impl SessionReader for PgIdentityStore {
    /// A session ID without the matching independent secret yields no identity.
    async fn find_session(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
    ) -> Result<Option<SessionSnapshot>, DependencyError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        let row = self.session_row(&mut tx, scope, token).await?;
        let evidence =
            if let (IdentityScope::Application { directory_id }, Some(row)) = (scope, &row) {
                Some(crate::session_evidence::evidence(&mut tx, directory_id, row.id).await?)
            } else {
                None
            };
        tx.commit()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        row.map(|r| {
            let identity = IdentityRef::new(IdentityId::from_uuid(r.owner), scope);
            let mut session = Session::with_evidence(
                SessionId::from_uuid(r.id),
                identity,
                jiff::Timestamp::from_second(r.created)
                    .map_err(|_| DependencyError::InvalidData)?,
                jiff::Timestamp::from_second(r.expires)
                    .map_err(|_| DependencyError::InvalidData)?,
                evidence
                    .map(|e| e.0)
                    .unwrap_or(identity_core_domain::session::AuthenticationEvidence::Password),
            )
            .map_err(|_| DependencyError::InvalidData)?;
            if r.revoked {
                session.revoke();
            }
            Ok(SessionSnapshot {
                current_evidence: match evidence {
                    Some((value, true)) => Some(value),
                    Some((_, false)) => None,
                    None => Some(identity_core_domain::session::AuthenticationEvidence::Password),
                },
                session,
                identity: IdentityState {
                    identity,
                    eligible: r.eligible,
                    security_revision: r.current_revision as u64,
                },
                issued_security_revision: r.issued_revision as u64,
            })
        })
        .transpose()
    }
}
/// Replica-coordinated fixed-window admission before account lookup or hashing.
impl AttemptLimiter for PgIdentityStore {
    /// Global budget bounds cardinality; scope/identifier/source buckets narrow it.
    async fn consume(
        &self,
        scope: IdentityScope,
        login: &LoginIdentifier,
        source: &AttemptSource,
    ) -> Result<(), AttemptError> {
        let mut tx = self
            .transaction()
            .await
            .map_err(|_| AttemptError::Unavailable)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp())/60)::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| AttemptError::Unavailable)?;
        sqlx::query("DELETE FROM customer_authentication_attempts WHERE window_start<$1")
            .bind(now - 1)
            .execute(&mut *tx)
            .await
            .map_err(|_| AttemptError::Unavailable)?;
        let mut denied = false;
        for (bucket, limit, binding) in [
            ("global".to_string(), 1000, IdentityScope::Management),
            ("scope".to_string(), 200, scope),
            (
                format!("identifier:{}", login.as_str().trim().to_lowercase()),
                10,
                scope,
            ),
            (format!("source:{}", source.as_str()), 50, scope),
        ] {
            let token = SessionToken::new(format!("limiter:{bucket}"))
                .map_err(|_| AttemptError::Unavailable)?;
            let key = self.admin.derive(context(binding, Uuid::nil()), &token);
            let count:i32=sqlx::query_scalar("INSERT INTO customer_authentication_attempts(bucket,window_start,attempts) VALUES ($1,$2,1) ON CONFLICT(bucket) DO UPDATE SET window_start=EXCLUDED.window_start,attempts=CASE WHEN customer_authentication_attempts.window_start=EXCLUDED.window_start THEN LEAST(customer_authentication_attempts.attempts+1,1000000) ELSE 1 END RETURNING attempts").bind(key.expose_bytes().as_slice()).bind(now).fetch_one(&mut *tx).await.map_err(|_| AttemptError::Unavailable)?;
            if count > limit {
                denied = true;
                break;
            }
        }
        tx.commit().await.map_err(|_| AttemptError::Unavailable)?;
        if denied {
            Err(AttemptError::Denied)
        } else {
            Ok(())
        }
    }
}
