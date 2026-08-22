//! Plane-attributed security audit.
//!
//! The retired `audit.rs` writer keys every event on a Realm and carries Account, Workspace User,
//! and Realm subject actor columns. It cannot express "a management User disabled a Realm User"
//! without borrowing the wrong plane's column, which is exactly the confusion this change exists
//! to remove. This writer replaces it for the new planes.
//!
//! Three properties are load-bearing:
//!
//! * **Atomic.** Every write takes the caller's open transaction. An event is never written
//!   outside the transaction that made the change it describes, so a rolled-back mutation leaves
//!   no event and a recorded event always describes a change that committed (10.1).
//! * **Plane-attributed.** The actor is a management User *or* a Realm User, never both. A Realm
//!   identity touched by a management action appears as the event's target, never as its actor
//!   (10.3, 10.4). `plane_audit_events` enforces the same rule with a CHECK, so a writer bug
//!   fails the insert rather than recording a plane-confused event.
//! * **Allowlisted.** Metadata keys are checked against [`ALLOWED_METADATA_KEYS`] at write time.
//!   The column cannot enforce this and a typed struct alone could not be tested for rejection,
//!   so the allowlist is data and the writer fails closed on anything else (10.6).
//!
//! Not every shape here has a production caller yet: `AuditActor::Realm` awaits a handler with a
//! resolved [`RealmRequestContext`], and `resolve_historical_actor` awaits the auditor-facing
//! surface that will call it. Both are exercised by this module's own tests.
#![allow(dead_code)]

use serde_json::{Map, Value};
use sqlx::{Postgres, Transaction};

use crate::{
    context::{ManagementRequestContext, RealmRequestContext},
    domain::new_id,
    error::KernelError,
};

/// The identity plane an event belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditPlane {
    Management,
    Application,
}

impl AuditPlane {
    fn as_str(self) -> &'static str {
        match self {
            Self::Management => "management",
            Self::Application => "application",
        }
    }
}

/// The result being recorded.
///
/// `Denied` is separate from `Failed` on purpose: an authorization refusal and a validation error
/// are different security signals, and collapsing them loses the one an auditor cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditOutcome {
    Succeeded,
    Failed,
    Denied,
}

impl AuditOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Denied => "denied",
        }
    }
}

/// Who performed the action.
///
/// The two authenticated shapes borrow their plane's request context rather than taking loose
/// identifiers, so a caller cannot assemble a management actor out of Realm data by mistake — the
/// contexts do not convert in either direction.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AuditActor<'a> {
    /// A management User acting inside a Tenant.
    ///
    /// `tenant_id` is the Tenant the action was authorized in, passed explicitly rather than read
    /// from the context's selected Tenant: authorization binds to the Tenant in the request path,
    /// and a standalone Realm administrator acts in no Tenant at all.
    Management {
        context: &'a ManagementRequestContext,
        tenant_id: Option<&'a str>,
    },
    /// A Realm User acting in their own Realm.
    Realm(&'a RealmRequestContext),
    /// A management User acting without a resolved [`ManagementRequestContext`]: signup and first
    /// authentication create the session in the same transaction as the event, so there is no
    /// prior authorization decision to attach a revision to.
    ManagementSession {
        user_id: &'a str,
        /// `None` for an action with no established session, such as an invitation accepted
        /// during the same signup transaction that later creates one.
        session_id: Option<&'a str>,
        tenant_id: Option<&'a str>,
    },
    /// The application-plane mirror of `ManagementSession`: a Realm User acting without a
    /// resolved [`RealmRequestContext`], such as a first authentication or a credential recovery
    /// that establishes no session of its own.
    RealmSession {
        realm_user_id: &'a str,
        session_id: Option<&'a str>,
        realm_id: &'a str,
    },
    /// No authenticated actor: a rejected login, a malformed authorization request. The event
    /// still records its plane, outcome, and target.
    Anonymous(AuditPlane),
}

impl<'a> AuditActor<'a> {
    /// Convenience constructor for the common management case.
    pub(crate) fn management(
        context: &'a ManagementRequestContext,
        tenant_id: Option<&'a str>,
    ) -> Self {
        Self::Management { context, tenant_id }
    }

    /// A management actor identified by session rather than a resolved request context — used
    /// only where the session was created in the same transaction as the event (signup).
    pub(crate) fn management_session(
        user_id: &'a str,
        session_id: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> Self {
        Self::ManagementSession {
            user_id,
            session_id,
            tenant_id,
        }
    }

    /// The application-plane mirror of [`Self::management_session`] — a Realm User acting
    /// without a resolved [`RealmRequestContext`].
    pub(crate) fn realm_session(
        realm_user_id: &'a str,
        session_id: Option<&'a str>,
        realm_id: &'a str,
    ) -> Self {
        Self::RealmSession {
            realm_user_id,
            session_id,
            realm_id,
        }
    }

    fn plane(&self) -> AuditPlane {
        match self {
            Self::Management { .. } | Self::ManagementSession { .. } => AuditPlane::Management,
            Self::Realm(_) | Self::RealmSession { .. } => AuditPlane::Application,
            Self::Anonymous(plane) => *plane,
        }
    }

    /// The authorization revision the decision was made against, when there was one.
    fn authorization_revision(&self) -> Option<i64> {
        match self {
            Self::Management { context, .. } => Some(context.authorization_revision),
            Self::Realm(context) => Some(context.authorization_revision),
            Self::ManagementSession { .. } | Self::RealmSession { .. } | Self::Anonymous(_) => None,
        }
    }
}

/// What the action was performed on.
///
/// `realm_id` and `client_id` are separate columns rather than metadata because they are the two
/// dimensions every Realm-side investigation filters on, and because the table's composite foreign
/// keys use them to reject a Client that belongs to a different Realm.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditTarget<'a> {
    pub(crate) kind: &'a str,
    pub(crate) id: &'a str,
    pub(crate) realm_id: Option<&'a str>,
    pub(crate) client_id: Option<&'a str>,
}

impl<'a> AuditTarget<'a> {
    pub(crate) fn new(kind: &'a str, id: &'a str) -> Self {
        Self {
            kind,
            id,
            realm_id: None,
            client_id: None,
        }
    }

    pub(crate) fn in_realm(mut self, realm_id: &'a str) -> Self {
        self.realm_id = Some(realm_id);
        self
    }

    pub(crate) fn for_client(mut self, client_id: &'a str) -> Self {
        self.client_id = Some(client_id);
        self
    }
}

/// Every metadata key an audit event may carry.
///
/// This list is the allowlist required by the spec. Adding a key is a deliberate act, and the
/// review question for any addition is only ever "can this field carry secret material?".
///
/// Deliberately absent, and rejected by [`AuditMetadata::insert`]: anything naming a credential,
/// password, verifier, hash, secret, token, code, cookie, header, private key, or bootstrap input.
pub(crate) const ALLOWED_METADATA_KEYS: &[&str] = &[
    "algorithm",
    "authentication_method",
    "count",
    "display_name",
    "expires_at",
    "grant_type",
    "group_id",
    "identifier_kind",
    "key_id",
    "mapping_kind",
    "not_before",
    "permission_codes",
    "previous_status",
    "reason",
    "requested_scopes",
    "resource_set_id",
    "revision",
    "role_id",
    "scope_names",
    "session_kind",
    "status",
    "tenant_id",
];

/// Allowlisted, secret-free event detail.
///
/// Construction cannot bypass the allowlist: [`AuditMetadata::insert`] is the only way in, and it
/// rejects any key outside [`ALLOWED_METADATA_KEYS`].
#[derive(Debug, Default, Clone)]
pub(crate) struct AuditMetadata(Map<String, Value>);

impl AuditMetadata {
    pub(crate) fn new() -> Self {
        Self(Map::new())
    }

    /// Records one allowlisted field, rejecting anything else.
    ///
    /// The error is [`KernelError::Internal`] rather than a validation error: a rejected key is a
    /// programming mistake, not something a request can provoke, and the message must not echo the
    /// value that was being recorded.
    pub(crate) fn insert(
        mut self,
        key: &'static str,
        value: impl Into<Value>,
    ) -> Result<Self, KernelError> {
        if !ALLOWED_METADATA_KEYS.contains(&key) {
            return Err(KernelError::Internal);
        }
        self.0.insert(key.to_owned(), value.into());
        Ok(self)
    }

    fn into_value(self) -> Value {
        Value::Object(self.0)
    }
}

/// One audit event, written inside the caller's transaction.
pub(crate) struct AuditEvent<'a> {
    pub(crate) event_type: &'a str,
    pub(crate) outcome: AuditOutcome,
    pub(crate) target: AuditTarget<'a>,
    pub(crate) metadata: AuditMetadata,
    /// Request or trace correlation only. Never a header, cookie, credential, or token.
    pub(crate) correlation_id: Option<&'a str>,
}

impl<'a> AuditEvent<'a> {
    pub(crate) fn new(event_type: &'a str, target: AuditTarget<'a>) -> Self {
        Self {
            event_type,
            outcome: AuditOutcome::Succeeded,
            target,
            metadata: AuditMetadata::new(),
            correlation_id: None,
        }
    }

    pub(crate) fn with_outcome(mut self, outcome: AuditOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    pub(crate) fn with_metadata(mut self, metadata: AuditMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    pub(crate) fn with_correlation(mut self, correlation_id: Option<&'a str>) -> Self {
        self.correlation_id = correlation_id;
        self
    }
}

/// Appends an audit event inside the transaction performing the mutation.
///
/// Taking `&mut Transaction` rather than a pool is the whole guarantee: there is no way to call
/// this outside the mutation's transaction, so audit evidence and the change it describes commit
/// or roll back together. A failure here propagates and aborts the mutation (10.1).
pub(crate) async fn append(
    transaction: &mut Transaction<'_, Postgres>,
    actor: AuditActor<'_>,
    event: AuditEvent<'_>,
) -> Result<(), KernelError> {
    let plane = actor.plane();

    // A management actor never occupies the application columns and vice versa. The table repeats
    // this as a CHECK; keeping the split here means a mistake is a compile-time shape error rather
    // than a runtime constraint violation in production.
    let (actor_user_id, actor_user_session_id, actor_tenant_id) = match actor {
        AuditActor::Management { context, tenant_id } => (
            Some(context.user_id.as_str()),
            Some(context.session_id.as_str()),
            tenant_id,
        ),
        AuditActor::ManagementSession {
            user_id,
            session_id,
            tenant_id,
        } => (Some(user_id), session_id, tenant_id),
        AuditActor::Realm(_) | AuditActor::RealmSession { .. } | AuditActor::Anonymous(_) => {
            (None, None, None)
        }
    };
    let (actor_realm_user_id, actor_realm_user_session_id) = match actor {
        AuditActor::Realm(context) => (
            Some(context.realm_user_id.as_str()),
            Some(context.session_id.as_str()),
        ),
        AuditActor::RealmSession {
            realm_user_id,
            session_id,
            ..
        } => (Some(realm_user_id), session_id),
        AuditActor::Management { .. }
        | AuditActor::ManagementSession { .. }
        | AuditActor::Anonymous(_) => (None, None),
    };

    // An application actor is only representable inside the Realm it belongs to: the table's
    // composite foreign key is `(target_realm_id, actor_realm_user_id)`, so the Realm the event
    // targets and the Realm the actor lives in are the same by construction.
    let target_realm_id = match actor {
        AuditActor::Realm(context) => Some(context.realm_id.as_str()),
        AuditActor::RealmSession { realm_id, .. } => Some(realm_id),
        _ => event.target.realm_id,
    };

    sqlx::query(
        "INSERT INTO plane_audit_events
         (id, plane, event_type, outcome,
          actor_user_id, actor_user_session_id, actor_tenant_id,
          actor_realm_user_id, actor_realm_user_session_id,
          target_kind, target_id, target_realm_id, target_client_id,
          authorization_revision, correlation_id, metadata)
         VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(new_id("pae"))
    .bind(plane.as_str())
    .bind(event.event_type)
    .bind(event.outcome.as_str())
    .bind(actor_user_id)
    .bind(actor_user_session_id)
    .bind(actor_tenant_id)
    .bind(actor_realm_user_id)
    .bind(actor_realm_user_session_id)
    .bind(event.target.kind)
    .bind(event.target.id)
    .bind(target_realm_id)
    .bind(event.target.client_id)
    .bind(actor.authorization_revision())
    .bind(event.correlation_id)
    .bind(event.metadata.into_value())
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The identity a pre-cutover `audit_events` row's actor now maps to.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct HistoricalAttribution {
    pub(crate) new_plane: String,
    pub(crate) new_kind: String,
    pub(crate) new_id: String,
}

/// Resolves a legacy `audit_events` row's actor to the identity that replaced it (10.5).
///
/// `audit_events` predates the separate management and Realm planes; its `actor_account_id`
/// column still names a legacy Account. This never rewrites that row — `audit_events`'s own
/// `audit_events_append_only` trigger already forbids it, and this function only reads. It
/// follows `identity_plane_provenance`, populated once, forward-only, by the backfill migration,
/// to say what the same actor is called now without touching the historical evidence.
///
/// Returns `None` for an event with no account actor, or one whose actor's replacement identity
/// has not been backfilled (a corrective-forward gap, or an event outside this table's window).
pub(crate) async fn resolve_historical_actor(
    pool: &sqlx::PgPool,
    audit_event_id: &str,
) -> Result<Option<HistoricalAttribution>, KernelError> {
    let attribution = sqlx::query_as(
        "SELECT provenance.new_plane, provenance.new_kind, provenance.new_id
         FROM audit_events event
         JOIN identity_plane_provenance provenance
           ON provenance.legacy_kind = 'account'
          AND provenance.legacy_id = event.actor_account_id
         WHERE event.id = $1",
    )
    .bind(audit_event_id)
    .fetch_optional(pool)
    .await?;
    Ok(attribution)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use sqlx::PgPool;

    use super::{
        ALLOWED_METADATA_KEYS, AuditActor, AuditEvent, AuditMetadata, AuditOutcome, AuditPlane,
        AuditTarget, append, resolve_historical_actor,
    };
    use crate::context::{ManagementRequestContext, RealmRequestContext};

    fn management_context() -> ManagementRequestContext {
        ManagementRequestContext {
            user_id: "usr_actor".into(),
            session_id: "uss_actor".into(),
            selected_tenant_id: Some("tnt_actor".into()),
            selected_tenant_mapping_id: Some("tum_actor".into()),
            authorization_revision: 7,
            session_revision: 1,
        }
    }

    fn realm_context() -> RealmRequestContext {
        RealmRequestContext {
            realm_user_id: "rusr_actor".into(),
            session_id: "russ_actor".into(),
            realm_id: "rlm_audit".into(),
            authorization_revision: 3,
            session_revision: 1,
        }
    }

    /// Seeds the identities the audit foreign keys require.
    async fn seed(pool: &PgPool) {
        sqlx::query(
            "INSERT INTO users(id, display_name, status) VALUES('usr_actor', 'Actor', 'active')",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_sessions(
                id, user_id, handle_verifier, csrf_verifier, authentication_method,
                security_revision, authorization_revision, expires_at
             ) VALUES(
                'uss_actor', 'usr_actor', decode(repeat('11', 32), 'hex'),
                decode(repeat('22', 32), 'hex'), 'password', 1, 1, NOW() + INTERVAL '1 hour'
             )",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO tenants(id, slug, name, status)
             VALUES('tnt_actor', 'actor', 'Actor', 'active')",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO realms(id, slug, name, issuer, security_config)
             VALUES('rlm_audit', 'audit', 'Audit', 'https://idp.example.test/realms/audit',
                    '{}'::jsonb)",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO realm_users(id, realm_id, display_name, status)
             VALUES('rusr_actor', 'rlm_audit', 'Realm Actor', 'active')",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO realm_user_sessions(
                id, realm_id, realm_user_id, handle_verifier, authentication_method,
                security_revision, expires_at
             ) VALUES(
                'russ_actor', 'rlm_audit', 'rusr_actor', decode(repeat('33', 32), 'hex'),
                'password', 1, NOW() + INTERVAL '1 hour'
             )",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    /// A management action on a Realm identity is the case the retired writer could not express.
    /// The management User and Tenant are the actor; the Realm User appears only as the target
    /// (10.3).
    #[sqlx::test(migrations = "./migrations")]
    async fn a_management_action_records_the_realm_identity_only_as_its_target(pool: PgPool) {
        seed(&pool).await;
        let context = management_context();
        let mut transaction = pool.begin().await.unwrap();

        append(
            &mut transaction,
            AuditActor::management(&context, Some("tnt_actor")),
            AuditEvent::new(
                "realm_user.disabled",
                AuditTarget::new("realm_user", "rusr_actor").in_realm("rlm_audit"),
            )
            .with_metadata(
                AuditMetadata::new()
                    .insert("previous_status", "active")
                    .unwrap(),
            )
            .with_correlation(Some("req_abc")),
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();

        #[allow(clippy::type_complexity)]
        let (plane, actor_user, actor_tenant, actor_realm_user, target_kind, target_id, revision): (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
            String,
            Option<i64>,
        ) = sqlx::query_as(
            "SELECT plane, actor_user_id, actor_tenant_id, actor_realm_user_id,
                    target_kind, target_id, authorization_revision
             FROM plane_audit_events",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(plane, "management");
        assert_eq!(actor_user.as_deref(), Some("usr_actor"));
        assert_eq!(actor_tenant.as_deref(), Some("tnt_actor"));
        assert_eq!(
            actor_realm_user, None,
            "a Realm identity must never be the actor of a management event"
        );
        assert_eq!(target_kind, "realm_user");
        assert_eq!(target_id, "rusr_actor");
        assert_eq!(revision, Some(7));
    }

    /// The application plane's mirror: a Realm User's own action carries no management attribution
    /// at all, not even the Tenant that happens to own the Realm (10.4).
    #[sqlx::test(migrations = "./migrations")]
    async fn a_realm_action_creates_no_management_attribution(pool: PgPool) {
        seed(&pool).await;
        let context = realm_context();
        let mut transaction = pool.begin().await.unwrap();

        append(
            &mut transaction,
            AuditActor::Realm(&context),
            AuditEvent::new(
                "authorization.consent_granted",
                AuditTarget::new("authorization_interaction", "ait_example"),
            ),
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();

        #[allow(clippy::type_complexity)]
        let (plane, actor_user, actor_session, actor_tenant, actor_realm_user, target_realm): (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT plane, actor_user_id, actor_user_session_id, actor_tenant_id,
                    actor_realm_user_id, target_realm_id
             FROM plane_audit_events",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(plane, "application");
        assert_eq!(actor_realm_user.as_deref(), Some("rusr_actor"));
        assert_eq!(actor_user, None);
        assert_eq!(actor_session, None);
        assert_eq!(
            actor_tenant, None,
            "the Tenant owning the Realm is not a party to an application-plane action"
        );
        // The Realm is derived from the actor's context rather than the caller's target, so an
        // application event cannot be recorded against some other Realm.
        assert_eq!(target_realm.as_deref(), Some("rlm_audit"));
    }

    /// An unauthenticated event — a rejected login — still records plane, outcome, and target.
    #[sqlx::test(migrations = "./migrations")]
    async fn an_anonymous_failure_records_no_actor_and_no_revision(pool: PgPool) {
        seed(&pool).await;
        let mut transaction = pool.begin().await.unwrap();

        append(
            &mut transaction,
            AuditActor::Anonymous(AuditPlane::Application),
            AuditEvent::new(
                "realm_authentication.failed",
                AuditTarget::new("realm", "rlm_audit").in_realm("rlm_audit"),
            )
            .with_outcome(AuditOutcome::Failed)
            .with_metadata(
                AuditMetadata::new()
                    .insert("reason", "invalid_credentials")
                    .unwrap(),
            ),
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();

        let (outcome, actor_user, actor_realm_user, revision): (
            String,
            Option<String>,
            Option<String>,
            Option<i64>,
        ) = sqlx::query_as(
            "SELECT outcome, actor_user_id, actor_realm_user_id, authorization_revision
             FROM plane_audit_events",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(outcome, "failed");
        assert_eq!(actor_user, None);
        assert_eq!(actor_realm_user, None);
        assert_eq!(
            revision, None,
            "an unauthenticated event was not decided against an authorization revision"
        );
    }

    /// The allowlist is the guarantee that audit data cannot carry secret material, so the keys a
    /// leak would most plausibly arrive under are named explicitly here (10.6).
    #[test]
    fn metadata_rejects_every_secret_bearing_key() {
        for key in [
            "password",
            "password_hash",
            "credential",
            "credential_verifier",
            "verifier",
            "secret",
            "client_secret",
            "authorization_code",
            "code_verifier",
            "access_token",
            "refresh_token",
            "id_token",
            "session_verifier",
            "cookie",
            "set_cookie",
            "authorization",
            "authorization_header",
            "private_key",
            "encrypted_private_key",
            "encryption_nonce",
            "bootstrap_identifier",
            "bootstrap_password_verifier",
        ] {
            assert!(
                !ALLOWED_METADATA_KEYS.contains(&key),
                "`{key}` must never be an allowlisted audit metadata key"
            );
            assert!(
                AuditMetadata::new().insert(key, "value").is_err(),
                "`{key}` must be rejected by the metadata allowlist"
            );
        }

        // The allowlist is usable for the things audit legitimately records.
        assert!(
            AuditMetadata::new()
                .insert("status", "disabled")
                .and_then(|metadata| metadata.insert("revision", 4))
                .is_ok()
        );
    }

    /// Audit evidence is part of the mutation, not a side effect of it. A rolled-back transaction
    /// must leave nothing behind (10.1, 10.6).
    #[sqlx::test(migrations = "./migrations")]
    async fn a_rolled_back_mutation_leaves_no_audit_event(pool: PgPool) {
        seed(&pool).await;
        let context = management_context();
        let mut transaction = pool.begin().await.unwrap();

        sqlx::query(
            "UPDATE realm_users SET status='disabled', disabled_at=NOW() WHERE id='rusr_actor'",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        append(
            &mut transaction,
            AuditActor::management(&context, Some("tnt_actor")),
            AuditEvent::new(
                "realm_user.disabled",
                AuditTarget::new("realm_user", "rusr_actor").in_realm("rlm_audit"),
            ),
        )
        .await
        .unwrap();
        transaction.rollback().await.unwrap();

        let events: i64 = sqlx::query_scalar("SELECT count(*) FROM plane_audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(events, 0);
        let status: String =
            sqlx::query_scalar("SELECT status FROM realm_users WHERE id='rusr_actor'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            status, "active",
            "the mutation and its audit evidence roll back together"
        );
    }

    /// Recorded metadata is exactly what was inserted: the writer adds nothing of its own, so the
    /// allowlist cannot be bypassed by the writer itself.
    #[sqlx::test(migrations = "./migrations")]
    async fn recorded_metadata_contains_only_allowlisted_keys(pool: PgPool) {
        seed(&pool).await;
        let context = management_context();
        let mut transaction = pool.begin().await.unwrap();

        append(
            &mut transaction,
            AuditActor::management(&context, Some("tnt_actor")),
            AuditEvent::new(
                "signing_key.generated",
                AuditTarget::new("signing_key", "key_example").in_realm("rlm_audit"),
            )
            .with_metadata(
                AuditMetadata::new()
                    .insert("algorithm", "ES256")
                    .unwrap()
                    .insert("status", "active")
                    .unwrap(),
            ),
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();

        let metadata: Value = sqlx::query_scalar("SELECT metadata FROM plane_audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        let object = metadata.as_object().unwrap();
        assert_eq!(object.len(), 2);
        for key in object.keys() {
            assert!(
                ALLOWED_METADATA_KEYS.contains(&key.as_str()),
                "persisted key `{key}` is outside the allowlist"
            );
        }
    }

    /// Historical attribution follows `identity_plane_provenance` without ever touching the
    /// pre-cutover `audit_events` row it resolves (10.5).
    #[sqlx::test(migrations = "./migrations")]
    async fn a_legacy_audit_event_resolves_to_its_replacement_identity_without_being_rewritten(
        pool: PgPool,
    ) {
        sqlx::query(
            "INSERT INTO realms(id, slug, name, issuer, security_config)
             VALUES('rlm_legacy', 'legacy', 'Legacy', 'https://idp.example.test/realms/legacy',
                    '{}'::jsonb)",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Simulates what the backfill migration actually produced before cleanup dropped
        // `accounts`: a replacement management User recorded against the legacy Account it came
        // from. `audit_events.actor_account_id` carries no foreign key after cleanup, so the
        // legacy id below is now an opaque historical value rather than a live reference.
        sqlx::query(
            "INSERT INTO identity_plane_provenance(legacy_kind, legacy_id, new_plane, new_kind, new_id)
             VALUES('account', 'acc_legacy', 'management', 'user', 'usr_legacy')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO audit_events(id, realm_id, event_type, object_type, object_id, outcome,
                                        actor_account_id)
             VALUES('aev_legacy', 'rlm_legacy', 'client.created', 'client', 'cli_legacy',
                     'success', 'acc_legacy')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let attribution = resolve_historical_actor(&pool, "aev_legacy")
            .await
            .unwrap()
            .expect("a backfilled account resolves to its replacement User");
        assert_eq!(attribution.new_plane, "management");
        assert_eq!(attribution.new_kind, "user");
        assert_eq!(attribution.new_id, "usr_legacy");

        // The event itself is exactly as it was written: resolution is a read, and the table's
        // own trigger refuses to let anything else make it otherwise.
        let unchanged: (String, String) = sqlx::query_as(
            "SELECT event_type, actor_account_id FROM audit_events WHERE id='aev_legacy'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(unchanged, ("client.created".into(), "acc_legacy".into()));
        let rewrite_attempt =
            sqlx::query("UPDATE audit_events SET event_type='tampered' WHERE id='aev_legacy'")
                .execute(&pool)
                .await;
        assert!(
            rewrite_attempt.is_err(),
            "the append-only trigger must refuse any rewrite of historical evidence"
        );

        let unresolvable = resolve_historical_actor(&pool, "aev_nonexistent")
            .await
            .unwrap();
        assert_eq!(unresolvable, None);
    }
}
