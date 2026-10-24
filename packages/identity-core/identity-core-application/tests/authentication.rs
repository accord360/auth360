//! Contract-driven orchestration tests. The fake's plaintext token matching and
//! deterministic generation are test-only; they are not production adapters and
//! cannot establish real database transaction, timing or cryptographic guarantees.

use identity_core_application::{
    authentication::{
        input::{AttemptSource, InputError, LoginIdentifier, Password, PasswordHash},
        model::{IdentityState, LifetimeError, PasswordSnapshot, SessionLifetime},
        password::{
            AuthenticatePassword, AuthenticatePasswordCommand, AuthenticatePasswordError,
            PasswordAuthentication, PasswordPorts,
        },
    },
    ports::{
        authentication::{
            AttemptError, AttemptLimiter, CredentialReader, IssueError, IssueSession,
            PasswordVerifier, SessionIssuer, SessionMaterial, SessionTokenFactory,
        },
        clock::Clock,
        error::DependencyError,
        session::{RevocationOutcome, RevokeError, RevokeSession, SessionReader, SessionRevoker},
    },
    session::{
        error::ValidateSessionError,
        model::SessionSnapshot,
        revoke::RevokeOwnSession,
        token::{SessionToken, SessionTokenError},
        validate::ValidateSession,
    },
};
use identity_core_domain::{
    credential::{Credential, CredentialId},
    identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope},
    session::{Session, SessionId},
};
use jiff::Timestamp;
use std::sync::Mutex;
use uuid::Uuid;

/// Parses a fixed fixture timestamp.
fn time(value: &str) -> Timestamp {
    value.parse().unwrap()
}
/// Creates a deterministic directory scope.
fn scope(id: u128) -> IdentityScope {
    IdentityScope::Application {
        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(id)),
    }
}
/// Creates a scoped fixture identity.
fn owner() -> IdentityRef {
    IdentityRef::new(IdentityId::from_uuid(Uuid::from_u128(1)), scope(10))
}
/// Creates a deterministic session record identifier.
fn sid(id: u128) -> SessionId {
    SessionId::from_uuid(Uuid::from_u128(id))
}
/// Wraps a fixture bearer token.
fn token(value: &str) -> SessionToken {
    SessionToken::new(value.into()).unwrap()
}
/// Constructs bounded valid credentials for the fixture account.
fn command() -> AuthenticatePasswordCommand {
    AuthenticatePasswordCommand {
        scope: scope(10),
        login: LoginIdentifier::new("member".into()).unwrap(),
        password: Password::new("correct password".into()).unwrap(),
        source: AttemptSource::new("trusted-source".into()).unwrap(),
    }
}

/// Mutation injected after password verification but before issuance commits.
#[derive(Clone, Copy)]
enum Race {
    /// No concurrent change.
    None,
    /// Identity eligibility is withdrawn.
    Suspend,
    /// Credential changes and later returns to an active state.
    Credential,
    /// Policy changes while password-only eligibility appears unchanged.
    Policy,
    /// Existing sessions are invalidated.
    Security,
    /// Credential is revoked.
    RevokeCredential,
}

/// Test-only session record; plaintext token exists only to simulate lookup.
struct Record {
    /// Fake token key; never a model for production persistence.
    token: String,
    /// Session and issuance revision, with current owner state joined on read.
    snapshot: SessionSnapshot,
}

/// Controlled fake dependency state and observable side effects.
struct State {
    /// Current authoritative identity state.
    identity: IdentityState,
    /// Current credential metadata.
    credential: Credential,
    /// Current credential version.
    credential_revision: u64,
    /// Current policy revision.
    policy_revision: u64,
    /// Whether password alone satisfies policy.
    password_sufficient: bool,
    /// Whether credential lookup finds the account.
    known: bool,
    /// Inject inconsistent credential snapshot scope/owner.
    bad_credential_owner: bool,
    /// Inject a session read crossing the scope boundary.
    bad_session_scope: bool,
    /// Operational failure at a named boundary.
    failure: Option<&'static str>,
    /// Limiter rejects capacity before any lookup or hashing.
    denied: bool,
    /// Concurrent change applied at commit.
    race: Race,
    /// Current fake wall time.
    now: Timestamp,
    /// Optional wall time after a delayed read.
    after_read: Option<Timestamp>,
    /// Optional wall time at issuance/revocation transaction.
    transaction_time: Option<Timestamp>,
    /// Observable adapter call order, with no secret values.
    events: Vec<&'static str>,
    /// Persisted fake sessions.
    records: Vec<Record>,
    /// Count of committed authentication/revocation audit transitions.
    audits: usize,
    /// Deterministic generation sequence.
    generated: u128,
}

/// Implements each narrow port independently over controllable test state.
struct Fake(Mutex<State>);

/// Fixture construction and controlled state access.
impl Fake {
    /// Creates an eligible account and no sessions.
    fn new() -> Self {
        Self(Mutex::new(State {
            identity: IdentityState {
                identity: owner(),
                eligible: true,
                security_revision: 1,
            },
            credential: Credential::new(CredentialId::from_uuid(Uuid::from_u128(3)), owner()),
            credential_revision: 1,
            policy_revision: 1,
            password_sufficient: true,
            known: true,
            bad_credential_owner: false,
            bad_session_scope: false,
            failure: None,
            denied: false,
            race: Race::None,
            now: time("2026-01-01T10:00:00Z"),
            after_read: None,
            transaction_time: None,
            events: vec![],
            records: vec![],
            audits: 0,
            generated: 0,
        }))
    }
    /// Runs a short fixture mutation without retaining a lock across await.
    fn edit(&self, mutate: impl FnOnce(&mut State)) {
        mutate(&mut self.0.lock().unwrap());
    }
    /// Adds a session fixture with current or deliberately stale issuance metadata.
    fn add_session(&self, id: u128, bearer: &str, who: IdentityRef) {
        self.edit(|s| {
            s.records.push(Record {
                token: bearer.into(),
                snapshot: SessionSnapshot {
                    current_evidence: Some(
                        identity_core_domain::session::AuthenticationEvidence::Password,
                    ),
                    session: Session::new(
                        sid(id),
                        who,
                        time("2026-01-01T10:00:00Z"),
                        time("2026-01-01T11:00:00Z"),
                    )
                    .unwrap(),
                    identity: IdentityState {
                        identity: who,
                        eligible: true,
                        security_revision: s.identity.security_revision,
                    },
                    issued_security_revision: s.identity.security_revision,
                },
            })
        });
    }
    /// Exercises the real login use case using this fixture's independent port implementations.
    async fn login(
        &self,
        request: AuthenticatePasswordCommand,
    ) -> Result<PasswordAuthentication, AuthenticatePasswordError> {
        AuthenticatePassword::new(
            PasswordPorts {
                credentials: self,
                passwords: self,
                attempts: self,
                tokens: self,
                sessions: self,
                clock: self,
            },
            SessionLifetime::from_seconds(3600).unwrap(),
        )
        .execute(request)
        .await
    }
}

/// Test clock reading controlled fixture time.
impl Clock for Fake {
    /// Returns current fake time without consulting the host clock.
    fn now(&self) -> Timestamp {
        self.0.lock().unwrap().now
    }
}
/// Credential reader enforcing directory lookup, with explicit corrupt-adapter injection.
impl CredentialReader for Fake {
    /// Returns a new secret wrapper instead of making production secrets Clone.
    async fn find_password(
        &self,
        requested: IdentityScope,
        login: &LoginIdentifier,
    ) -> Result<Option<PasswordSnapshot>, DependencyError> {
        let mut s = self.0.lock().unwrap();
        s.events.push("lookup");
        if s.failure == Some("lookup") {
            return Err(DependencyError::Unavailable);
        }
        if !s.known || requested != s.identity.identity.scope() || login.as_str() != "member" {
            return Ok(None);
        }
        let identity = if s.bad_credential_owner {
            IdentityState {
                identity: IdentityRef::new(owner().id(), scope(20)),
                ..s.identity
            }
        } else {
            s.identity
        };
        Ok(Some(PasswordSnapshot {
            credential: s.credential,
            hash: PasswordHash::new("fixture-hash".into()).unwrap(),
            credential_revision: s.credential_revision,
            identity,
            password_sufficient: s.password_sufficient,
            policy_revision: s.policy_revision,
        }))
    }
}
/// Test-only password comparison; no real cryptographic claim is made.
impl PasswordVerifier for Fake {
    /// Records verification and supplies controlled success or operational failure.
    async fn verify(&self, password: &Password, _: &PasswordHash) -> Result<bool, DependencyError> {
        let mut s = self.0.lock().unwrap();
        s.events.push("verify");
        if s.failure == Some("verify") {
            return Err(DependencyError::InvalidData);
        }
        Ok(password.expose_secret() == "correct password")
    }
    /// Records that unknown accounts follow the dummy path.
    async fn verify_dummy(&self, _: &Password) -> Result<(), DependencyError> {
        let mut s = self.0.lock().unwrap();
        s.events.push("dummy");
        if s.failure == Some("dummy") {
            return Err(DependencyError::Unavailable);
        }
        Ok(())
    }
}
/// Capacity gate with explicit failure and denial modes.
impl AttemptLimiter for Fake {
    /// Records the gate before any expensive operation.
    async fn consume(
        &self,
        _: IdentityScope,
        _: &LoginIdentifier,
        _: &AttemptSource,
    ) -> Result<(), AttemptError> {
        let mut s = self.0.lock().unwrap();
        s.events.push("limit");
        if s.failure == Some("limit") {
            return Err(AttemptError::Unavailable);
        }
        if s.denied {
            return Err(AttemptError::Denied);
        }
        Ok(())
    }
}
/// Deterministic generator only suitable for these tests.
impl SessionTokenFactory for Fake {
    /// Generates a unique fixture value or injects randomness failure.
    fn generate(&self) -> Result<SessionMaterial, DependencyError> {
        let mut s = self.0.lock().unwrap();
        s.events.push("generate");
        if s.failure == Some("generate") {
            return Err(DependencyError::Unavailable);
        }
        s.generated += 1;
        Ok(SessionMaterial {
            id: sid(100 + s.generated),
            token: token(&format!("fixture-token-{}", s.generated)),
        })
    }
}
/// Simulates conditional session/audit persistence under one mutex.
impl SessionIssuer for Fake {
    /// Rechecks current security state after injecting the requested race.
    async fn issue(&self, request: IssueSession<'_>) -> Result<(), IssueError> {
        let mut s = self.0.lock().unwrap();
        s.events.push("issue");
        match s.race {
            Race::None => {}
            Race::Suspend => s.identity.eligible = false,
            Race::Credential => s.credential_revision += 1,
            Race::Policy => s.policy_revision += 1,
            Race::Security => s.identity.security_revision += 1,
            Race::RevokeCredential => s.credential.revoke(),
        }
        if request.session.owner() != s.identity.identity
            || request.session.owner() != s.credential.owner()
            || request.credential_id != s.credential.id()
            || !s.identity.eligible
            || !s.credential.is_active()
            || !s.password_sufficient
            || request.credential_revision != s.credential_revision
            || request.security_revision != s.identity.security_revision
            || request.policy_revision != s.policy_revision
            || !request
                .session
                .is_valid_at(s.transaction_time.unwrap_or(s.now))
        {
            return Err(IssueError::Rejected);
        }
        if s.failure == Some("issue") || s.failure == Some("audit") {
            return Err(IssueError::Unavailable);
        }
        if s.records.iter().any(|r| {
            r.snapshot.session.id() == request.session.id()
                || r.token == request.token.expose_secret()
        }) {
            return Err(IssueError::Unavailable);
        }
        let identity = s.identity;
        s.records.push(Record {
            token: request.token.expose_secret().into(),
            snapshot: SessionSnapshot {
                current_evidence: Some(
                    identity_core_domain::session::AuthenticationEvidence::Password,
                ),
                session: request.session.clone(),
                identity,
                issued_security_revision: request.security_revision,
            },
        });
        s.audits += 1;
        Ok(())
    }
}
/// Consistent read simulation with optional delayed/corrupt responses.
impl SessionReader for Fake {
    /// Resolves only a matching token within scope and joins current identity state.
    async fn find_session(
        &self,
        requested: IdentityScope,
        token: &SessionToken,
    ) -> Result<Option<SessionSnapshot>, DependencyError> {
        let mut s = self.0.lock().unwrap();
        s.events.push("read_session");
        if s.failure == Some("read_session") {
            return Err(DependencyError::Unavailable);
        }
        let result = s
            .records
            .iter()
            .find(|r| {
                r.token == token.expose_secret()
                    && (r.snapshot.session.owner().scope() == requested || s.bad_session_scope)
            })
            .map(|r| {
                let mut result = r.snapshot.clone();
                if result.session.owner() == s.identity.identity {
                    result.identity = s.identity;
                }
                result
            });
        if let Some(now) = s.after_read {
            s.now = now;
        }
        Ok(result)
    }
}
/// One-lock authority and mutation simulation, not a real database proof.
impl SessionRevoker for Fake {
    /// Rejects stale actors/foreign targets before committing state and audit together.
    async fn revoke(&self, request: RevokeSession<'_>) -> Result<RevocationOutcome, RevokeError> {
        let mut s = self.0.lock().unwrap();
        s.events.push("revoke");
        let actor = s
            .records
            .iter()
            .find(|r| {
                r.token == request.actor_token.expose_secret()
                    && r.snapshot.session.owner().scope() == request.scope
            })
            .ok_or(RevokeError::InvalidActor)?;
        if actor.snapshot.session.owner() != s.identity.identity
            || !s.identity.eligible
            || actor.snapshot.issued_security_revision != s.identity.security_revision
            || !actor.snapshot.session.is_valid_at(request.observed_at)
            || !actor
                .snapshot
                .session
                .is_valid_at(s.transaction_time.unwrap_or(s.now))
        {
            return Err(RevokeError::InvalidActor);
        }
        let who = actor.snapshot.session.owner();
        let index = s
            .records
            .iter()
            .position(|r| {
                r.snapshot.session.id() == request.target && r.snapshot.session.owner() == who
            })
            .ok_or(RevokeError::TargetUnavailable)?;
        if s.records[index].snapshot.session.is_revoked() {
            return Ok(RevocationOutcome::AlreadyRevoked);
        }
        if s.failure == Some("revoke") || s.failure == Some("audit") {
            return Err(RevokeError::Unavailable);
        }
        s.records[index].snapshot.session.revoke();
        s.audits += 1;
        Ok(RevocationOutcome::Revoked)
    }
}

/// Secret wrappers reject empty/oversized UTF-8 while preserving exact valid input.
#[test]
fn inputs_are_bounded_and_redacted() {
    assert!(matches!(
        Password::new(String::new()),
        Err(InputError::Empty)
    ));
    assert!(matches!(
        Password::new("é".repeat(513)),
        Err(InputError::TooLong)
    ));
    assert!(Password::new("é".repeat(512)).is_ok());
    assert!(LoginIdentifier::new("x".repeat(1024)).is_ok());
    assert!(matches!(
        LoginIdentifier::new("x".repeat(1025)),
        Err(InputError::TooLong)
    ));
    assert!(matches!(
        AttemptSource::new(String::new()),
        Err(InputError::Empty)
    ));
    assert!(matches!(
        AttemptSource::new("x".repeat(1025)),
        Err(InputError::TooLong)
    ));
    assert!(matches!(
        PasswordHash::new(String::new()),
        Err(InputError::Empty)
    ));
    assert!(matches!(
        PasswordHash::new("x".repeat(4097)),
        Err(InputError::TooLong)
    ));
    assert!(matches!(
        SessionToken::new(String::new()),
        Err(SessionTokenError::Empty)
    ));
    assert!(matches!(
        SessionToken::new("x".repeat(4097)),
        Err(SessionTokenError::TooLong)
    ));
    assert!(SessionToken::new("x".repeat(4096)).is_ok());
    let password = Password::new(" secret ".into()).unwrap();
    let bearer = token(" bearer ");
    let hash = PasswordHash::new("encoded-secret".into()).unwrap();
    assert_eq!(password.expose_secret(), " secret ");
    assert_eq!(bearer.expose_secret(), " bearer ");
    assert_eq!(
        LoginIdentifier::new(" member ".into()).unwrap().as_str(),
        " member "
    );
    assert!(!format!("{password:?} {bearer:?} {hash:?} {:?}", command()).contains("secret"));
    assert!(!format!("{:?}", command()).contains("correct password"));
}

/// Session configuration uses fixed bounded durations and checked arithmetic.
#[test]
fn lifetime_rejects_invalid_bounds_and_overflow() {
    for seconds in [-1, 0, SessionLifetime::MAX_SECONDS + 1] {
        assert_eq!(
            SessionLifetime::from_seconds(seconds),
            Err(LifetimeError::Invalid)
        );
    }
    assert!(SessionLifetime::from_seconds(SessionLifetime::MAX_SECONDS).is_ok());
    assert_eq!(
        SessionLifetime::from_seconds(1)
            .unwrap()
            .expires_at(Timestamp::MAX),
        Err(LifetimeError::Overflow)
    );
}

/// Successful login follows dependency order and produces usable scoped metadata.
#[tokio::test]
async fn login_commits_then_validates_and_redacts_result() {
    let fake = Fake::new();
    let result = fake.login(command()).await.unwrap();
    assert_eq!(result.principal().identity(), owner());
    assert_eq!(
        result.principal().expires_at(),
        time("2026-01-01T11:00:00Z")
    );
    assert!(!format!("{result:?}").contains(result.token().expose_secret()));
    fake.edit(|s| {
        assert_eq!(s.events, ["limit", "lookup", "verify", "generate", "issue"]);
        assert_eq!(s.audits, 1);
        assert_eq!(s.records.len(), 1);
    });
    let validated = ValidateSession::new(&fake, &fake)
        .execute(scope(10), result.token())
        .await
        .unwrap();
    assert_eq!(validated.session_id(), result.principal().session_id());
    assert!(
        ValidateSession::new(&fake, &fake)
            .execute(IdentityScope::Management, result.token())
            .await
            .is_err()
    );
    assert!(
        ValidateSession::new(&fake, &fake)
            .execute(scope(20), result.token())
            .await
            .is_err()
    );
    assert!(
        ValidateSession::new(&fake, &fake)
            .execute(
                scope(10),
                &token(&result.principal().session_id().as_uuid().to_string())
            )
            .await
            .is_err()
    );
    let independent = Fake::new();
    assert!(
        ValidateSession::new(&independent, &independent)
            .execute(scope(10), result.token())
            .await
            .is_err()
    );
}

/// Unknown and mismatching accounts share a result, with dummy work only for unknowns.
#[tokio::test]
async fn unknown_and_wrong_password_have_same_failure() {
    let unknown = Fake::new();
    unknown.edit(|s| s.known = false);
    assert_eq!(
        unknown.login(command()).await.unwrap_err(),
        AuthenticatePasswordError::InvalidCredentials
    );
    unknown.edit(|s| {
        assert_eq!(s.events, ["limit", "lookup", "dummy"]);
        assert!(s.records.is_empty());
    });
    let wrong = Fake::new();
    let mut request = command();
    request.password = Password::new("wrong".into()).unwrap();
    assert_eq!(
        wrong.login(request).await.unwrap_err(),
        AuthenticatePasswordError::InvalidCredentials
    );
    wrong.edit(|s| assert_eq!(s.events, ["limit", "lookup", "verify"]));
}

/// Every required dependency failure aborts issuance and never leaks a bearer result.
#[tokio::test]
async fn dependency_failures_stop_at_the_failed_boundary() {
    for (failure, expected) in [
        ("limit", vec!["limit"]),
        ("lookup", vec!["limit", "lookup"]),
        ("verify", vec!["limit", "lookup", "verify"]),
        ("generate", vec!["limit", "lookup", "verify", "generate"]),
        (
            "issue",
            vec!["limit", "lookup", "verify", "generate", "issue"],
        ),
        (
            "audit",
            vec!["limit", "lookup", "verify", "generate", "issue"],
        ),
        ("dummy", vec!["limit", "lookup", "dummy"]),
    ] {
        let fake = Fake::new();
        fake.edit(|s| {
            s.failure = Some(failure);
            if failure == "dummy" {
                s.known = false;
            }
        });
        assert_eq!(
            fake.login(command()).await.unwrap_err(),
            AuthenticatePasswordError::Unavailable,
            "{failure}"
        );
        fake.edit(|s| {
            assert_eq!(s.events, expected);
            assert!(s.records.is_empty());
            assert_eq!(s.audits, 0);
        });
    }
    let denied = Fake::new();
    denied.edit(|s| s.denied = true);
    assert_eq!(
        denied.login(command()).await.unwrap_err(),
        AuthenticatePasswordError::RateLimited
    );
    denied.edit(|s| assert_eq!(s.events, ["limit"]));
}

/// Ineligible identities, inactive credentials and additional-factor policies cannot issue sessions.
#[tokio::test]
async fn eligibility_and_policy_are_required() {
    for mode in ["disabled", "revoked", "mfa", "wrong-owner"] {
        let fake = Fake::new();
        fake.edit(|s| match mode {
            "disabled" => s.identity.eligible = false,
            "revoked" => s.credential.revoke(),
            "mfa" => s.password_sufficient = false,
            _ => s.bad_credential_owner = true,
        });
        let expected = match mode {
            "mfa" => AuthenticatePasswordError::AdditionalAuthenticationRequired,
            "wrong-owner" => AuthenticatePasswordError::Unavailable,
            _ => AuthenticatePasswordError::InvalidCredentials,
        };
        assert_eq!(fake.login(command()).await.unwrap_err(), expected);
        fake.edit(|s| {
            assert!(!s.events.contains(&"generate"));
            assert!(s.records.is_empty());
        });
    }
}

/// Stale snapshots are rejected at commit, with no automatic retry or partial audit.
#[tokio::test]
async fn concurrent_security_changes_abort_issuance() {
    for race in [
        Race::Suspend,
        Race::Credential,
        Race::Policy,
        Race::Security,
        Race::RevokeCredential,
    ] {
        let fake = Fake::new();
        fake.edit(|s| s.race = race);
        assert_eq!(
            fake.login(command()).await.unwrap_err(),
            AuthenticatePasswordError::StateChanged
        );
        fake.edit(|s| {
            assert!(s.records.is_empty());
            assert_eq!(s.audits, 0);
            assert_eq!(s.events.iter().filter(|e| **e == "issue").count(), 1);
        });
    }
    let delayed = Fake::new();
    delayed.edit(|s| s.transaction_time = Some(time("2026-01-01T11:00:00Z")));
    assert_eq!(
        delayed.login(command()).await.unwrap_err(),
        AuthenticatePasswordError::StateChanged
    );
    let overflow = Fake::new();
    overflow.edit(|s| s.now = Timestamp::MAX);
    assert_eq!(
        overflow.login(command()).await.unwrap_err(),
        AuthenticatePasswordError::Unavailable
    );
    overflow.edit(|s| assert!(!s.events.contains(&"generate")));
}

/// Validation enforces all current lifecycle and owner constraints, including read delay.
#[tokio::test]
async fn session_validation_rechecks_state_and_time() {
    for mode in [
        "missing",
        "before",
        "expiry",
        "revoked",
        "disabled",
        "stale",
        "scope",
        "owner",
        "unavailable",
        "delayed",
    ] {
        let fake = Fake::new();
        fake.add_session(1, "actor", owner());
        fake.edit(|s| match mode {
            "missing" => s.records.clear(),
            "before" => s.now = time("2026-01-01T09:59:59Z"),
            "expiry" => s.now = time("2026-01-01T11:00:00Z"),
            "revoked" => s.records[0].snapshot.session.revoke(),
            "disabled" => s.identity.eligible = false,
            "stale" => s.identity.security_revision += 1,
            "scope" => s.bad_session_scope = true,
            "owner" => {
                s.records[0].snapshot.identity.identity =
                    IdentityRef::new(IdentityId::from_uuid(Uuid::from_u128(9)), scope(10));
                s.identity.identity = s.records[0].snapshot.identity.identity;
            }
            "unavailable" => s.failure = Some("read_session"),
            "delayed" => s.after_read = Some(time("2026-01-01T11:00:00Z")),
            _ => unreachable!(),
        });
        let result = ValidateSession::new(&fake, &fake)
            .execute(
                if mode == "scope" {
                    scope(20)
                } else {
                    scope(10)
                },
                &token("actor"),
            )
            .await;
        let expected = match mode {
            "disabled" => ValidateSessionError::IdentityNotEligible,
            "unavailable" => ValidateSessionError::Unavailable,
            _ => ValidateSessionError::InvalidSession,
        };
        assert_eq!(result.unwrap_err(), expected, "{mode}");
    }
}

/// Revocation supports own/current sessions, idempotent target handling and no cross-owner access.
#[tokio::test]
async fn revoke_own_sessions_atomically_and_idempotently() {
    let fake = Fake::new();
    fake.add_session(1, "actor", owner());
    fake.add_session(2, "target", owner());
    let use_case = RevokeOwnSession::new(&fake, &fake);
    assert_eq!(
        use_case
            .execute(scope(10), &token("actor"), sid(2))
            .await
            .unwrap(),
        RevocationOutcome::Revoked
    );
    assert_eq!(
        use_case
            .execute(scope(10), &token("actor"), sid(2))
            .await
            .unwrap(),
        RevocationOutcome::AlreadyRevoked
    );
    fake.edit(|s| assert_eq!(s.audits, 1));
    assert!(
        ValidateSession::new(&fake, &fake)
            .execute(scope(10), &token("target"))
            .await
            .is_err()
    );
    assert_eq!(
        use_case
            .execute(scope(10), &token("actor"), sid(1))
            .await
            .unwrap(),
        RevocationOutcome::Revoked
    );
    assert_eq!(
        use_case
            .execute(scope(10), &token("actor"), sid(1))
            .await
            .unwrap_err(),
        RevokeError::InvalidActor
    );
    fake.edit(|s| assert_eq!(s.audits, 2));
}

/// Foreign and absent targets are indistinguishable and all denial/failure paths leave targets untouched.
#[tokio::test]
async fn revocation_denials_do_not_mutate_or_audit() {
    for mode in [
        "missing",
        "foreign",
        "foreign-plane",
        "expired",
        "stale",
        "disabled",
        "revoked",
        "wrong-scope",
        "audit",
        "revoke",
        "delayed",
    ] {
        let fake = Fake::new();
        fake.add_session(1, "actor", owner());
        let target_owner = match mode {
            "foreign" => IdentityRef::new(IdentityId::from_uuid(Uuid::from_u128(9)), scope(10)),
            "foreign-plane" => IdentityRef::new(owner().id(), IdentityScope::Management),
            _ => owner(),
        };
        fake.add_session(2, "target", target_owner);
        fake.edit(|s| match mode {
            "expired" => s.now = time("2026-01-01T11:00:00Z"),
            "stale" => s.identity.security_revision += 1,
            "disabled" => s.identity.eligible = false,
            "revoked" => s.records[0].snapshot.session.revoke(),
            "audit" => s.failure = Some("audit"),
            "revoke" => s.failure = Some("revoke"),
            "delayed" => s.transaction_time = Some(time("2026-01-01T11:00:00Z")),
            _ => {}
        });
        let result = RevokeOwnSession::new(&fake, &fake)
            .execute(
                if mode == "wrong-scope" {
                    scope(20)
                } else {
                    scope(10)
                },
                &token("actor"),
                if mode == "missing" { sid(99) } else { sid(2) },
            )
            .await;
        let expected = match mode {
            "missing" | "foreign" | "foreign-plane" => RevokeError::TargetUnavailable,
            "audit" | "revoke" => RevokeError::Unavailable,
            _ => RevokeError::InvalidActor,
        };
        assert_eq!(result.unwrap_err(), expected, "{mode}");
        fake.edit(|s| {
            assert!(!s.records[1].snapshot.session.is_revoked());
            assert_eq!(s.audits, 0);
        });
    }
}

/// External sessions need current method evidence, without any synthetic password.
#[tokio::test]
async fn external_session_evidence_is_current_and_method_bound() {
    use identity_core_domain::session::AuthenticationEvidence;
    let evidence = AuthenticationEvidence::External {
        provider_id: Uuid::from_u128(20),
        link_id: Uuid::from_u128(21),
        provider_revision: 1,
        link_revision: 2,
        policy_revision: 3,
    };
    let fake = Fake::new();
    fake.add_session(1, "external", owner());
    fake.edit(|s| {
        let snapshot = &mut s.records[0].snapshot;
        let old = &snapshot.session;
        snapshot.session = Session::with_evidence(
            old.id(),
            old.owner(),
            old.created_at(),
            old.expires_at(),
            evidence,
        )
        .unwrap();
        snapshot.current_evidence = Some(evidence);
    });
    let validated = ValidateSession::new(&fake, &fake)
        .execute(scope(10), &token("external"))
        .await
        .unwrap();
    assert_eq!(validated.evidence(), evidence);
    for current in [
        None,
        Some(AuthenticationEvidence::Password),
        Some(AuthenticationEvidence::External {
            provider_id: Uuid::from_u128(20),
            link_id: Uuid::from_u128(21),
            provider_revision: 2,
            link_revision: 2,
            policy_revision: 3,
        }),
        Some(AuthenticationEvidence::External {
            provider_id: Uuid::from_u128(20),
            link_id: Uuid::from_u128(21),
            provider_revision: 1,
            link_revision: 3,
            policy_revision: 3,
        }),
        Some(AuthenticationEvidence::External {
            provider_id: Uuid::from_u128(20),
            link_id: Uuid::from_u128(21),
            provider_revision: 1,
            link_revision: 2,
            policy_revision: 4,
        }),
    ] {
        fake.edit(|s| s.records[0].snapshot.current_evidence = current);
        assert_eq!(
            ValidateSession::new(&fake, &fake)
                .execute(scope(10), &token("external"))
                .await
                .unwrap_err(),
            ValidateSessionError::InvalidSession
        );
    }
}
