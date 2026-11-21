//! Real crypto exercised through the existing login workflow, with test-only storage.
use super::*;
use crate::{clock::SystemClock, session_token::SecureSessionTokenFactory};
use identity_core_application::{
    authentication::{
        input::{AttemptSource, LoginIdentifier},
        model::{IdentityState, PasswordSnapshot, SessionLifetime},
        password::{
            AuthenticatePassword, AuthenticatePasswordCommand, AuthenticatePasswordError,
            PasswordPorts,
        },
    },
    ports::authentication::{
        AttemptError, AttemptLimiter, CredentialReader, IssueError, IssueSession, SessionIssuer,
        SessionMaterial, SessionTokenFactory,
    },
};
use identity_core_domain::{
    credential::{Credential, CredentialId},
    identity::{IdentityId, IdentityRef, IdentityScope},
};
use std::sync::atomic::{AtomicUsize, Ordering};
use uuid::Uuid;

/// Minimal immutable credential fixture and counted fake commits; not a database adapter.
struct Store {
    /// Whether the lookup returns a known account.
    known: bool,
    /// Stored PHC fixture or deliberately corrupt value.
    encoded: &'static str,
    /// Number of simulated issuance commits.
    issued: AtomicUsize,
}
/// Supplies a scoped eligible account snapshot.
impl CredentialReader for Store {
    /// Returns only the requested fixture identity when configured as known.
    async fn find_password(
        &self,
        scope: IdentityScope,
        _: &LoginIdentifier,
    ) -> Result<Option<PasswordSnapshot>, DependencyError> {
        if !self.known {
            return Ok(None);
        }
        let owner = IdentityRef::new(IdentityId::from_uuid(Uuid::from_u128(1)), scope);
        Ok(Some(PasswordSnapshot {
            credential: Credential::new(CredentialId::from_uuid(Uuid::from_u128(2)), owner),
            hash: hash(self.encoded),
            credential_revision: 1,
            identity: IdentityState {
                identity: owner,
                eligible: true,
                security_revision: 1,
            },
            password_sufficient: true,
            policy_revision: 1,
        }))
    }
}
/// Test-only limiter always admits this isolated fixture.
impl AttemptLimiter for Store {
    /// Returns permission to attempt verification without production rate-limit claims.
    async fn consume(
        &self,
        _: IdentityScope,
        _: &LoginIdentifier,
        _: &AttemptSource,
    ) -> Result<(), AttemptError> {
        Ok(())
    }
}
/// Captures commits after real crypto; it does not establish transactional guarantees.
impl SessionIssuer for Store {
    /// Checks session/token shape and counts issuance without retaining the secret.
    async fn issue(&self, request: IssueSession<'_>) -> Result<(), IssueError> {
        assert_eq!(request.token.expose_secret().len(), 43);
        assert_eq!(request.session.owner().scope(), IdentityScope::Management);
        self.issued.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
/// Operational failure injection at the token-generation port.
struct FailedFactory;
/// Mirrors the sanitized entropy failure tested independently at the private RNG seam.
impl SessionTokenFactory for FailedFactory {
    /// Never supplies partial material on generation failure.
    fn generate(&self) -> Result<SessionMaterial, DependencyError> {
        Err(DependencyError::Unavailable)
    }
}
/// Runs unchanged application orchestration with real password verification.
async fn login(
    store: &Store,
    verifier: &Argon2PasswordVerifier,
    input: &str,
    tokens: &impl SessionTokenFactory,
) -> Result<(), AuthenticatePasswordError> {
    AuthenticatePassword::new(
        PasswordPorts {
            credentials: store,
            passwords: verifier,
            attempts: store,
            tokens,
            sessions: store,
            clock: &SystemClock,
        },
        SessionLifetime::from_seconds(3600).unwrap(),
    )
    .execute(AuthenticatePasswordCommand {
        scope: IdentityScope::Management,
        login: LoginIdentifier::new("member".into()).unwrap(),
        password: password(input),
        source: AttemptSource::new("trusted".into()).unwrap(),
    })
    .await
    .map(|result| {
        assert_eq!(result.token().expose_secret().len(), 43);
        assert!(!format!("{result:?}").contains(result.token().expose_secret()));
    })
}
/// Real adapters support successful login and deny wrong/unknown accounts without commits.
#[tokio::test]
async fn real_crypto_login_paths() {
    let verifier = Argon2PasswordVerifier::new(Argon2Config::default())
        .await
        .unwrap();
    for (known, input, expected) in [
        (true, SECRET, Ok(())),
        (
            true,
            "wrong",
            Err(AuthenticatePasswordError::InvalidCredentials),
        ),
        (
            false,
            SECRET,
            Err(AuthenticatePasswordError::InvalidCredentials),
        ),
    ] {
        let store = Store {
            known,
            encoded: FIXTURE,
            issued: AtomicUsize::new(0),
        };
        assert_eq!(
            login(&store, &verifier, input, &SecureSessionTokenFactory).await,
            expected
        );
        assert_eq!(
            store.issued.load(Ordering::SeqCst),
            usize::from(expected.is_ok())
        );
    }
}
/// Corrupt hashes, saturated verification/dummy work and failed generation abort issuance.
#[tokio::test]
async fn crypto_failures_deny_login() {
    let verifier = Argon2PasswordVerifier::new(Argon2Config::new(19456, 2, 1, 1).unwrap())
        .await
        .unwrap();
    let store = Store {
        known: true,
        encoded: FIXTURE,
        issued: AtomicUsize::new(0),
    };
    assert_eq!(
        login(&store, &verifier, SECRET, &FailedFactory).await,
        Err(AuthenticatePasswordError::Unavailable)
    );
    let corrupt = Store {
        encoded: "invalid",
        ..store
    };
    assert_eq!(
        login(&corrupt, &verifier, SECRET, &SecureSessionTokenFactory).await,
        Err(AuthenticatePasswordError::Unavailable)
    );
    assert_eq!(corrupt.issued.load(Ordering::SeqCst), 0);
    let _permit = verifier.pool.permits.clone().try_acquire_owned().unwrap();
    for known in [true, false] {
        let store = Store {
            known,
            encoded: FIXTURE,
            issued: AtomicUsize::new(0),
        };
        assert_eq!(
            login(&store, &verifier, SECRET, &SecureSessionTokenFactory).await,
            Err(AuthenticatePasswordError::Unavailable)
        );
        assert_eq!(store.issued.load(Ordering::SeqCst), 0);
    }
}
