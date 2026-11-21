//! Password login orchestration with conditional session issuance.

use super::{
    input::{AttemptSource, LoginIdentifier, Password},
    model::SessionLifetime,
};
use crate::{
    ports::{
        authentication::{
            AttemptError, AttemptLimiter, CredentialReader, IssueError, IssueSession,
            PasswordVerifier, SessionIssuer, SessionTokenFactory,
        },
        clock::Clock,
    },
    session::{model::AuthenticatedSession, token::SessionToken},
};
use identity_core_domain::{identity::IdentityScope, session::Session};

/// A scoped request whose source and scope must be resolved by the backend.
#[derive(Debug)]
pub struct AuthenticatePasswordCommand {
    /// Trusted deployment-local scope, not a caller-selected authority override.
    pub scope: IdentityScope,
    /// Product-interpreted login identifier.
    pub login: LoginIdentifier,
    /// Submitted password with bounded length and redacted debug formatting.
    pub password: Password,
    /// Trusted rate-limit source bucket supplied by the backend.
    pub source: AttemptSource,
}

/// Sanitized login outcomes, independent of HTTP or persistence error types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthenticatePasswordError {
    /// Unknown identity, wrong password, inactive credential or ineligible identity.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// Correct password does not satisfy the required authentication policy.
    #[error("additional authentication is required")]
    AdditionalAuthenticationRequired,
    /// Authentication capacity has been exhausted.
    #[error("authentication attempt limit reached")]
    RateLimited,
    /// State changed while the password was being verified; caller must start again.
    #[error("authentication state changed")]
    StateChanged,
    /// An operational failure prevented trustworthy completion.
    #[error("authentication unavailable")]
    Unavailable,
}

/// Successfully committed session and bearer value; Debug never prints the token.
#[derive(Debug)]
pub struct PasswordAuthentication {
    /// Safe authenticated metadata; may become stale after this operation.
    principal: AuthenticatedSession,
    /// Original bearer secret returned only after persistence acknowledges commit.
    token: SessionToken,
}

/// Access to the committed authentication result.
impl PasswordAuthentication {
    /// Borrows scoped session metadata without exposing the bearer token.
    pub fn principal(&self) -> &AuthenticatedSession {
        &self.principal
    }
    /// Deliberately borrows the secret wrapper for secure transport delivery.
    pub fn token(&self) -> &SessionToken {
        &self.token
    }
}

/// Injected capabilities for the password use case; no infrastructure is selected.
/// Keeping each capability separate lets adapters implement only their responsibilities.
pub struct PasswordPorts<'a, R, V, L, F, I, C> {
    /// Scoped, consistent credential reader.
    pub credentials: &'a R,
    /// Bounded real and dummy password verifier.
    pub passwords: &'a V,
    /// Required attempt limiter.
    pub attempts: &'a L,
    /// Secure session material generator.
    pub tokens: &'a F,
    /// Conditional transactional session/audit issuer.
    pub sessions: &'a I,
    /// Time source used after expensive verification.
    pub clock: &'a C,
}

/// Authenticates passwords and issues a session only after a conditional commit.
pub struct AuthenticatePassword<'a, R, V, L, F, I, C> {
    /// Narrow injected capabilities.
    ports: PasswordPorts<'a, R, V, L, F, I, C>,
    /// Trusted composition-root configuration, not per-request input.
    lifetime: SessionLifetime,
}

/// Password authentication with explicit dependencies and no global state.
impl<
    'a,
    R: CredentialReader,
    V: PasswordVerifier,
    L: AttemptLimiter,
    F: SessionTokenFactory,
    I: SessionIssuer,
    C: Clock,
> AuthenticatePassword<'a, R, V, L, F, I, C>
{
    /// Injects capabilities and a validated session lifetime.
    pub fn new(ports: PasswordPorts<'a, R, V, L, F, I, C>, lifetime: SessionLifetime) -> Self {
        Self { ports, lifetime }
    }

    /// Verifies password evidence and conditionally commits a new session.
    ///
    /// # Errors
    /// Denies invalid credentials, unmet policy, attempt limits, stale state and
    /// all required dependency failures. No token is returned before commit and
    /// no stale-state retry is performed automatically.
    pub async fn execute(
        &self,
        command: AuthenticatePasswordCommand,
    ) -> Result<PasswordAuthentication, AuthenticatePasswordError> {
        use AuthenticatePasswordError as Error;
        self.ports
            .attempts
            .consume(command.scope, &command.login, &command.source)
            .await
            .map_err(|error| match error {
                AttemptError::Denied => Error::RateLimited,
                AttemptError::Unavailable => Error::Unavailable,
            })?;
        let snapshot = self
            .ports
            .credentials
            .find_password(command.scope, &command.login)
            .await
            .map_err(|_| Error::Unavailable)?;
        let Some(snapshot) = snapshot else {
            self.ports
                .passwords
                .verify_dummy(&command.password)
                .await
                .map_err(|_| Error::Unavailable)?;
            return Err(Error::InvalidCredentials);
        };
        if snapshot.credential.owner().scope() != command.scope
            || snapshot.credential.owner() != snapshot.identity.identity
        {
            return Err(Error::Unavailable);
        }
        let matches = self
            .ports
            .passwords
            .verify(&command.password, &snapshot.hash)
            .await
            .map_err(|_| Error::Unavailable)?;
        if !matches || !snapshot.credential.is_active() || !snapshot.identity.eligible {
            return Err(Error::InvalidCredentials);
        }
        if !snapshot.password_sufficient {
            return Err(Error::AdditionalAuthenticationRequired);
        }
        let now = self.ports.clock.now();
        let expires_at = self
            .lifetime
            .expires_at(now)
            .map_err(|_| Error::Unavailable)?;
        let material = self
            .ports
            .tokens
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let session = Session::new(material.id, snapshot.identity.identity, now, expires_at)
            .map_err(|_| Error::Unavailable)?;
        self.ports
            .sessions
            .issue(IssueSession {
                session: &session,
                token: &material.token,
                credential_id: snapshot.credential.id(),
                credential_revision: snapshot.credential_revision,
                security_revision: snapshot.identity.security_revision,
                policy_revision: snapshot.policy_revision,
            })
            .await
            .map_err(|error| match error {
                IssueError::Rejected => Error::StateChanged,
                IssueError::Unavailable => Error::Unavailable,
            })?;
        Ok(PasswordAuthentication {
            principal: AuthenticatedSession {
                identity: session.owner(),
                session_id: session.id(),
                expires_at: session.expires_at(),
                evidence: session.evidence(),
            },
            token: material.token,
        })
    }
}
