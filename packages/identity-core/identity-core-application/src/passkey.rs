//! Transport-independent passkey verification and atomic ceremony contracts.
//!
//! Opaque state is trusted server storage only. It must never be returned to a
//! browser, including in authenticated/encrypted cookies. Public options alone
//! are suitable for browser delivery. Product adapters own admission and policy.

use identity_core_domain::passkey::{Ceremony, CeremonyBinding, CeremonyPurpose};
use std::{fmt, future::Future};

/// Bounded opaque server verification state or persisted public credential.
/// Debug deliberately omits serialized challenge and credential material.
pub struct ServerData(Vec<u8>);
impl ServerData {
    /// Accepts a nonempty internal payload of at most 64 KiB.
    pub fn new(bytes: Vec<u8>) -> Result<Self, PasskeyError> {
        if bytes.is_empty() || bytes.len() > 65_536 {
            return Err(PasskeyError::Invalid);
        }
        Ok(Self(bytes))
    }
    /// Deliberate access for a trusted storage/verifier adapter only.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for ServerData {
    /// Never includes server state in error/debug output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerData([REDACTED])")
    }
}

/// Browser-returned response, bounded and excluded from Debug output.
pub struct CredentialResponse(Vec<u8>);
impl CredentialResponse {
    /// Bounds decoding/cryptographic work before a verifier sees input.
    pub fn new(bytes: Vec<u8>) -> Result<Self, PasskeyError> {
        if bytes.is_empty() || bytes.len() > 65_536 {
            return Err(PasskeyError::Invalid);
        }
        Ok(Self(bytes))
    }
    /// Transient access for the cryptographic verifier, never telemetry.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for CredentialResponse {
    /// Omits assertion/signature and client data.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialResponse([REDACTED])")
    }
}

/// Public browser options paired with state that must remain server-side.
pub struct StartedCeremony {
    /// Serialized public WebAuthn options, never the verification state.
    pub public_options: Vec<u8>,
    /// Opaque verifier state for durable server storage only.
    pub state: ServerData,
}

/// Verified credential returned by the verifier, not yet committed or authoritative.
#[derive(Debug)]
pub struct VerifiedCredential {
    /// Public credential identifier; storage must enforce RP-wide uniqueness.
    pub credential_id: Vec<u8>,
    /// Updated validated public credential data for conditional persistence.
    pub credential: ServerData,
    /// Verified registration/assertion counter; products reject missing evidence
    /// rather than substituting an unverified browser value.
    pub counter: Option<u32>,
    /// Verified backup eligibility, absent when not exposed during registration.
    pub backup_eligible: Option<bool>,
    /// Verified backup state, absent when not exposed during registration.
    pub backup_state: Option<bool>,
}

/// Sanitized failure independent of HTTP, SQL or vendor error content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasskeyError {
    /// Malformed, expired, foreign or invalid cryptographic proof.
    #[error("passkey proof is invalid or unavailable")]
    Invalid,
    /// Current state or policy no longer matches verified state.
    #[error("passkey state changed; restart the operation")]
    StateChanged,
    /// Attempt capacity is exhausted.
    #[error("passkey attempt limit reached")]
    RateLimited,
    /// Required dependency failed; this is never a credential mismatch.
    #[error("passkey operation unavailable")]
    Unavailable,
}

/// Maintained crypto implementation behind transport-independent bounded bytes.
pub trait PasskeyVerifier: Send + Sync {
    /// Creates registration options using an opaque non-PII user handle.
    /// Existing credentials are excluded; product policy has already authorized begin.
    fn start_registration(
        &self,
        user_handle: &[u8; 16],
        account_name: &str,
        display_name: &str,
        existing: &[ServerData],
    ) -> Result<StartedCeremony, PasskeyError>;
    /// Verifies registration against the exact server-owned state.
    fn finish_registration(
        &self,
        response: &CredentialResponse,
        state: &ServerData,
    ) -> Result<VerifiedCredential, PasskeyError>;
    /// Creates assertion options for the eligible scoped credential snapshot.
    fn start_authentication(
        &self,
        credentials: &[ServerData],
    ) -> Result<StartedCeremony, PasskeyError>;
    /// Validates signature, UP/UV and origin/RP/type/challenge binding; returns
    /// updated credential data only for the supplied existing credential.
    fn finish_authentication(
        &self,
        response: &CredentialResponse,
        state: &ServerData,
        credential: &ServerData,
        user_handle: &[u8; 16],
    ) -> Result<VerifiedCredential, PasskeyError>;
}

/// Trusted persistence snapshot; neither this value nor a credential ID grants authority.
#[derive(Debug)]
pub struct CeremonySnapshot {
    /// Immutable begin metadata, checked again at commit.
    pub ceremony: Ceremony,
    /// Server-only verification state.
    pub state: ServerData,
    /// Expected current public credential for assertions, absent for registration.
    pub credential: Option<ServerData>,
    /// Stable non-PII user handle bound to the scoped account.
    pub user_handle: [u8; 16],
    /// Credential generation captured with the snapshot.
    pub credential_revision: u64,
}

/// Product adapter persistence with one security transaction per final transition.
/// Callers must also authorize begin and limit outstanding state before persistence.
pub trait PasskeyStore: Send + Sync {
    /// Post-commit product result, including any newly generated bearer material.
    /// Implementations must not retrieve previously issued secrets from storage.
    type Output: Send;
    /// Authorizes the begin snapshot under current product policy and revisions,
    /// enforces outstanding-ceremony limits, and saves server state atomically.
    /// Nothing is returned to the browser before this commit acknowledges success.
    fn begin(
        &self,
        snapshot: &BeginSnapshot,
        state: &ServerData,
    ) -> impl Future<Output = Result<(), PasskeyError>> + Send;
    /// Loads only an unconsumed server snapshot bound to the trusted current context.
    fn load(
        &self,
        id: &[u8; 16],
        binding: CeremonyBinding,
        credential_id: &[u8],
    ) -> impl Future<Output = Result<CeremonySnapshot, PasskeyError>> + Send;
    /// Consumes a failed browser-bound terminal attempt without credential/session
    /// mutation. Must check stored ownership/browser binding and commit bounded
    /// failure evidence atomically; never consume a foreign caller's ceremony.
    fn reject(
        &self,
        snapshot: &CeremonySnapshot,
        binding: CeremonyBinding,
    ) -> impl Future<Output = Result<(), PasskeyError>> + Send;
    /// Atomically rechecks context, current time/eligibility/policy/credential
    /// revisions, unique ownership and operation authority, consumes ceremony,
    /// updates credential/evidence and commits same-plane audit. Newly issued
    /// bearer material may appear only in the acknowledged post-commit result.
    /// A failed or ambiguous commit must never report success.
    fn commit(
        &self,
        snapshot: &CeremonySnapshot,
        binding: CeremonyBinding,
        verified: &VerifiedCredential,
    ) -> impl Future<Output = Result<Self::Output, PasskeyError>> + Send;
}

/// Product-authorized begin inputs, rechecked by persistence before state is saved.
#[derive(Debug)]
pub struct BeginSnapshot {
    /// Trusted context, CSPRNG-generated selector and bounded lifetime.
    pub ceremony: Ceremony,
    /// Stable opaque owner handle, not an email or display name.
    pub user_handle: [u8; 16],
    /// Friendly authenticator account label; never used as a primary key.
    pub account_name: String,
    /// Friendly authenticator display label; never authentication evidence.
    pub display_name: String,
    /// Scoped current credential snapshots, at most twenty.
    pub credentials: Vec<ServerData>,
}

/// Begins a registration or assertion and returns public options only after the
/// current product-authorized snapshot and server verification state commit.
pub async fn begin<
    V: PasskeyVerifier,
    S: PasskeyStore,
    L: PasskeyAttempts,
    C: crate::ports::clock::Clock,
>(
    verifier: &V,
    store: &S,
    limiter: &L,
    clock: &C,
    snapshot: BeginSnapshot,
) -> Result<Vec<u8>, PasskeyError> {
    let binding = snapshot.ceremony.binding;
    limiter.consume(binding).await?;
    if !snapshot.ceremony.permits(binding, clock.now()) {
        return Err(PasskeyError::Invalid);
    }
    let started = match binding.purpose {
        CeremonyPurpose::Signup | CeremonyPurpose::Enrollment | CeremonyPurpose::Recovery => {
            verifier.start_registration(
                &snapshot.user_handle,
                &snapshot.account_name,
                &snapshot.display_name,
                &snapshot.credentials,
            )?
        }
        CeremonyPurpose::Authentication | CeremonyPurpose::Management => {
            verifier.start_authentication(&snapshot.credentials)?
        }
    };
    if !snapshot.ceremony.permits(binding, clock.now()) {
        return Err(PasskeyError::Invalid);
    }
    store.begin(&snapshot, &started.state).await?;
    Ok(started.public_options)
}

/// Bounded completion inputs. Selectors remain untrusted until stored binding and
/// cryptographic verification agree; neither identifier grants authority.
pub struct CompletePasskey<'a> {
    /// Ceremony lookup selector.
    pub id: &'a [u8; 16],
    /// Current context resolved by the backend.
    pub binding: CeremonyBinding,
    /// Untrusted credential selector for scoped snapshot lookup; empty for registration.
    pub credential_id: &'a [u8],
    /// Transient bounded authenticator response.
    pub response: CredentialResponse,
}

/// Required shared limiter consulted before loading state or doing crypto.
pub trait PasskeyAttempts: Send + Sync {
    /// Consumes replica-wide product/scope/source capacity or fails closed.
    fn consume(
        &self,
        binding: CeremonyBinding,
    ) -> impl Future<Output = Result<(), PasskeyError>> + Send;
}

/// Verifies and conditionally commits one bound ceremony; products deliver any
/// resulting authority through their transaction-aware session/response workflow.
pub async fn complete<
    V: PasskeyVerifier,
    S: PasskeyStore,
    L: PasskeyAttempts,
    C: crate::ports::clock::Clock,
>(
    verifier: &V,
    store: &S,
    limiter: &L,
    clock: &C,
    command: CompletePasskey<'_>,
) -> Result<S::Output, PasskeyError> {
    let CompletePasskey {
        id,
        binding,
        credential_id,
        response,
    } = command;
    if credential_id.len() > 1024 {
        return Err(PasskeyError::Invalid);
    }
    limiter.consume(binding).await?;
    let snapshot = store.load(id, binding, credential_id).await?;
    if snapshot.ceremony.id.as_bytes() != id || !snapshot.ceremony.permits(binding, clock.now()) {
        return Err(PasskeyError::Invalid);
    }
    let verification = match binding.purpose {
        CeremonyPurpose::Signup | CeremonyPurpose::Enrollment | CeremonyPurpose::Recovery => {
            if snapshot.credential.is_some() {
                return Err(PasskeyError::Invalid);
            }
            verifier.finish_registration(&response, &snapshot.state)
        }
        CeremonyPurpose::Authentication | CeremonyPurpose::Management => {
            let credential = snapshot.credential.as_ref().ok_or(PasskeyError::Invalid)?;
            verifier.finish_authentication(
                &response,
                &snapshot.state,
                credential,
                &snapshot.user_handle,
            )
        }
    };
    let verified = match verification {
        Ok(value) => value,
        Err(PasskeyError::Invalid) => {
            store.reject(&snapshot, binding).await?;
            return Err(PasskeyError::Invalid);
        }
        Err(error) => return Err(error),
    };
    if verified.credential_id.is_empty() || verified.credential_id.len() > 1024 {
        return Err(PasskeyError::Invalid);
    }
    if matches!(
        binding.purpose,
        CeremonyPurpose::Authentication | CeremonyPurpose::Management
    ) && verified.credential_id != credential_id
    {
        return Err(PasskeyError::Invalid);
    }
    if !snapshot.ceremony.permits(binding, clock.now()) {
        return Err(PasskeyError::Invalid);
    }
    store.commit(&snapshot, binding, &verified).await
}
