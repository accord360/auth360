//! Random handles, keyed verifiers, timing-safe comparison, and one-time
//! consumption.
//!
//! Auth360 never stores a session handle, authorization code, refresh token,
//! invitation token, or recovery token. It stores a keyed digest — a *verifier* —
//! and compares a presented handle by recomputing the digest. A database read
//! therefore yields nothing usable, and comparison is constant-time so a
//! verifier cannot be recovered a byte at a time.
//!
//! Every digest is domain-separated by [`DigestPurpose`] *and* by
//! [`AuthPlane`](super::AuthPlane). Two identical handle strings used for
//! different purposes, or in different planes, produce unrelated verifiers, so a
//! management session handle cannot resolve a Realm session and an authorization
//! code cannot be replayed as a refresh token.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::AuthPlane;
use crate::config::SecretKey;
use crate::error::KernelError;

/// What a keyed digest is for.
///
/// Purposes are a closed set with stable labels: the label is mixed into the
/// digest, so renaming one silently invalidates every verifier already stored
/// under it. Add a variant rather than reusing a near-enough one — reuse is what
/// makes one credential type replayable as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DigestPurpose {
    /// A server-side login session handle.
    Session,
    /// A login identifier, digested for throttle bucketing rather than storage.
    LoginIdentifier,
    /// The client-side source of an attempt, digested for throttle bucketing.
    AttemptSource,
    /// A one-time email verification token for signup.
    SignupToken,
    /// A one-time invitation token.
    InvitationToken,
    /// A one-time credential recovery token.
    RecoveryToken,
    /// An opaque handle continuing a hosted authorization interaction.
    AuthorizationInteraction,
    /// A single-use OAuth authorization code.
    AuthorizationCode,
    /// One rotation of an opaque refresh token.
    RefreshToken,
    /// A management CSRF token bound to a session.
    CsrfToken,
    FederationState,
    FederationBrowser,
    FederationPkce,
    FederationNonce,
}

impl DigestPurpose {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Session => b"session",
            Self::LoginIdentifier => b"login-identifier",
            Self::AttemptSource => b"attempt-source",
            Self::SignupToken => b"signup-token",
            Self::InvitationToken => b"invitation-token",
            Self::RecoveryToken => b"recovery-token",
            Self::AuthorizationInteraction => b"authorization-interaction",
            Self::AuthorizationCode => b"authorization-code",
            Self::RefreshToken => b"refresh-token",
            Self::CsrfToken => b"csrf-token",
            Self::FederationState => b"federation-state",
            Self::FederationBrowser => b"federation-browser",
            Self::FederationPkce => b"federation-pkce",
            Self::FederationNonce => b"federation-nonce",
        }
    }
}

/// Bytes of entropy in a generated handle. 256 bits, so a handle is not
/// guessable and does not need a lockout to be safe against brute force.
const HANDLE_ENTROPY_BYTES: usize = 32;

/// Generates an opaque handle to hand to a client exactly once.
///
/// The prefix is cosmetic — it makes a leaked value identifiable in a bug report
/// — and is not security-relevant, because the entropy after it is what is
/// verified. The value is returned only here; afterwards only its digest exists.
pub(crate) fn generate_handle(
    random: &mut dyn FnMut(&mut [u8]) -> Result<(), KernelError>,
    prefix: &str,
) -> Result<String, KernelError> {
    let mut bytes = [0_u8; HANDLE_ENTROPY_BYTES];
    random(&mut bytes)?;
    Ok(format!("{prefix}.{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Computes the stored verifier for a handle.
///
/// The plane label and purpose label are both mixed in ahead of the value, each
/// followed by a zero byte so that no concatenation of a different plane and
/// purpose can produce the same input. Without that separator,
/// `("managementsession", v)` and `("management", "session", v)` would collide.
pub(crate) fn keyed_digest(
    key: &SecretKey,
    plane: AuthPlane,
    purpose: DigestPurpose,
    value: &[u8],
) -> Result<Vec<u8>, KernelError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.expose_to_crypto())
        .map_err(|_| KernelError::Internal)?;
    mac.update(plane.label().as_bytes());
    mac.update(&[0]);
    mac.update(purpose.label());
    mac.update(&[0]);
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compares two verifiers in constant time.
///
/// A byte-wise `==` on a digest leaks how many leading bytes matched, which is
/// enough to forge a verifier against a server that will answer repeatedly.
/// Unequal lengths return false without comparing, which leaks only the length
/// of a value the caller already supplied.
pub(crate) fn verifiers_match(presented: &[u8], stored: &[u8]) -> bool {
    if presented.len() != stored.len() {
        return false;
    }
    presented.ct_eq(stored).into()
}

/// The lifecycle state shared by every one-time secret Auth360 issues.
///
/// Modelled as one type because the rule is identical for sessions, codes,
/// tokens, invitations, and interactions: a secret is usable only while it has
/// not expired, not been revoked, and — when single-use — not been consumed.
/// Getting this wrong in one place is a replay vulnerability, so it is decided
/// here rather than in each handler's `WHERE` clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SecretLifecycle {
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) revoked_at: Option<DateTime<Utc>>,
    pub(crate) consumed_at: Option<DateTime<Utc>>,
}

/// Why a presented secret was refused.
///
/// This is for audit and for choosing internal behavior — a replayed
/// authorization code must revoke its refresh family, an expired one must not.
/// It is never returned to a caller: the public response is bounded regardless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretRefusal {
    Expired,
    Revoked,
    /// Presented a second time. For a refresh token this must revoke the whole
    /// family, because it means either a leak or a race.
    Replayed,
}

impl SecretLifecycle {
    /// Whether the secret may be used now.
    pub(crate) fn is_live(&self, now: DateTime<Utc>) -> bool {
        self.refusal(now).is_none()
    }

    /// Checks usability, reporting the first disqualifying condition.
    ///
    /// Replay is checked before expiry so that a replayed secret that has also
    /// expired is still treated as a replay — the leak matters more than the
    /// clock.
    pub(crate) fn refusal(&self, now: DateTime<Utc>) -> Option<SecretRefusal> {
        if self.consumed_at.is_some() {
            Some(SecretRefusal::Replayed)
        } else if self.revoked_at.is_some() {
            Some(SecretRefusal::Revoked)
        } else if self.expires_at <= now {
            Some(SecretRefusal::Expired)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AuthPlane, DigestPurpose, SecretLifecycle, SecretRefusal, generate_handle, keyed_digest,
        verifiers_match,
    };
    use crate::config::SecretKey;
    use chrono::{Duration, TimeZone, Utc};

    fn key() -> SecretKey {
        SecretKey::for_tests(41)
    }

    fn now() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 8, 17, 12, 0, 0).unwrap()
    }

    fn digest(plane: AuthPlane, purpose: DigestPurpose, value: &str) -> Vec<u8> {
        keyed_digest(&key(), plane, purpose, value.as_bytes()).expect("digest")
    }

    /// The load-bearing separation property: one handle string yields unrelated
    /// verifiers per plane, so a management session handle presented to the Realm
    /// session store matches nothing.
    #[test]
    fn identical_handles_produce_unrelated_verifiers_across_planes() {
        let handle = "acs.the-same-handle-bytes";
        let management = digest(AuthPlane::Management, DigestPurpose::Session, handle);
        let application = digest(AuthPlane::Application, DigestPurpose::Session, handle);

        assert_ne!(management, application);
        assert!(!verifiers_match(&management, &application));

        // And each is stable, or sessions would break on every request.
        assert_eq!(
            management,
            digest(AuthPlane::Management, DigestPurpose::Session, handle)
        );
    }

    /// One credential type must not be replayable as another even inside a
    /// plane: an authorization code presented as a refresh token must not match.
    #[test]
    fn every_purpose_is_domain_separated() {
        let value = "the-same-secret-bytes";
        let purposes = [
            DigestPurpose::Session,
            DigestPurpose::LoginIdentifier,
            DigestPurpose::AttemptSource,
            DigestPurpose::SignupToken,
            DigestPurpose::InvitationToken,
            DigestPurpose::RecoveryToken,
            DigestPurpose::AuthorizationInteraction,
            DigestPurpose::AuthorizationCode,
            DigestPurpose::RefreshToken,
            DigestPurpose::CsrfToken,
            DigestPurpose::FederationState,
            DigestPurpose::FederationBrowser,
            DigestPurpose::FederationPkce,
            DigestPurpose::FederationNonce,
        ];

        let mut digests: Vec<(Vec<u8>, DigestPurpose)> = Vec::new();
        for purpose in purposes {
            let computed = digest(AuthPlane::Application, purpose, value);
            for (existing, existing_purpose) in &digests {
                assert!(
                    !verifiers_match(&computed, existing.as_slice()),
                    "{purpose:?} and {existing_purpose:?} collide"
                );
            }
            digests.push((computed, purpose));
        }
        assert_eq!(digests.len(), purposes.len());
    }

    /// The zero-byte separators exist so that no rearrangement of plane and
    /// purpose labels can be made to collide by concatenation.
    #[test]
    fn label_boundaries_cannot_be_forged_by_concatenation() {
        // "management" + "session" + value must not equal a digest of a value
        // that happens to begin with those labels.
        let direct = digest(AuthPlane::Management, DigestPurpose::Session, "value");
        let smuggled = digest(
            AuthPlane::Management,
            DigestPurpose::Session,
            "sessionvalue",
        );
        assert!(!verifiers_match(&direct, &smuggled));
    }

    #[test]
    fn verifier_comparison_rejects_mismatched_lengths_and_near_misses() {
        let stored = digest(AuthPlane::Management, DigestPurpose::Session, "handle");
        assert!(verifiers_match(&stored, &stored));

        // A truncated prefix must not match, which is what a naive
        // `starts_with` comparison would allow.
        assert!(!verifiers_match(&stored[..16], &stored));
        assert!(!verifiers_match(&[], &stored));

        // A single flipped bit must not match.
        let mut tampered = stored.clone();
        tampered[0] ^= 0x01;
        assert!(!verifiers_match(&tampered, &stored));
        let mut tampered = stored.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert!(!verifiers_match(&tampered, &stored));
    }

    #[test]
    fn generated_handles_are_prefixed_high_entropy_and_unique() {
        let mut counter = 0_u8;
        let mut next = move |buffer: &mut [u8]| -> Result<(), crate::error::KernelError> {
            counter += 1;
            buffer.fill(counter);
            Ok(())
        };

        let first = generate_handle(&mut next, "acs").expect("handle");
        let second = generate_handle(&mut next, "acs").expect("handle");
        assert!(first.starts_with("acs."));
        assert_ne!(first, second);

        // 32 bytes base64url without padding is 43 characters.
        assert_eq!(first.len(), "acs.".len() + 43);
        assert!(!first.contains('='));

        // A failing entropy source must fail the handle rather than yield a
        // predictable one.
        let broken = generate_handle(
            &mut |_: &mut [u8]| Err(crate::error::KernelError::Internal),
            "acs",
        );
        assert!(broken.is_err());
    }

    /// Replay is reported ahead of expiry: a leaked refresh token that is also
    /// stale still has to revoke its family.
    #[test]
    fn one_time_secrets_report_replay_before_expiry() {
        let live = SecretLifecycle {
            expires_at: now() + Duration::minutes(5),
            revoked_at: None,
            consumed_at: None,
        };
        assert!(live.is_live(now()));
        assert_eq!(live.refusal(now()), None);

        let expired = SecretLifecycle {
            expires_at: now() - Duration::seconds(1),
            ..live
        };
        assert_eq!(expired.refusal(now()), Some(SecretRefusal::Expired));

        // Expiry is inclusive: a secret is not usable at the instant it expires.
        let boundary = SecretLifecycle {
            expires_at: now(),
            ..live
        };
        assert!(!boundary.is_live(now()));

        let revoked = SecretLifecycle {
            revoked_at: Some(now() - Duration::minutes(1)),
            ..live
        };
        assert_eq!(revoked.refusal(now()), Some(SecretRefusal::Revoked));

        let replayed_and_expired = SecretLifecycle {
            expires_at: now() - Duration::hours(1),
            revoked_at: Some(now() - Duration::hours(1)),
            consumed_at: Some(now() - Duration::hours(1)),
        };
        assert_eq!(
            replayed_and_expired.refusal(now()),
            Some(SecretRefusal::Replayed),
            "a replayed secret must be reported as replayed so its family is revoked"
        );
    }
}
