//! Attempt throttling policy and bucket derivation.
//!
//! Both planes throttle authentication the same way: attempts are counted per
//! (login identifier, source) bucket over a sliding window, and exceeding the
//! limit blocks the bucket for the rest of the window. The identifier is stored
//! only as a keyed digest, so an attempts table does not become a list of
//! addresses that tried to sign in.
//!
//! # Why there is no query here
//!
//! The management and Realm attempt stores are separate tables and must stay
//! separate: throttling a Realm login must not lock out a management
//! administrator who happens to use the same email, and vice versa. The previous
//! implementation selected its table with `format!("INSERT INTO {table}…")`,
//! which is a runtime table name in a SQL string — exactly what makes an
//! accidental cross-plane write possible and a SQLx query unreviewable.
//!
//! So this module owns the *policy* and the *bucket*, and each plane owns one
//! literal `INSERT … ON CONFLICT` against its own table, parameterised by the
//! values computed here.

use super::AuthPlane;
use super::verifier::{DigestPurpose, keyed_digest};
use crate::config::SecretKey;
use crate::error::KernelError;

/// How many attempts are allowed in what window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ThrottlePolicy {
    pub(crate) limit: i32,
    pub(crate) window_seconds: i32,
}

impl ThrottlePolicy {
    /// Builds a policy, rejecting values that would disable throttling.
    ///
    /// A limit below one would block every attempt including the first; a
    /// non-positive window would make the sliding window meaningless and
    /// effectively never reset. Both are configuration errors rather than
    /// something to silently clamp, because clamping a mistyped limit to
    /// "unlimited" is how throttling quietly stops working.
    pub(crate) fn new(limit: u32, window_seconds: u32) -> Result<Self, KernelError> {
        let limit = i32::try_from(limit).map_err(|_| KernelError::Internal)?;
        let window_seconds = i32::try_from(window_seconds).map_err(|_| KernelError::Internal)?;
        if limit < 1 || window_seconds < 1 {
            return Err(KernelError::configuration(
                "Throttle limit and window must both be at least 1",
            ));
        }
        Ok(Self {
            limit,
            window_seconds,
        })
    }
}

/// The bucket an attempt counts against.
///
/// Both components are keyed digests, never plaintext. `source` is coarse on
/// purpose: it groups attempts without retaining a client address, so the table
/// holds no data worth stealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttemptBucket {
    pub(crate) login_fingerprint: Vec<u8>,
    pub(crate) source_fingerprint: Vec<u8>,
}

impl AttemptBucket {
    /// Derives the bucket for one attempt.
    ///
    /// The plane is mixed into both digests, so the same email produces different
    /// buckets in each plane. Combined with separate tables, that means a Realm
    /// login flood cannot lock out management access for the same address.
    pub(crate) fn derive(
        key: &SecretKey,
        plane: AuthPlane,
        normalized_identifier: &str,
        source: &str,
    ) -> Result<Self, KernelError> {
        Ok(Self {
            login_fingerprint: keyed_digest(
                key,
                plane,
                DigestPurpose::LoginIdentifier,
                normalized_identifier.as_bytes(),
            )?,
            source_fingerprint: keyed_digest(
                key,
                plane,
                DigestPurpose::AttemptSource,
                source.as_bytes(),
            )?,
        })
    }
}

/// Whether an attempt may proceed.
///
/// A blocked attempt must not short-circuit the caller: the credential verification
/// still has to run so that a throttled address and an unknown address take the
/// same time, and the verdict is folded into the bounded lookup instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ThrottleDecision {
    allowed: bool,
}

impl ThrottleDecision {
    pub(crate) const fn from_store(allowed: bool) -> Self {
        Self { allowed }
    }

    pub(crate) const fn allowed(self) -> bool {
        self.allowed
    }
}

#[cfg(test)]
mod tests {
    use super::{AttemptBucket, AuthPlane, ThrottleDecision, ThrottlePolicy};
    use crate::config::SecretKey;

    fn key() -> SecretKey {
        SecretKey::for_tests(61)
    }

    #[test]
    fn a_policy_that_would_disable_throttling_is_refused() {
        assert!(ThrottlePolicy::new(20, 60).is_ok());
        assert!(ThrottlePolicy::new(1, 1).is_ok());

        // Zero must not become "unlimited" by way of a clamp.
        assert!(ThrottlePolicy::new(0, 60).is_err());
        assert!(ThrottlePolicy::new(20, 0).is_err());
        assert!(ThrottlePolicy::new(0, 0).is_err());

        let policy = ThrottlePolicy::new(20, 60).expect("policy");
        assert_eq!(policy.limit, 20);
        assert_eq!(policy.window_seconds, 60);
    }

    /// The separation that matters: one address throttled in one plane must not
    /// be throttled in the other, so the buckets cannot coincide.
    #[test]
    fn the_same_address_buckets_differently_per_plane() {
        let management =
            AttemptBucket::derive(&key(), AuthPlane::Management, "ada@example.com", "public")
                .expect("bucket");
        let application =
            AttemptBucket::derive(&key(), AuthPlane::Application, "ada@example.com", "public")
                .expect("bucket");

        assert_ne!(
            management.login_fingerprint, application.login_fingerprint,
            "a Realm login flood must not lock out management access"
        );
        assert_ne!(
            management.source_fingerprint,
            application.source_fingerprint
        );
    }

    #[test]
    fn buckets_are_stable_distinct_and_hold_no_plaintext() {
        let first =
            AttemptBucket::derive(&key(), AuthPlane::Management, "ada@example.com", "public")
                .expect("bucket");
        let again =
            AttemptBucket::derive(&key(), AuthPlane::Management, "ada@example.com", "public")
                .expect("bucket");
        let other =
            AttemptBucket::derive(&key(), AuthPlane::Management, "grace@example.com", "public")
                .expect("bucket");

        // Stable, or a repeat attempt would open a fresh window every time.
        assert_eq!(first, again);
        // Distinct, or one address's attempts would throttle another's.
        assert_ne!(first.login_fingerprint, other.login_fingerprint);

        // Nothing recoverable is stored: the digest neither contains nor is
        // shorter than the address it stands for.
        assert_eq!(first.login_fingerprint.len(), 32);
        let rendered = String::from_utf8_lossy(&first.login_fingerprint).to_string();
        assert!(!rendered.contains("ada@example.com"));
        assert!(!rendered.contains("example.com"));
        assert!(!rendered.contains("ada"));

        // The login and source components of one bucket must not coincide, or a
        // crafted source value could pose as an identifier.
        assert_ne!(first.login_fingerprint, first.source_fingerprint);
    }

    /// A different source is a different bucket, so throttling one client does
    /// not throttle every client attempting the same address.
    #[test]
    fn sources_bucket_independently() {
        let public =
            AttemptBucket::derive(&key(), AuthPlane::Management, "ada@example.com", "public")
                .expect("bucket");
        let internal =
            AttemptBucket::derive(&key(), AuthPlane::Management, "ada@example.com", "internal")
                .expect("bucket");

        assert_eq!(public.login_fingerprint, internal.login_fingerprint);
        assert_ne!(public.source_fingerprint, internal.source_fingerprint);
    }

    #[test]
    fn a_throttle_decision_carries_only_a_verdict() {
        assert!(ThrottleDecision::from_store(true).allowed());
        assert!(!ThrottleDecision::from_store(false).allowed());
    }
}
