//! Password policy, Argon2 verification, and the concurrency bound around it.
//!
//! Both planes use the same password policy and the same Argon2id parameters, and
//! both must perform exactly one verification per attempt whether or not the
//! identifier resolved — otherwise response time reveals which emails are
//! registered. They do *not* share a pepper: a management credential and a Realm
//! credential are keyed separately, so a stolen Realm credential hash cannot be
//! tested against management Users.
//!
//! Argon2id is deliberately expensive, which makes it a denial-of-service vector
//! on an unauthenticated endpoint. [`PasswordMechanics`] holds the semaphore that
//! bounds concurrent hashing so that a burst of login attempts cannot exhaust the
//! process.

use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::config::SecretKey;
use crate::error::KernelError;
use crate::password;

/// Everything needed to verify or set a password in one plane.
///
/// Constructed per plane from that plane's pepper and dummy hash. The type is
/// plane-neutral; the *values* are not, which is what keeps the planes separate
/// while the mechanics stay shared.
pub(crate) struct PasswordMechanics<'a> {
    pepper: &'a SecretKey,
    /// A valid Argon2 encoding of a fixed dummy password, precomputed at startup
    /// under this plane's pepper. Verified against when no credential was found
    /// so that a miss costs the same as a hit.
    dummy_hash: &'a str,
    permits: &'a Arc<Semaphore>,
}

impl<'a> PasswordMechanics<'a> {
    pub(crate) fn new(
        pepper: &'a SecretKey,
        dummy_hash: &'a str,
        permits: &'a Arc<Semaphore>,
    ) -> Self {
        Self {
            pepper,
            dummy_hash,
            permits,
        }
    }

    /// Verifies a presented password against a stored hash, or against the dummy
    /// hash when no credential was found.
    ///
    /// Always performs exactly one Argon2 verification and always returns
    /// `false` for the dummy path, so the caller cannot accidentally treat a
    /// missing credential as a match. The caller must fold the result into a
    /// [`BoundedLookup`](super::identifier::BoundedLookup) rather than branching
    /// on it, because returning early here would reintroduce the timing
    /// difference this method exists to remove.
    pub(crate) async fn verify_candidate(
        &self,
        presented: &str,
        stored: Option<&str>,
    ) -> Result<bool, KernelError> {
        let found = stored.is_some();
        let candidate = stored.unwrap_or(self.dummy_hash);

        // Held across the verification only. Acquiring before hashing is what
        // bounds concurrency; acquiring after would bound nothing.
        let permit = self
            .permits
            .acquire()
            .await
            .map_err(|_| KernelError::Internal)?;
        let verified = password::verify(presented, candidate, self.pepper);
        drop(permit);

        Ok(verified && found)
    }

    /// Hashes a new password after enforcing the shared policy.
    ///
    /// Length bounds and salting live in [`crate::password`]; this exists so that
    /// no caller can set a credential with the wrong pepper for its plane.
    pub(crate) fn hash(
        &self,
        state: &crate::AppState,
        password: &str,
    ) -> Result<String, KernelError> {
        password::hash(state, password, self.pepper)
    }
}

#[cfg(test)]
mod tests {
    use super::PasswordMechanics;
    use crate::config::SecretKey;
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    fn mechanics<'a>(
        pepper: &'a SecretKey,
        dummy: &'a str,
        permits: &'a Arc<Semaphore>,
    ) -> PasswordMechanics<'a> {
        PasswordMechanics::new(pepper, dummy, permits)
    }

    #[tokio::test]
    async fn a_missing_credential_verifies_against_the_dummy_and_still_fails() {
        let pepper = SecretKey::for_tests(51);
        let permits = Arc::new(Semaphore::new(4));
        let dummy = crate::password::dummy_hash(&pepper).expect("dummy");
        let mechanics = mechanics(&pepper, &dummy, &permits);

        // No stored credential: work is still performed, and the answer is false
        // rather than an early return the caller might mistake for a match.
        assert!(
            !mechanics
                .verify_candidate("correct horse battery", None)
                .await
                .expect("verification runs")
        );

        // Even presenting the exact dummy password must not authenticate,
        // because `found` was false.
        assert!(
            !mechanics
                .verify_candidate("auth360-enumeration-resistant-dummy", None)
                .await
                .expect("verification runs")
        );
    }

    #[tokio::test]
    async fn a_stored_credential_verifies_only_under_its_own_plane_pepper() {
        let state = crate::AppState::test_without_database();
        let management_pepper = SecretKey::for_tests(52);
        let realm_pepper = SecretKey::for_tests(53);
        let permits = Arc::new(Semaphore::new(4));

        let management_dummy = crate::password::dummy_hash(&management_pepper).expect("dummy");
        let realm_dummy = crate::password::dummy_hash(&realm_pepper).expect("dummy");
        let management = mechanics(&management_pepper, &management_dummy, &permits);
        let realm = mechanics(&realm_pepper, &realm_dummy, &permits);

        let stored = management
            .hash(&state, "correct horse battery")
            .expect("hash");
        assert!(
            management
                .verify_candidate("correct horse battery", Some(&stored))
                .await
                .expect("verification runs")
        );
        assert!(
            !management
                .verify_candidate("wrong horse battery", Some(&stored))
                .await
                .expect("verification runs")
        );

        // The separation that matters: a management credential hash presented to
        // the Realm plane does not verify, so a leaked hash from one plane
        // cannot be tested against the other.
        assert!(
            !realm
                .verify_candidate("correct horse battery", Some(&stored))
                .await
                .expect("verification runs")
        );
    }

    #[tokio::test]
    async fn the_shared_password_policy_is_enforced_on_both_planes() {
        let state = crate::AppState::test_without_database();
        let pepper = SecretKey::for_tests(54);
        let permits = Arc::new(Semaphore::new(1));
        let dummy = crate::password::dummy_hash(&pepper).expect("dummy");
        let mechanics = mechanics(&pepper, &dummy, &permits);

        assert!(mechanics.hash(&state, "too-short").is_err());
        assert!(mechanics.hash(&state, &"x".repeat(1025)).is_err());
        assert!(mechanics.hash(&state, "correct horse battery").is_ok());
    }

    /// The semaphore is the only thing standing between an unauthenticated
    /// endpoint and Argon2-driven exhaustion, so verification must actually wait
    /// on it rather than treating it as advisory.
    #[tokio::test]
    async fn verification_is_bounded_by_the_shared_permit_pool() {
        let pepper = SecretKey::for_tests(55);
        let permits = Arc::new(Semaphore::new(1));
        let dummy = crate::password::dummy_hash(&pepper).expect("dummy");

        let held = Arc::clone(&permits)
            .acquire_owned()
            .await
            .expect("the only permit");

        let mechanics = mechanics(&pepper, &dummy, &permits);
        let blocked = mechanics.verify_candidate("correct horse battery", None);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), blocked)
                .await
                .is_err(),
            "verification must wait for a permit rather than proceed unbounded"
        );

        drop(held);
        assert!(
            !mechanics
                .verify_candidate("correct horse battery", None)
                .await
                .expect("verification proceeds once a permit frees")
        );
    }
}
