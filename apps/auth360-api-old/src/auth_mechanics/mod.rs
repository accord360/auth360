//! Authentication mechanics shared by both identity planes.
//!
//! Auth360 has two identity planes — management Users who administer Tenants and
//! Realms, and Realm Users who authenticate to customer applications. They must
//! behave identically where security is concerned (identifier normalization,
//! Argon2 policy, non-enumerating failures, throttling, verifier handling,
//! timing-safe comparison) and must stay completely separate where identity is
//! concerned (tables, uniqueness, lifecycle, sessions, authorization).
//!
//! This module is the first half. It holds mechanics only: pure policy, value
//! types, and cryptographic helpers, parameterised by an [`AuthPlane`] where
//! plane-specific keying is required.
//!
//! # What deliberately is *not* here
//!
//! There is no SQL, no repository trait, and no function that takes a table or
//! column name at runtime. Each plane owns its own literal SQLx queries against
//! its own tables, so every identity query stays statically reviewable and an
//! accidental management-to-Realm lookup is not expressible. Copying the flows
//! per plane was rejected because that is what produced the current drift;
//! sharing persistence was rejected because persistence is the part that is
//! intentionally different.
//!
//! # Temporary suppression
//!
//! These mechanics land before their callers: the management identity, Realm
//! identity, and OAuth modules that consume them are still to be written, and
//! the existing `unified_identity` handlers keep using their own inlined copies
//! until they are split. Every item below is therefore currently reachable only
//! from tests.
//!
//! `expect` rather than `allow` is deliberate. An `expect` that stops firing is
//! itself a warning, so once the last mechanic here has a real caller this
//! attribute fails the build and must be deleted — it cannot be forgotten and
//! quietly go on hiding genuinely dead code.
//!
//! It is scoped to non-test builds because the tests below *do* exercise every
//! item, so under `cfg(test)` the lint never fires and an unconditional `expect`
//! would itself be unfulfilled.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "mechanics land before their callers; remove once the plane modules consume them"
    )
)]

pub(crate) mod credential;
pub(crate) mod identifier;
pub(crate) mod session_policy;
pub(crate) mod throttle;
pub(crate) mod verifier;

/// Which identity plane a mechanic is being applied on behalf of.
///
/// This is not an identity and carries no authority. It exists so that keyed
/// digests, throttle buckets, and session policies are *derived* per plane
/// rather than chosen per call site — a management session handle and a Realm
/// session handle with identical bytes produce different verifiers, so one can
/// never resolve a session in the other plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum AuthPlane {
    Management,
    Application,
}

impl AuthPlane {
    /// Stable label used in keyed-digest domain separation and audit records.
    ///
    /// Changing a label invalidates every verifier derived with it, which is
    /// why it is a constant rather than something derived from a type name.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Management => "management",
            Self::Application => "application",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AuthPlane;

    #[test]
    fn plane_labels_are_distinct_and_stable() {
        assert_eq!(AuthPlane::Management.label(), "management");
        assert_eq!(AuthPlane::Application.label(), "application");
        assert_ne!(
            AuthPlane::Management.label(),
            AuthPlane::Application.label()
        );
    }
}
