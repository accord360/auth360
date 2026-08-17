//! Session cookie, CSRF, expiry, and revocation policy per identity plane.
//!
//! Management sessions and Realm sessions are different things that happen to
//! work the same way. A management session authorizes administration of Tenants
//! and Realms; a Realm session authorizes an application subject inside one
//! Realm. They are both opaque HttpOnly cookies with server-side verifiers, and
//! they must never be interchangeable — a Realm User who obtains a management
//! session cookie must not administer anything, and an administrator's session
//! must not authorize an application.
//!
//! Three independent mechanisms enforce that, so no single mistake collapses the
//! boundary:
//!
//! 1. **Distinct cookie names**, so a browser holding both sends each to its own
//!    plane and neither is presented where the other is read.
//! 2. **Distinct keyed verifiers**, so even the exact same handle bytes hash to
//!    different values per plane and a cross-plane lookup matches no row. See
//!    [`verifier::keyed_digest`](super::verifier::keyed_digest).
//! 3. **Distinct handle types**, so a management handle cannot be passed to a
//!    Realm session function at all — that one is a compile error rather than a
//!    runtime miss.

use chrono::{DateTime, Duration, Utc};

use super::AuthPlane;
use super::verifier::DigestPurpose;
use crate::error::KernelError;

/// Cookie and lifetime policy for one plane's sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionPolicy {
    pub(crate) plane: AuthPlane,
    /// Distinct per plane. A browser may legitimately hold both at once.
    pub(crate) cookie_name: &'static str,
    /// Prefix on generated handles, so a leaked value is identifiable.
    pub(crate) handle_prefix: &'static str,
    pub(crate) ttl_seconds: u32,
    /// Whether state-changing requests must present a matching CSRF token.
    ///
    /// Required for management, where the browser is a first-party console using
    /// cookie authentication. Realm sessions carry authorization interactions
    /// whose continuation is bound to a server-side handle instead.
    pub(crate) requires_csrf: bool,
}

/// Management console sessions.
pub(crate) const MANAGEMENT_COOKIE: &str = "auth360_management_session";
/// Realm application sessions. Distinct from the management cookie by name, so
/// the two are never read from the same place.
pub(crate) const REALM_COOKIE: &str = "auth360_realm_session";

impl SessionPolicy {
    pub(crate) fn management(ttl_seconds: u32) -> Result<Self, KernelError> {
        Self::checked(Self {
            plane: AuthPlane::Management,
            cookie_name: MANAGEMENT_COOKIE,
            handle_prefix: "mss",
            ttl_seconds,
            requires_csrf: true,
        })
    }

    pub(crate) fn realm(ttl_seconds: u32) -> Result<Self, KernelError> {
        Self::checked(Self {
            plane: AuthPlane::Application,
            cookie_name: REALM_COOKIE,
            handle_prefix: "rss",
            ttl_seconds,
            requires_csrf: false,
        })
    }

    /// Rejects a zero or absurd lifetime rather than issuing a session that is
    /// already expired or effectively permanent.
    fn checked(policy: Self) -> Result<Self, KernelError> {
        const MAX_TTL_SECONDS: u32 = 30 * 24 * 60 * 60;
        if policy.ttl_seconds < 60 || policy.ttl_seconds > MAX_TTL_SECONDS {
            return Err(KernelError::configuration(
                "Session lifetime must be between 60 seconds and 30 days",
            ));
        }
        Ok(policy)
    }

    pub(crate) const fn digest_purpose(self) -> DigestPurpose {
        DigestPurpose::Session
    }

    pub(crate) fn expires_at(self, now: DateTime<Utc>) -> DateTime<Utc> {
        now + Duration::seconds(i64::from(self.ttl_seconds))
    }

    /// The `Set-Cookie` attributes for this plane.
    ///
    /// `HttpOnly` keeps the handle out of script, `SameSite=Lax` allows the
    /// top-level navigations both planes rely on while refusing cross-site form
    /// posts, and `Secure` is set outside development so a handle is never sent
    /// in the clear.
    pub(crate) fn cookie_attributes(self, secure: bool) -> String {
        let mut attributes = format!(
            "Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
            self.ttl_seconds
        );
        if secure {
            attributes.push_str("; Secure");
        }
        attributes
    }
}

/// An opaque management session handle.
///
/// A newtype rather than a `String` so that a Realm handle cannot be passed to a
/// management session lookup. There is deliberately no conversion between the
/// two handle types in either direction.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ManagementSessionHandle(String);

/// An opaque Realm session handle. Not interchangeable with a management one.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RealmSessionHandle(String);

macro_rules! session_handle {
    ($name:ident, $plane:expr, $policy:literal) => {
        impl $name {
            pub(crate) fn new(value: String) -> Self {
                Self(value)
            }

            pub(crate) fn as_str(&self) -> &str {
                &self.0
            }

            pub(crate) const fn plane() -> AuthPlane {
                $plane
            }
        }

        /// Redacted: a session handle is a bearer credential, and `Debug` output
        /// reaches `tracing` fields and error contexts.
        impl std::fmt::Debug for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

session_handle!(ManagementSessionHandle, AuthPlane::Management, "management");
session_handle!(RealmSessionHandle, AuthPlane::Application, "realm");

/// Why a resolved session was refused.
///
/// Recorded for audit; never distinguished in a response, because telling a
/// caller that a session was revoked rather than expired says something about a
/// session that is not theirs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionRefusal {
    Expired,
    Revoked,
    /// The User's credential or lifecycle state changed after the session was
    /// issued — a password rotation, a disable, or an administrator revoking all
    /// sessions. Comparing the recorded revision against the current one is what
    /// makes those changes take effect without hunting down session rows.
    SecurityRevisionChanged,
}

/// The stored state a session is validated against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionState {
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) revoked_at: Option<DateTime<Utc>>,
    pub(crate) security_revision: i64,
}

impl SessionState {
    /// Validates the session against the User's current security revision.
    ///
    /// Fails closed: any mismatch, revocation, or expiry refuses the session.
    /// Both planes call this, so "disabling a User ends its sessions" cannot hold
    /// in one plane and not the other.
    pub(crate) fn refusal(
        &self,
        now: DateTime<Utc>,
        current_security_revision: i64,
    ) -> Option<SessionRefusal> {
        if self.revoked_at.is_some() {
            Some(SessionRefusal::Revoked)
        } else if self.expires_at <= now {
            Some(SessionRefusal::Expired)
        } else if self.security_revision != current_security_revision {
            Some(SessionRefusal::SecurityRevisionChanged)
        } else {
            None
        }
    }

    pub(crate) fn is_live(&self, now: DateTime<Utc>, current_security_revision: i64) -> bool {
        self.refusal(now, current_security_revision).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AuthPlane, ManagementSessionHandle, RealmSessionHandle, SessionPolicy, SessionRefusal,
        SessionState,
    };
    use crate::auth_mechanics::verifier::{keyed_digest, verifiers_match};
    use crate::config::SecretKey;
    use chrono::{Duration, TimeZone, Utc};

    fn now() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 8, 17, 12, 0, 0).unwrap()
    }

    /// Three separate mechanisms must each keep the planes apart, so that no
    /// single mistake collapses the boundary.
    #[test]
    fn management_and_realm_sessions_are_separated_three_ways() {
        let management = SessionPolicy::management(28_800).expect("policy");
        let realm = SessionPolicy::realm(3_600).expect("policy");

        // 1. Distinct cookies, so each is read only by its own plane.
        assert_ne!(management.cookie_name, realm.cookie_name);
        assert_eq!(management.cookie_name, "auth360_management_session");
        assert_eq!(realm.cookie_name, "auth360_realm_session");
        assert_ne!(management.handle_prefix, realm.handle_prefix);
        assert_eq!(management.plane, AuthPlane::Management);
        assert_eq!(realm.plane, AuthPlane::Application);

        // 2. Distinct verifiers for identical handle bytes, so a cross-plane
        // lookup matches no row even if a cookie is replayed by hand.
        let key = SecretKey::for_tests(71);
        let handle = b"the-same-handle-bytes";
        let management_verifier =
            keyed_digest(&key, management.plane, management.digest_purpose(), handle)
                .expect("digest");
        let realm_verifier =
            keyed_digest(&key, realm.plane, realm.digest_purpose(), handle).expect("digest");
        assert!(!verifiers_match(&management_verifier, &realm_verifier));

        // 3. Distinct handle types. The compile-time half is that neither
        // `From` nor `Deref` exists between them; what is testable at runtime is
        // that each names its own plane.
        assert_eq!(ManagementSessionHandle::plane(), AuthPlane::Management);
        assert_eq!(RealmSessionHandle::plane(), AuthPlane::Application);
    }

    /// Only the management console authenticates a mutating browser request with
    /// a cookie alone, so only it needs CSRF protection.
    #[test]
    fn only_management_sessions_require_csrf() {
        assert!(
            SessionPolicy::management(28_800)
                .expect("policy")
                .requires_csrf
        );
        assert!(!SessionPolicy::realm(3_600).expect("policy").requires_csrf);
    }

    #[test]
    fn session_handles_are_redacted_in_debug_output() {
        let management = ManagementSessionHandle::new("mss.sentinel-management-handle".into());
        let realm = RealmSessionHandle::new("rss.sentinel-realm-handle".into());

        for rendered in [format!("{management:?}"), format!("{realm:?}")] {
            assert!(rendered.contains("REDACTED"), "{rendered}");
            assert!(!rendered.contains("sentinel-"), "{rendered}");
        }
        // The value is still reachable where it is actually needed.
        assert_eq!(management.as_str(), "mss.sentinel-management-handle");
        assert_eq!(realm.as_str(), "rss.sentinel-realm-handle");
    }

    #[test]
    fn unusable_session_lifetimes_are_refused() {
        assert!(SessionPolicy::management(0).is_err());
        assert!(SessionPolicy::management(59).is_err());
        assert!(SessionPolicy::management(60).is_ok());
        assert!(SessionPolicy::realm(30 * 24 * 60 * 60).is_ok());
        assert!(SessionPolicy::realm(30 * 24 * 60 * 60 + 1).is_err());
    }

    #[test]
    fn cookie_attributes_keep_handles_out_of_script_and_off_plaintext_transports() {
        let policy = SessionPolicy::management(28_800).expect("policy");
        let secure = policy.cookie_attributes(true);
        assert!(secure.contains("HttpOnly"));
        assert!(secure.contains("SameSite=Lax"));
        assert!(secure.contains("Secure"));
        assert!(secure.contains("Max-Age=28800"));
        assert!(secure.contains("Path=/"));

        // Development over plain HTTP is the only case that omits `Secure`, and
        // it must still be HttpOnly.
        let insecure = policy.cookie_attributes(false);
        assert!(!insecure.contains("Secure"));
        assert!(insecure.contains("HttpOnly"));
    }

    #[test]
    fn expiry_is_derived_from_the_policy_lifetime() {
        let policy = SessionPolicy::realm(3_600).expect("policy");
        assert_eq!(policy.expires_at(now()), now() + Duration::hours(1));
    }

    /// A session must stop working when the User's security state changes, not
    /// merely when someone remembers to delete the row.
    #[test]
    fn sessions_fail_closed_on_revocation_expiry_and_security_changes() {
        let live = SessionState {
            expires_at: now() + Duration::hours(1),
            revoked_at: None,
            security_revision: 7,
        };
        assert!(live.is_live(now(), 7));
        assert_eq!(live.refusal(now(), 7), None);

        // A password rotation or a disable advances the User's security revision,
        // which invalidates every session issued before it.
        assert_eq!(
            live.refusal(now(), 8),
            Some(SessionRefusal::SecurityRevisionChanged)
        );

        let revoked = SessionState {
            revoked_at: Some(now() - Duration::minutes(1)),
            ..live
        };
        assert_eq!(revoked.refusal(now(), 7), Some(SessionRefusal::Revoked));

        let expired = SessionState {
            expires_at: now() - Duration::seconds(1),
            ..live
        };
        assert_eq!(expired.refusal(now(), 7), Some(SessionRefusal::Expired));

        // Expiry is inclusive at the boundary.
        let boundary = SessionState {
            expires_at: now(),
            ..live
        };
        assert!(!boundary.is_live(now(), 7));

        // Revocation outranks a stale revision, so an explicitly revoked session
        // is reported as revoked.
        let both = SessionState {
            revoked_at: Some(now() - Duration::minutes(1)),
            security_revision: 1,
            ..live
        };
        assert_eq!(both.refusal(now(), 7), Some(SessionRefusal::Revoked));
    }
}
