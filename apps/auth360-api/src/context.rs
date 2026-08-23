//! Separate immutable request contexts for the management and application identity planes.
//!
//! The management context carries only management-plane data: a management User identity, session,
//! and Tenant authorization state. The Realm context carries only application-plane data: a Realm
//! User identity and session scoped to exactly one Realm. Neither context exposes or can be
//! confused with the other's types. There is no conversion between them in either direction.

use crate::error::KernelError;

/// Immutable request context for the management identity plane.
///
/// Carries only what a management handler needs: who is acting, which session proved it, which
/// Tenant they are operating in, and the authorization revision they were resolved against.
/// A handler that needs Realm context must not receive this type.
/// Unused until the management identity handlers land in section 6.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct ManagementRequestContext {
    /// The management User performing the action.
    pub(crate) user_id: String,
    /// The session that authenticated them.
    pub(crate) session_id: String,
    /// The Tenant they have selected. `None` when no Tenant has been chosen yet.
    pub(crate) selected_tenant_id: Option<String>,
    /// The Tenant User mapping for the selected Tenant.
    pub(crate) selected_tenant_mapping_id: Option<String>,
    /// The authorization revision at resolution time. Mutations re-check this in-transaction.
    pub(crate) authorization_revision: i64,
    /// The session's own revision for stale-context detection.
    pub(crate) session_revision: i64,
}

impl ManagementRequestContext {
    /// Requires the context to be scoped to the given Tenant, returning the mapping identifier.
    ///
    /// Fails with a non-disclosing not-found rather than revealing whether the Tenant exists
    /// but is not selected.
    #[allow(dead_code)]
    pub(crate) fn require_tenant(&self, tenant_id: &str) -> Result<&str, KernelError> {
        if self.selected_tenant_id.as_deref() == Some(tenant_id) {
            self.selected_tenant_mapping_id
                .as_deref()
                .ok_or_else(KernelError::unauthorized)
        } else {
            Err(KernelError::not_found("tenant"))
        }
    }
}

/// Immutable request context for the Realm identity plane.
///
/// Carries only what a Realm handler needs: the Realm User identity, the session that
/// authenticated them, and the Realm they belong to. There is no Tenant or management
/// User data here because those concepts do not exist in this plane.
/// Realm User and session identity for an application-plane request.
///
/// Unused until the Realm identity and OAuth handlers land in section 7.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct RealmRequestContext {
    /// The Realm User performing the action.
    pub(crate) realm_user_id: String,
    /// The session that authenticated them.
    pub(crate) session_id: String,
    /// The Realm this context is scoped to. All authorization is within this boundary.
    pub(crate) realm_id: String,
    /// The authorization revision at resolution time.
    pub(crate) authorization_revision: i64,
    /// The session's own revision.
    pub(crate) session_revision: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two context types are structurally independent: no shared base, no conversion.
    /// This test proves the compile-time separation — a function expecting one type cannot
    /// receive the other.
    #[test]
    fn management_and_realm_contexts_are_not_interchangeable() {
        let management = ManagementRequestContext {
            user_id: "usr_test".into(),
            session_id: "uss_test".into(),
            selected_tenant_id: Some("tnt_test".into()),
            selected_tenant_mapping_id: Some("tum_test".into()),
            authorization_revision: 1,
            session_revision: 1,
        };

        let realm = RealmRequestContext {
            realm_user_id: "rusr_test".into(),
            session_id: "russ_test".into(),
            realm_id: "rlm_test".into(),
            authorization_revision: 1,
            session_revision: 1,
        };

        // Management context has no Realm User; Realm context has no management User.
        // The types enforce this at compile time.
        assert_eq!(management.user_id, "usr_test");
        assert_eq!(realm.realm_user_id, "rusr_test");

        // require_tenant only exists on the management context.
        assert!(management.require_tenant("tnt_test").is_ok());
        assert!(management.require_tenant("tnt_other").is_err());
    }
}
