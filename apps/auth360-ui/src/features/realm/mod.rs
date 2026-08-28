//! Realm administration screens.
//!
//! Every screen here is a self-contained feature module that receives a resolved
//! [`RealmContext`] — which Tenant (if any) owns the Realm, the Realm's id, and the caller's
//! flat permission codes — rather than deriving standalone-vs-managed branching itself. That is
//! what lets [`crate::features::identity_console::TenantRealmNavigation`] mount these components
//! inside the managed Tenant/Realm shell and [`crate::features::identity_console::StandaloneShell`]
//! mount the same components directly, per design.md's "reuse one Realm UI" decision.

pub mod client_access;
pub mod groups;
pub mod overview;
pub mod resources;
pub mod roles;
pub mod users;

use crate::api::identity::tenant_context;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RealmSection {
    #[default]
    Overview,
    Resources,
    Clients,
    Users,
    Groups,
    Roles,
}

/// The Realm boundary a screen renders under, plus the caller's authority within it.
///
/// `tenant_id` is `None` in standalone mode — there is no Tenant, and the caller (the one
/// bootstrap administrator) holds Realm-administrator authority directly rather than through a
/// resource-set-scoped role mapping, so [`can`] treats standalone as unconditionally permitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmContext {
    pub tenant_id: Option<String>,
    pub realm_id: String,
    pub permissions: Vec<String>,
}

/// Resolves the caller's flat Tenant permission codes for a Realm route. Standalone mode has no
/// Tenant-scoped resource-set model to resolve against, so it resolves no codes and [`can`]
/// treats that absence as "administering the one configured Realm directly".
pub(crate) async fn resolve_permissions(tenant_id: &Option<String>) -> Vec<String> {
    match tenant_id {
        Some(tenant_id) => tenant_context(tenant_id.clone())
            .await
            .map(|context| context.permissions)
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

/// A code the caller does not hold is not offered as an action; this is UX only, since the
/// server's live authorization check is what actually enforces it either way.
pub(crate) fn can(context: &RealmContext, code: &str) -> bool {
    context.tenant_id.is_none()
        || crate::features::identity_console::can(&context.permissions, code)
}
