//! Minimal own-context read ports for independently hosted user interfaces.
use crate::administration::AdministrationError;
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::IdentityDirectoryId;
use std::future::Future;
/// Safe management security state; never usable as mutation authority.
pub struct AdministratorView {
    /// Initial credential replacement is mandatory.
    pub must_rotate: bool,
    /// Current deployment ownership, suppressed before rotation.
    pub owner: bool,
    /// Exact directory permission grants.
    pub grants: Vec<(IdentityDirectoryId, Vec<String>)>,
}
/// Current own customer authentication capabilities.
pub struct CustomerSecurity {
    /// Current enabled passkey count.
    pub passkey_count: u32,
    /// Unspent codes in the current active kit, never raw code values.
    pub remaining_recovery_codes: u32,
    /// Whether a local password exists.
    pub has_password: bool,
    /// Whether authentication is older than the recent-authentication window.
    pub recent_authentication_required: bool,
}
/// Safe eligible public methods, without provider registrations or secrets.
pub struct AuthenticationOptions {
    /// Effective password authentication availability under current directory policy.
    pub passwords_allowed: bool,
    /// Whether configured directory policy permits passkey ceremonies.
    pub passkeys_allowed: bool,
    /// Whether normal access requires verified passkey evidence.
    pub passkey_required: bool,
    /// Directory display label.
    pub name: String,
    /// Current signup policy.
    pub signup_policy: String,
    /// Whether customers may create their own organizations.
    pub allow_organization_creation: bool,
    /// Eligible provider identifiers, display labels and public provider kinds.
    pub providers: Vec<(identity_core_domain::identity::IdentityId, String, String)>,
}
/// Reads projections under the same transaction boundary as current security evidence.
pub trait PresentationReader: Send + Sync {
    /// Returns only the caller's current management context.
    fn administrator_view(
        &self,
        token: &SessionToken,
    ) -> impl Future<Output = Result<AdministratorView, AdministrationError>> + Send;
    /// Returns own method capabilities after directory-bound session validation.
    fn customer_security(
        &self,
        directory: IdentityDirectoryId,
        token: &SessionToken,
    ) -> impl Future<Output = Result<CustomerSecurity, AdministrationError>> + Send;
    /// Returns eligible public options from an active directory.
    fn authentication_options(
        &self,
        directory: IdentityDirectoryId,
    ) -> impl Future<Output = Result<AuthenticationOptions, AdministrationError>> + Send;
}

/// Safe invitation metadata without challenge verifiers or delivery payloads.
pub struct InvitationView {
    /// Scoped invitation selector.
    pub id: identity_core_domain::identity::IdentityId,
    /// Intended recipient, visible only to current organization managers.
    pub recipient: String,
    /// Intended non-owner role.
    pub role: String,
    /// Optimistic resend revision.
    pub revision: u64,
    /// Exclusive expiry.
    pub expires_at_seconds: i64,
    /// Whether the invitation has already been accepted.
    pub consumed: bool,
}
/// Narrow organization UI projections with current membership authorization.
pub trait OrganizationPresentation: Send + Sync {
    /// Reads the current customer's exact organization role, without enumerating other members.
    fn own_organization_role(
        &self,
        directory: IdentityDirectoryId,
        organization: identity_core_domain::identity::IdentityId,
        token: &SessionToken,
    ) -> impl Future<Output = Result<String, AdministrationError>> + Send;
    /// Lists invitations only for current authorized organization managers.
    fn organization_invitations(
        &self,
        actor: crate::organization::OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        organization: identity_core_domain::identity::IdentityId,
        after: Option<identity_core_domain::identity::IdentityId>,
        limit: u16,
    ) -> impl Future<Output = Result<Vec<InvitationView>, AdministrationError>> + Send;
}
