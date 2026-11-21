//! Scope-ID role policy; administrative permissions never become application scopes.
use crate::customer::validate_display_name;
use identity_core_domain::identity::IdentityId;
use std::collections::HashSet;
/// Invalid role name or scope identity collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRole;
/// Mutable role settings, independent of storage and serialization.
#[derive(Clone)]
pub struct RoleSettings {
    /// Bounded human-readable name.
    pub name: String,
    /// Whether the role contributes to current authority.
    pub enabled: bool,
    /// Stable, unique scope identities; never intrinsic OIDC names or permissions.
    pub scope_ids: Vec<IdentityId>,
}
impl RoleSettings {
    /// Persistence additionally checks directory ownership and scope lifecycle.
    pub fn validate(&self) -> Result<(), InvalidRole> {
        validate_display_name(&self.name).map_err(|_| InvalidRole)?;
        if self.scope_ids.len() > 100
            || self.scope_ids.iter().collect::<HashSet<_>>().len() != self.scope_ids.len()
        {
            return Err(InvalidRole);
        }
        Ok(())
    }
}
/// Typed mapping target prevents arbitrary subject-kind strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleSubject {
    /// One directory-local customer.
    User(IdentityId),
    /// One directory-local group.
    Group(IdentityId),
}
