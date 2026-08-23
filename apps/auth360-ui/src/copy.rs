//! UI-owned English copy shared by the console's repeated navigation and authorization labels.
//!
//! This is intentionally small: it gives future localization work one presentation-layer seam
//! without moving display text into the API or adding browser-persisted locale state.

pub(crate) const RESOURCE_SETS: &str = "Resource Sets";
pub(crate) const RESOURCE_SET: &str = "Resource Set";
pub(crate) const CREATE_RESOURCE_SET: &str = "Create Resource Set";
pub(crate) const MANAGEMENT_ROLES: &str = "Management Roles";
pub(crate) const REALM_ROLES: &str = "Realm Roles";
pub(crate) const TENANT_OVERVIEW: &str = "Tenant Overview";
pub(crate) const SIGN_OUT: &str = "Sign Out";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_navigation_and_authorization_labels_are_title_cased() {
        for label in [
            RESOURCE_SETS,
            RESOURCE_SET,
            CREATE_RESOURCE_SET,
            MANAGEMENT_ROLES,
            REALM_ROLES,
            TENANT_OVERVIEW,
            SIGN_OUT,
        ] {
            assert!(label.chars().next().is_some_and(char::is_uppercase));
        }
    }
}
