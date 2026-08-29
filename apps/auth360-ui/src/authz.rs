//! Shared permission-check helper for both the console shell's navigation and Realm screens.

/// A code the caller does not hold is not offered as an action — the server's live check remains
/// the actual authorization boundary; this only avoids rendering a control that would 403.
pub(crate) fn can(permissions: &[String], code: &str) -> bool {
    permissions.iter().any(|permission| permission == code)
}
