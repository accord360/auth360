//! Platform application authorization contracts.
use auth360_platform_domain::{Action, Role};

/// Permission failure independent of HTTP status or database errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Forbidden;

/// Require a role permission after resolving a current scoped membership.
/// Callers must resolve that membership inside the mutation transaction.
pub fn require_permission(role: Role, action: Action) -> Result<(), Forbidden> {
    if role.permits(action) {
        Ok(())
    } else {
        Err(Forbidden)
    }
}
