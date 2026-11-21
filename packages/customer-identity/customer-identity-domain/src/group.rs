//! Directory-local group lifecycle, independent of persistence and HTTP.

/// Group lifecycle is separate from each member's account eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupStatus {
    /// May contribute membership to future authority resolution.
    Active,
    /// Memberships are retained but cannot contribute authority.
    Disabled,
    /// Terminal logical deletion retains referential and audit history.
    Retired,
}
impl GroupStatus {
    /// Public and stored lifecycle label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Retired => "retired",
        }
    }
    /// Unknown persisted values must never become active implicitly.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "disabled" => Some(Self::Disabled),
            "retired" => Some(Self::Retired),
            _ => None,
        }
    }
    /// Retirement is terminal; all other explicit lifecycle changes are allowed.
    pub fn may_transition(self, next: Self) -> bool {
        self != Self::Retired || next == Self::Retired
    }
    /// A membership contributes only when all three current states are eligible.
    pub fn membership_eligible(self, member_active: bool, user_active: bool) -> bool {
        self == Self::Active && member_active && user_active
    }
}
