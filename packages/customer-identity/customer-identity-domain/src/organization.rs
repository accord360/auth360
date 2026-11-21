//! Organization membership is separate from identity scope and OAuth entitlements.
/// Explicit membership authority, never inferred from matching email domains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrganizationRole {
    /// Sole active owner; changes require atomic transfer.
    Owner,
    /// May maintain ordinary members, but cannot grant administrative authority.
    Admin,
    /// May read its own organization's safe metadata and membership.
    Member,
}
impl OrganizationRole {
    /// Parses the closed persisted role vocabulary.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
    /// Stable storage and API value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }
    /// Membership updates cannot replace ownership transfer or escalate an administrator.
    pub fn may_change(self, current: Self, replacement: Option<Self>) -> bool {
        current != Self::Owner
            && replacement != Some(Self::Owner)
            && (self == Self::Owner
                || (self == Self::Admin
                    && current == Self::Member
                    && replacement.is_none_or(|role| role == Self::Member)))
    }
}
/// Nonempty bounded organization names contain no ownership semantics.
pub fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.chars().count() <= 200
}
