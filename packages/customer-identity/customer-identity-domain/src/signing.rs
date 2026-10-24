//! Signing-key lifecycle with bounded verification overlap.
/// Explicit state of one immutable ES256 key identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKeyStatus {
    /// Provisioned but not eligible for issuance.
    Staged,
    /// The directory's sole current signing key.
    Active,
    /// Replaced key retained for verification overlap.
    Verifying,
    /// Terminal state; protected material must be removed.
    Retired,
}
impl SigningKeyStatus {
    /// Stable persistence/wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::Verifying => "verifying",
            Self::Retired => "retired",
        }
    }
    /// Unknown persistence states fail closed.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "staged" => Some(Self::Staged),
            "active" => Some(Self::Active),
            "verifying" => Some(Self::Verifying),
            "retired" => Some(Self::Retired),
            _ => None,
        }
    }
    /// Active keys must first be replaced; verification overlap cannot be cut short.
    pub fn may_retire(self, now: i64, retain_until: Option<i64>) -> bool {
        match self {
            Self::Staged => true,
            Self::Verifying => retain_until.is_some_and(|until| now >= until),
            Self::Active | Self::Retired => false,
        }
    }
}
