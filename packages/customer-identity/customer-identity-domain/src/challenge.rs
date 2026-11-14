//! Explicit customer challenge purposes and bounded lifetime policy.

/// A challenge has exactly one use; purposes cannot be interchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengePurpose {
    /// First verification and credential enrollment.
    Activation,
    /// Proof of identifier ownership.
    Verification,
    /// Verified recipient replacement of a forgotten credential.
    Recovery,
    /// Administrator-invited customer enrollment.
    Invitation,
    /// Verified identifier for password-free passkey enrollment, never activation alone.
    PasskeySignup,
    /// Existing-email proof paired with a separately saved offline recovery code.
    PasskeyRecovery,
}
impl ChallengePurpose {
    /// Maximum lifetime in seconds, computed from database time during issuance.
    pub fn lifetime_seconds(self) -> i64 {
        match self {
            Self::Activation | Self::Invitation => 86400,
            Self::Verification | Self::Recovery | Self::PasskeySignup | Self::PasskeyRecovery => {
                1800
            }
        }
    }
    /// Stable storage and delivery purpose label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Activation => "activation",
            Self::Verification => "verification",
            Self::Recovery => "recovery",
            Self::Invitation => "invitation",
            Self::PasskeySignup => "passkey_signup",
            Self::PasskeyRecovery => "passkey_recovery",
        }
    }
}
