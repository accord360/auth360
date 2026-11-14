//! Customer-owned enrollment, recovery and credential-management policy values.

/// Maximum active credentials, independent of any authenticator sync copies.
pub const MAX_PASSKEYS: usize = 20;
/// Number of independent single-use offline recovery proofs in one kit.
pub const RECOVERY_CODES: usize = 8;

/// A safe human label; never an identifier, secret or authorization claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyName(String);
impl PasskeyName {
    /// Rejects blank, oversized or control-character labels; HTML escaping remains
    /// the presentation layer's responsibility.
    pub fn new(value: String) -> Option<Self> {
        if value.trim().is_empty()
            || value.chars().count() > 80
            || value.len() > 320
            || value.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self(value))
    }
    /// Borrows the validated display value without changing its bytes.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Product permission to activate a first passkey; an old session never suffices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentEvidence {
    /// Fresh permitted existing password proof for a previously bound owner/action.
    Password,
    /// Fresh permitted issuer/subject proof after a browser-bound action began.
    External,
    /// Fresh UV assertion by an already enrolled credential for the same owner.
    Passkey,
    /// Required verified-email admission for a new pending passkey-only account.
    VerifiedSignup,
    /// Offline code plus existing-email proof, restricted to replacement only.
    Recovery,
}

/// Decides enrollment evidence compatibility without performing I/O or accepting
/// a caller-supplied lifecycle boolean as authoritative persisted eligibility.
pub fn permits_enrollment(
    evidence: EnrollmentEvidence,
    has_passkeys: bool,
    new_account: bool,
    replacement: bool,
) -> bool {
    match evidence {
        EnrollmentEvidence::VerifiedSignup => new_account && !has_passkeys && !replacement,
        EnrollmentEvidence::Recovery => replacement && !new_account,
        EnrollmentEvidence::Passkey => has_passkeys && !new_account && !replacement,
        EnrollmentEvidence::Password | EnrollmentEvidence::External => {
            !has_passkeys && !new_account && !replacement
        }
    }
}

#[cfg(test)]
mod tests {
    //! Policy matrix tests do not substitute for current-state database checks.
    use super::*;
    /// Weak/old methods never bypass existing-passkey verification or recovery.
    #[test]
    fn enrollment_evidence_is_purpose_specific() {
        for proof in [EnrollmentEvidence::Password, EnrollmentEvidence::External] {
            assert!(permits_enrollment(proof, false, false, false));
            assert!(!permits_enrollment(proof, true, false, false));
            assert!(!permits_enrollment(proof, false, true, false));
            assert!(!permits_enrollment(proof, true, false, true));
        }
        assert!(permits_enrollment(
            EnrollmentEvidence::VerifiedSignup,
            false,
            true,
            false
        ));
        assert!(!permits_enrollment(
            EnrollmentEvidence::VerifiedSignup,
            false,
            false,
            false
        ));
        assert!(permits_enrollment(
            EnrollmentEvidence::Recovery,
            true,
            false,
            true
        ));
        assert!(!permits_enrollment(
            EnrollmentEvidence::Recovery,
            true,
            false,
            false
        ));
    }
    /// Labels are bounded display text, with no invisible control characters.
    #[test]
    fn labels_are_bounded() {
        assert!(PasskeyName::new("Backup security key".into()).is_some());
        for value in ["".into(), " ".into(), "name\nnext".into(), "x".repeat(81)] {
            assert!(PasskeyName::new(value).is_none());
        }
    }
}
