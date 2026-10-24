//! Customer account lifecycle rules, independent of transport and persistence.

/// Persisted account eligibility, distinct from directory eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomerStatus {
    /// Identifier ownership has not yet been proven.
    Pending,
    /// Verification completed and the account may authenticate.
    Active,
    /// Administrative suspension prevents online authority.
    Suspended,
}

/// Invalid profile input or a lifecycle transition requiring verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCustomer;

impl CustomerStatus {
    /// Suspension never grants authority or changes identifier verification.
    pub fn suspend(self) -> Self {
        Self::Suspended
    }

    /// Reactivation cannot bypass the separate identifier verification workflow.
    pub fn reactivate(self, verified: bool) -> Result<Self, InvalidCustomer> {
        if self != Self::Suspended {
            return Err(InvalidCustomer);
        }
        Ok(if verified {
            Self::Active
        } else {
            Self::Pending
        })
    }
}

/// Checks profile data without interpreting it as an authentication identifier.
pub fn validate_display_name(value: &str) -> Result<(), InvalidCustomer> {
    if value.trim().is_empty() || value.chars().count() > 200 || value.chars().any(char::is_control)
    {
        return Err(InvalidCustomer);
    }
    Ok(())
}

/// Applies the same trim/lowercase lookup policy as password authentication.
pub fn normalize_identifier(value: &str) -> Result<String, InvalidCustomer> {
    let normalized = value.trim().to_lowercase();
    if normalized.is_empty()
        || normalized.chars().count() > 320
        || normalized.chars().any(char::is_control)
    {
        return Err(InvalidCustomer);
    }
    Ok(normalized)
}
