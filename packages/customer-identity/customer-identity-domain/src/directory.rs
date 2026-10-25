//! Framework-independent identity-directory lifecycle and settings.
use identity_core_domain::identity::IdentityDirectoryId;

/// Safe rejected domain transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryError {
    /// Invalid name or issuer supplied at construction.
    Invalid,
    /// Caller observed an older entity revision.
    Conflict,
    /// Retired directories cannot be restored or edited.
    Retired,
}
/// Online eligibility of all identities and protocol capabilities in a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryStatus {
    /// Online operations may proceed subject to their own policy.
    Active,
    /// Online authority is suspended until explicitly enabled.
    Disabled,
    /// Terminal state retaining audit and replay evidence.
    Retired,
}
/// Customer registration gate, independent of administrator invitation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupPolicy {
    /// Public signup with required verification.
    Open,
    /// Signup requires a scoped invitation.
    InviteOnly,
    /// Self-service signup is unavailable.
    Closed,
}
/// A directory identity and issuer never change after creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityDirectory {
    /// Shared-core scope identifier.
    id: IdentityDirectoryId,
    /// Mutable human-readable name.
    name: String,
    /// Canonical issuer resolved and validated by the deployment boundary.
    issuer: String,
    /// Current online lifecycle gate.
    status: DirectoryStatus,
    /// Enrollment policy.
    signup_policy: SignupPolicy,
    /// Explicit customer self-service organization creation policy.
    allow_organization_creation: bool,
    /// Explicit opt-in to personal connections and agent delegation.
    allow_agent_delegation: bool,
    /// Monotonic concurrency revision.
    revision: u64,
}
/// Validated construction and state transitions.
impl IdentityDirectory {
    /// Reconstitutes validated persistence data; origin validation belongs to config.
    pub fn restore(
        id: IdentityDirectoryId,
        name: String,
        issuer: String,
        status: DirectoryStatus,
        signup_policy: SignupPolicy,
        revision: u64,
        allow_organization_creation: bool,
    ) -> Result<Self, DirectoryError> {
        if name.trim().is_empty()
            || name.chars().count() > 200
            || issuer.is_empty()
            || revision == 0
            || revision > i64::MAX as u64
        {
            return Err(DirectoryError::Invalid);
        }
        Ok(Self {
            id,
            name,
            issuer,
            status,
            signup_policy,
            revision,
            allow_organization_creation,
            allow_agent_delegation: false,
        })
    }
    /// Creates an active directory at its initial revision.
    pub fn new(
        id: IdentityDirectoryId,
        name: String,
        issuer: String,
    ) -> Result<Self, DirectoryError> {
        Self::restore(
            id,
            name,
            issuer,
            DirectoryStatus::Active,
            SignupPolicy::Closed,
            1,
            false,
        )
    }
    /// Checks optimistic concurrency and terminal state before mutation.
    fn next_revision(&self, expected: u64) -> Result<u64, DirectoryError> {
        if expected != self.revision {
            return Err(DirectoryError::Conflict);
        }
        if self.status == DirectoryStatus::Retired {
            return Err(DirectoryError::Retired);
        }
        self.revision
            .checked_add(1)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or(DirectoryError::Conflict)
    }
    /// Changes lifecycle; persistence commits the transition and audit atomically.
    pub fn transition(
        &mut self,
        expected: u64,
        status: DirectoryStatus,
    ) -> Result<(), DirectoryError> {
        let next = self.next_revision(expected)?;
        self.status = status;
        self.revision = next;
        Ok(())
    }
    /// Changes display/settings without exposing an issuer mutation.
    pub fn update(
        &mut self,
        expected: u64,
        name: String,
        signup_policy: SignupPolicy,
    ) -> Result<(), DirectoryError> {
        let next = self.next_revision(expected)?;
        if name.trim().is_empty() || name.chars().count() > 200 {
            return Err(DirectoryError::Invalid);
        }
        self.name = name;
        self.signup_policy = signup_policy;
        self.revision = next;
        Ok(())
    }
    /// Changes enrollment and organization policy together under one expected revision.
    pub fn update_settings(
        &mut self,
        expected: u64,
        signup: SignupPolicy,
        organizations: Option<bool>,
        delegation: Option<bool>,
    ) -> Result<(), DirectoryError> {
        self.update(expected, self.name.clone(), signup)?;
        if let Some(allowed) = organizations {
            self.allow_organization_creation = allowed;
        }
        if let Some(allowed) = delegation {
            self.allow_agent_delegation = allowed;
        }
        Ok(())
    }
    /// Restores the separately persisted opt-in without changing revision.
    pub fn with_agent_delegation(mut self, allowed: bool) -> Self {
        self.allow_agent_delegation = allowed;
        self
    }
    /// Whether customers may connect services and delegate bounded access.
    pub fn allow_agent_delegation(&self) -> bool {
        self.allow_agent_delegation
    }
    /// Whether authenticated customers may create their own organizations.
    pub fn allow_organization_creation(&self) -> bool {
        self.allow_organization_creation
    }
    /// Shared-core directory identifier.
    pub fn id(&self) -> IdentityDirectoryId {
        self.id
    }
    /// Display name without ownership meaning.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Immutable configured issuer.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// Current online lifecycle gate.
    pub fn status(&self) -> DirectoryStatus {
        self.status
    }
    /// Current signup policy.
    pub fn signup_policy(&self) -> SignupPolicy {
        self.signup_policy
    }
    /// Current concurrency revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }
}
