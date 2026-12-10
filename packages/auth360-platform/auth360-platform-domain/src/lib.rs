//! Platform-owned authorization policy, independent of transport and persistence.
pub mod deployment;

/// A workspace membership role, distinct from all product administrator roles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Full workspace authority, including ownership and retirement.
    Owner,
    /// Non-owner membership administration and deployment operations.
    Admin,
    /// Deployment operations without membership authority.
    Developer,
    /// Read-only detailed configuration, audit and operational reporting.
    BusinessAnalyst,
    /// Basic safe workspace and deployment status only.
    Viewer,
}

/// Bounded platform actions. Authentication and workspace scope are separate gates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Read public metadata within an authorized workspace.
    ReadStatus,
    /// Read sanitized detailed deployment configuration.
    ReadConfiguration,
    /// Read bounded workspace audit and operational reports.
    ReadReports,
    /// Create, start, stop or retry a deployment.
    OperateDeployment,
    /// Consume a one-time initial product administrator credential.
    RevealInitialCredential,
    /// Update workspace settings.
    UpdateSettings,
    /// Permanently retire a deployment while retaining its data.
    RetireDeployment,
}

impl Role {
    /// Stable storage and transport identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Developer => "developer",
            Self::BusinessAnalyst => "business_analyst",
            Self::Viewer => "viewer",
        }
    }

    /// Parse only explicitly supported roles; unknown roles do not fall back.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "developer" => Some(Self::Developer),
            "business_analyst" => Some(Self::BusinessAnalyst),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }

    /// Determine role permission after identity and workspace checks.
    pub const fn permits(self, action: Action) -> bool {
        match action {
            Action::ReadStatus => true,
            Action::ReadConfiguration | Action::ReadReports => !matches!(self, Self::Viewer),
            Action::OperateDeployment | Action::RevealInitialCredential => {
                matches!(self, Self::Owner | Self::Admin | Self::Developer)
            }
            Action::UpdateSettings | Action::RetireDeployment => matches!(self, Self::Owner),
        }
    }

    /// Check both existing and requested membership roles, including invitations
    /// (`current = None`) and removal (`requested = None`). The transactional
    /// adapter must additionally preserve the last effective owner.
    pub const fn permits_membership_change(
        self,
        current: Option<Self>,
        requested: Option<Self>,
    ) -> bool {
        if current.is_none() && requested.is_none() {
            return false;
        }
        match self {
            Self::Owner => true,
            Self::Admin => {
                !matches!(current, Some(Self::Owner)) && !matches!(requested, Some(Self::Owner))
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, Role};
    const ROLES: [Role; 5] = [
        Role::Owner,
        Role::Admin,
        Role::Developer,
        Role::BusinessAnalyst,
        Role::Viewer,
    ];

    #[test]
    fn non_operator_roles_cannot_mutate_or_read_credentials() {
        for role in [Role::BusinessAnalyst, Role::Viewer] {
            for action in [
                Action::OperateDeployment,
                Action::RevealInitialCredential,
                Action::UpdateSettings,
                Action::RetireDeployment,
            ] {
                assert!(!role.permits(action));
            }
        }
        assert!(Role::BusinessAnalyst.permits(Action::ReadReports));
        assert!(!Role::Viewer.permits(Action::ReadReports));
        assert!(!Role::Viewer.permits(Action::ReadConfiguration));
    }

    #[test]
    fn only_owner_can_change_ownership_or_retire() {
        for role in ROLES {
            assert_eq!(role.permits(Action::RetireDeployment), role == Role::Owner);
            assert_eq!(
                role.permits_membership_change(Some(Role::Owner), Some(Role::Admin)),
                role == Role::Owner
            );
            assert_eq!(
                role.permits_membership_change(None, Some(Role::Owner)),
                role == Role::Owner
            );
            assert_eq!(
                role.permits_membership_change(Some(Role::Owner), None),
                role == Role::Owner
            );
        }
    }

    #[test]
    fn admin_delegation_is_bounded_by_both_target_roles() {
        for target in ROLES {
            assert_eq!(
                Role::Admin.permits_membership_change(None, Some(target)),
                target != Role::Owner
            );
            assert_eq!(
                Role::Admin.permits_membership_change(Some(target), None),
                target != Role::Owner
            );
        }
        for role in [Role::Developer, Role::BusinessAnalyst, Role::Viewer] {
            assert!(!role.permits_membership_change(None, Some(Role::Viewer)));
        }
        assert!(!Role::Owner.permits_membership_change(None, None));
    }

    #[test]
    fn developer_operates_without_membership_or_settings_authority() {
        assert!(Role::Developer.permits(Action::OperateDeployment));
        assert!(Role::Developer.permits(Action::RevealInitialCredential));
        assert!(!Role::Developer.permits(Action::UpdateSettings));
    }

    #[test]
    fn role_labels_roundtrip_and_unknown_roles_fail_closed() {
        for role in ROLES {
            assert_eq!(Role::parse(role.as_str()), Some(role));
        }
        for invalid in ["", "superadmin", "Owner", "business-analyst"] {
            assert!(Role::parse(invalid).is_none());
        }
    }
}

pub mod entitlements;
