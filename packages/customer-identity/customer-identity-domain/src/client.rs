//! OAuth client registration policy, independent of HTTP and persistence.
use crate::{customer::validate_display_name, resource::validate_audience};
use identity_core_domain::identity::IdentityId;
use std::collections::HashSet;

/// Invalid or unsupported client configuration, without reflecting input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidClient;

/// Explicit public/confidential client authentication policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthentication {
    /// Public clients cannot authenticate with a shared secret.
    None,
    /// Confidential clients authenticate through HTTP Basic.
    ClientSecretBasic,
}
impl ClientAuthentication {
    /// Stable wire/storage label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClientSecretBasic => "client_secret_basic",
        }
    }
    /// Rejects unsupported methods instead of advertising them.
    pub fn parse(value: &str) -> Result<Self, InvalidClient> {
        match value {
            "none" => Ok(Self::None),
            "client_secret_basic" => Ok(Self::ClientSecretBasic),
            _ => Err(InvalidClient),
        }
    }
}
/// Explicit admission policy; public directory admission never grants API scopes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientAdmission {
    /// Require direct or group assignment (the compatible default).
    #[default]
    AssignedOnly,
    /// Admit verified active members of this directory to OIDC-only clients.
    VerifiedDirectoryMembers,
}
impl ClientAdmission {
    /// Stable storage label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssignedOnly => "assigned_only",
            Self::VerifiedDirectoryMembers => "verified_directory_members",
        }
    }
    /// Parse an explicitly supported policy without fallback.
    pub fn parse(value: &str) -> Result<Self, InvalidClient> {
        match value {
            "assigned_only" => Ok(Self::AssignedOnly),
            "verified_directory_members" => Ok(Self::VerifiedDirectoryMembers),
            _ => Err(InvalidClient),
        }
    }
}
/// Editable client configuration; grants contain stable scope identities.
#[derive(Clone)]
pub struct ClientSettings {
    /// Explicit application admission, separate from resource entitlements.
    pub admission: ClientAdmission,
    /// Bounded display name.
    pub name: String,
    /// Whether online protocol operations may use this registration.
    pub enabled: bool,
    /// Explicit token endpoint authentication method.
    pub authentication: ClientAuthentication,
    /// Interactive authorization-code grant.
    pub authorization_code: bool,
    /// Rotating refresh grant, requiring authorization-code support.
    pub refresh_token: bool,
    /// Confidential machine grant, mutually exclusive with interactive grants.
    pub client_credentials: bool,
    /// Required on all interactive requests; cannot be disabled.
    pub require_pkce: bool,
    /// Proof-of-possession policy for future protocol issuance.
    pub require_dpop: bool,
    /// Require one explicit organization and current membership for interactive grants.
    pub require_organization: bool,
    /// Exact, bounded redirect registrations.
    pub redirect_uris: Vec<String>,
    /// Exact registered post-logout destinations.
    pub post_logout_redirect_uris: Vec<String>,
    /// Allowed intrinsic OIDC scopes, separate from API scope identities.
    pub oidc_scopes: Vec<String>,
    /// Explicit allowed API scopes, independently checked against user entitlement.
    pub scope_ids: Vec<IdentityId>,
}
impl ClientSettings {
    /// Validates supported combinations without granting authority or issuing tokens.
    pub fn validate(&self) -> Result<(), InvalidClient> {
        if self.admission == ClientAdmission::VerifiedDirectoryMembers
            && (!self.authorization_code
                || self.client_credentials
                || !self.scope_ids.is_empty()
                || !self.oidc_scopes.iter().any(|scope| scope == "openid"))
        {
            return Err(InvalidClient);
        }
        validate_display_name(&self.name).map_err(|_| InvalidClient)?;
        if (self.require_organization && !self.authorization_code)
            || !self.require_pkce
            || (!self.authorization_code && !self.client_credentials)
            || (self.refresh_token && !self.authorization_code)
            || (self.client_credentials
                && (self.authorization_code
                    || self.refresh_token
                    || self.authentication == ClientAuthentication::None))
            || (self.authorization_code && self.redirect_uris.is_empty())
            || (!self.authorization_code
                && (!self.redirect_uris.is_empty()
                    || !self.post_logout_redirect_uris.is_empty()
                    || !self.oidc_scopes.is_empty()))
        {
            return Err(InvalidClient);
        }
        for list in [&self.redirect_uris, &self.post_logout_redirect_uris] {
            if list.len() > 20 || list.iter().collect::<HashSet<_>>().len() != list.len() {
                return Err(InvalidClient);
            }
            for value in list {
                validate_redirect(value)?;
            }
        }
        if self.oidc_scopes.len() > 3
            || self.oidc_scopes.iter().collect::<HashSet<_>>().len() != self.oidc_scopes.len()
            || self
                .oidc_scopes
                .iter()
                .any(|s| !crate::resource::is_intrinsic_scope(s))
            || (!self.oidc_scopes.is_empty() && !self.oidc_scopes.iter().any(|s| s == "openid"))
            || self.scope_ids.len() > 100
            || self.scope_ids.iter().collect::<HashSet<_>>().len() != self.scope_ids.len()
        {
            return Err(InvalidClient);
        }
        Ok(())
    }
}
/// Exact HTTPS or loopback HTTP callbacks; no wildcards, credentials or fragments.
pub fn validate_redirect(value: &str) -> Result<(), InvalidClient> {
    if value.contains('*') {
        return Err(InvalidClient);
    }
    validate_audience(value).map_err(|_| InvalidClient)
}
