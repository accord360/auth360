//! Realm security configuration and OAuth Client protocol settings.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(utoipa::ToSchema)]
pub enum LifecycleStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(utoipa::ToSchema)]
pub enum DpopPolicy {
    Optional,
    RequiredForAgents,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RealmSecurityConfig {
    #[serde(default)]
    pub oidc_enabled: bool,
    /// Kept serde-defaulted, and matching the same fallback `oauth.rs`/`discovery.rs` already use
    /// when this field is absent from stored JSON, so a minimal or legacy `security_config` reads
    /// identically everywhere rather than failing strict deserialization.
    #[serde(default = "default_access_token_ttl_seconds")]
    pub access_token_ttl_seconds: u32,
    /// Kept serde-defaulted so an old Realm JSON document remains readable during rollout.
    #[serde(default = "default_refresh_token_ttl_seconds")]
    pub refresh_token_ttl_seconds: u32,
    #[serde(default = "default_agent_token_ttl_seconds")]
    pub agent_token_ttl_seconds: u32,
    #[serde(default = "default_authorization_code_ttl_seconds")]
    pub authorization_code_ttl_seconds: u32,
    #[serde(default = "default_refresh_token_rotation")]
    pub refresh_token_rotation: bool,
    #[serde(default = "default_dpop_policy")]
    pub dpop_policy: DpopPolicy,
}

impl Default for RealmSecurityConfig {
    fn default() -> Self {
        Self {
            oidc_enabled: false,
            access_token_ttl_seconds: 600,
            refresh_token_ttl_seconds: default_refresh_token_ttl_seconds(),
            agent_token_ttl_seconds: 300,
            authorization_code_ttl_seconds: 60,
            refresh_token_rotation: true,
            dpop_policy: DpopPolicy::Optional,
        }
    }
}

pub const fn default_access_token_ttl_seconds() -> u32 {
    900
}

pub const fn default_refresh_token_ttl_seconds() -> u32 {
    1_209_600
}

pub const fn default_agent_token_ttl_seconds() -> u32 {
    300
}

pub const fn default_authorization_code_ttl_seconds() -> u32 {
    60
}

pub const fn default_refresh_token_rotation() -> bool {
    true
}

pub const fn default_dpop_policy() -> DpopPolicy {
    DpopPolicy::Optional
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthClientType {
    Public,
    Confidential,
}

/// The administrator-selected application use case. This is intentionally separate from the
/// effective OAuth protocol fields: Native and SPA clients are both public PKCE clients today.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(utoipa::ToSchema)]
pub enum OAuthApplicationType {
    Native,
    #[default]
    SinglePageWeb,
    RegularWeb,
    MachineToMachine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    None,
    ClientSecretBasic,
    PrivateKeyJwt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOAuthClientRequest {
    pub name: String,
    #[serde(default)]
    pub application_type: OAuthApplicationType,
    pub client_type: OAuthClientType,
    pub token_endpoint_auth_method: ClientAuthMethod,
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub require_dpop: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_keep_oidc_disabled_and_rotation_enabled() {
        let config = RealmSecurityConfig::default();
        assert!(!config.oidc_enabled);
        assert!(config.refresh_token_rotation);
    }

    #[test]
    fn missing_stored_security_fields_keep_compatible_fallbacks() {
        let config: RealmSecurityConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(config.access_token_ttl_seconds, 900);
        assert_eq!(config.refresh_token_ttl_seconds, 1_209_600);
        assert_eq!(config.agent_token_ttl_seconds, 300);
        assert_eq!(config.authorization_code_ttl_seconds, 60);
        assert!(!config.oidc_enabled);
        assert!(config.refresh_token_rotation);
        assert_eq!(config.dpop_policy, DpopPolicy::Optional);
    }
}
