//! Bounded, credential-free Realm quick-start projections.

use serde::{Deserialize, Serialize};

use super::realm::{LifecycleStatus, OAuthApplicationType, RealmSecurityConfig};

/// Public, bounded data used by the Realm quick-start. It deliberately contains no credential,
/// code, verifier, or token fields so it is safe to serialize into SSR hydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RealmOnboardingSummary {
    pub realm: RealmOnboardingRealm,
    pub endpoints: Vec<RealmProtocolEndpoint>,
    pub checklist: Vec<RealmOnboardingItem>,
    pub clients: Vec<OAuthClientOnboardingSummary>,
    pub resource_scopes: Vec<RealmResourceScopeSummary>,
    pub active_signing_key_count: u32,
    pub usable_realm_user_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RealmOnboardingRealm {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub issuer: String,
    pub status: LifecycleStatus,
    pub security: RealmSecurityConfig,
    pub revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RealmProtocolEndpoint {
    pub code: String,
    pub url: Option<String>,
    pub available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RealmOnboardingItem {
    pub code: String,
    pub state: RealmOnboardingState,
    pub explanation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(utoipa::ToSchema)]
pub enum RealmOnboardingState {
    Complete,
    Incomplete,
    Blocked,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OAuthClientOnboardingSummary {
    pub id: String,
    pub name: String,
    pub application_type: OAuthApplicationType,
    pub status: LifecycleStatus,
    pub config_revision: i64,
    pub callback_count: u32,
    pub credential_count: u32,
    pub allowed_scope_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RealmResourceScopeSummary {
    pub resource_server_id: String,
    pub audience: String,
    pub scope_id: String,
    pub scope: String,
}
