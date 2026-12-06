//! Customer-owned HTTP, persistence and observability adapters.
mod account_store;
pub mod auth_config;
pub mod bootstrap;
pub mod business_http;
pub mod config;
mod directory_http;
pub mod directory_store;
pub mod docs;
mod export;
pub mod http;
pub mod identity_store;
pub mod passkey_authentication;
pub mod passkey_config;
pub mod passkey_enrollment;
mod passkey_http;
pub mod passkey_management;
mod passkey_policy;
pub mod passkey_recovery;
pub mod passkey_registration;
pub mod passkey_signup;
pub mod postgres;
pub mod telemetry;
pub mod transport;

mod customer_http;
mod customer_store;

pub mod challenge_store;

pub mod delivery_store;

pub mod mail;
pub mod relay_mail;

pub mod delivery_config;
pub mod delivery_runtime;

pub mod enrollment_store;

mod enrollment_http;

mod group_http;
mod group_store;

mod resource_store;

mod resource_http;

mod client_store;

mod client_http;

mod role_store;

mod role_http;

mod authority_store;

mod authority_http;

pub mod custody;
pub mod ovh_config;
pub mod signing_config;

pub mod signing_store;

mod signing_http;

mod dpop;
mod protocol_store;

mod protocol_http;

mod token_inspection;

mod interaction_store;

mod interaction_http;

mod code_exchange;

mod user_tokens;

mod refresh_exchange;

mod userinfo_store;

mod logout_store;

mod organization_store;

mod organization_http;

mod notification_store;

mod organization_invitation_store;

mod administrator_store;

mod administrator_challenges;

mod administrator_http;

pub mod operator_recovery;

mod organization_protocol;

mod session_evidence;

pub mod provider_network;

pub mod provider_store;

mod provider_token;

mod federation_store;

mod provider_http;

mod federation_http;

mod audit_http;
mod audit_store;

pub mod cleanup;

mod presentation_http;
mod presentation_store;

pub mod vault_store;

pub mod vault_config;

mod connector_http;
mod connector_store;

mod connection_store;
mod delegation_protocol;

mod connection_http;

/// Personal connection consent persistence and provider composition.
pub mod connection_authorization;

pub mod connection_revocation;

mod agent_http;
mod agent_runtime;

mod agent_action_http;
/// Current app-bound provider authorization.
mod provider_broker;
mod provider_broker_http;
mod provider_consent;

mod agent_access_http;
mod delegation_history_http;

mod lifecycle_http;
mod lifecycle_store;
