//! Contracts describing how an Auth360 deployment is configured and whether it
//! is ready to serve.
//!
//! Auth360 ships as one product in two explicit modes. A standalone deployment
//! is a complete single-Realm IdP with no Tenant concepts at runtime; a managed
//! deployment adds the Tenant and multi-Realm control plane around the same
//! Realm core. The mode is configured, never inferred, and a deployment fails
//! closed when its mode-specific configuration is missing or contradictory.

use serde::{Deserialize, Serialize};

use crate::ids::RealmId;

/// The configured product mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    /// One Realm, no Tenants. Tenant, billing, Realm-list, and multi-Realm
    /// provisioning operations are absent from the route surface entirely.
    Standalone,
    /// Tenants own Realms; the same Realm core serves each of them.
    Managed,
}

impl DeploymentMode {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Managed => "managed",
        }
    }

    /// Whether Tenant and multi-Realm control-plane operations exist at all.
    pub const fn has_tenant_control_plane(self) -> bool {
        matches!(self, Self::Managed)
    }
}

/// Whether the first management administrator has been provisioned.
///
/// Bootstrap runs at most once. After completion, configured bootstrap inputs
/// create no User and reset no credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapState {
    Uninitialized,
    Completed,
}

/// Bootstrap status as reported to an operator.
///
/// Carries no identifier and no credential material: an operator needs to know
/// *whether* initialization happened, not who it created or with what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStatus {
    pub state: BootstrapState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    /// True while the initial administrator still holds the bootstrap
    /// credential. Until it rotates, that User may only replace its credential
    /// and perform bounded recovery.
    pub rotation_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessStatus {
    Pass,
    Fail,
}

/// A single readiness dependency.
///
/// `detail` is a fixed server-authored string. It never contains a connection
/// string, credential, identifier, or configuration value, because readiness is
/// commonly exposed to orchestrators on an unauthenticated endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessCheck {
    pub name: ReadinessDependency,
    pub status: ReadinessStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The dependencies readiness covers.
///
/// A closed set so a check cannot be added to the wire format without being
/// named here, and so an operator can rely on the names in alerting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessDependency {
    Database,
    /// Every published migration has been applied.
    Migrations,
    /// The identity cutover gate has advanced, meaning parity was verified.
    CutoverGate,
    /// Mode-specific configuration is present and self-consistent.
    DeploymentMode,
    Bootstrap,
    /// Standalone mode resolves exactly one Realm.
    RealmCount,
    /// The Realm's issuer is configured and valid.
    Issuer,
    /// A usable active signing key exists, so tokens can actually be signed.
    SigningBackend,
    /// Remaining dependencies the authorization and token endpoints need.
    ProtocolDependencies,
}

/// Readiness for the configured mode.
///
/// Liveness is reported separately and stays available while readiness fails, so
/// a misconfigured deployment is restarted by an operator rather than
/// crash-looped by an orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessReport {
    pub ready: bool,
    pub mode: DeploymentMode,
    pub checks: Vec<ReadinessCheck>,
}

impl ReadinessReport {
    /// Ready only when every check passes. There is no advisory or degraded
    /// state: a failing dependency means protected traffic is not served.
    pub fn is_ready(&self) -> bool {
        self.ready
            && self
                .checks
                .iter()
                .all(|check| check.status == ReadinessStatus::Pass)
    }

    pub fn failing(&self) -> impl Iterator<Item = ReadinessDependency> + '_ {
        self.checks
            .iter()
            .filter(|check| check.status == ReadinessStatus::Fail)
            .map(|check| check.name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessReport {
    pub alive: bool,
}

/// The single Realm a standalone deployment serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneRealmConfiguration {
    pub realm_id: RealmId,
    pub issuer: String,
    pub name: String,
}

#[cfg(test)]
mod tests {
    use super::{
        BootstrapState, BootstrapStatus, DeploymentMode, ReadinessCheck, ReadinessDependency,
        ReadinessReport, ReadinessStatus,
    };
    use serde_json::json;

    fn check(name: ReadinessDependency, status: ReadinessStatus) -> ReadinessCheck {
        ReadinessCheck {
            name,
            status,
            detail: None,
        }
    }

    /// Tenant operations exist only in managed mode; that is the product
    /// boundary, so it is a property of the mode rather than a runtime flag.
    #[test]
    fn only_managed_mode_has_a_tenant_control_plane() {
        assert!(DeploymentMode::Managed.has_tenant_control_plane());
        assert!(!DeploymentMode::Standalone.has_tenant_control_plane());
        assert_eq!(DeploymentMode::Standalone.code(), "standalone");

        // The mode must be stated, never guessed: nothing resembling a default
        // or automatic value deserializes.
        assert!(serde_json::from_str::<DeploymentMode>(r#""auto""#).is_err());
        assert!(serde_json::from_str::<DeploymentMode>(r#""default""#).is_err());
        assert!(serde_json::from_str::<DeploymentMode>(r#""hybrid""#).is_err());
    }

    /// A single failing dependency must make the whole report unready, even if
    /// the top-level flag says otherwise — the flag is the summary, not the
    /// source of truth.
    #[test]
    fn readiness_fails_closed_on_any_failing_dependency() {
        let ready = ReadinessReport {
            ready: true,
            mode: DeploymentMode::Standalone,
            checks: vec![
                check(ReadinessDependency::Database, ReadinessStatus::Pass),
                check(ReadinessDependency::Migrations, ReadinessStatus::Pass),
                check(ReadinessDependency::Bootstrap, ReadinessStatus::Pass),
                check(ReadinessDependency::RealmCount, ReadinessStatus::Pass),
                check(ReadinessDependency::SigningBackend, ReadinessStatus::Pass),
            ],
        };
        assert!(ready.is_ready());
        assert_eq!(ready.failing().count(), 0);

        // A standalone deployment whose signing material is unusable must not
        // report ready, because it cannot issue.
        let mut unsigned = ready.clone();
        unsigned.checks.push(check(
            ReadinessDependency::SigningBackend,
            ReadinessStatus::Fail,
        ));
        assert!(!unsigned.is_ready());
        assert_eq!(
            unsigned.failing().collect::<Vec<_>>(),
            vec![ReadinessDependency::SigningBackend]
        );

        // A stale summary flag cannot make a failing deployment look ready.
        let contradictory = ReadinessReport {
            ready: true,
            mode: DeploymentMode::Managed,
            checks: vec![check(
                ReadinessDependency::DeploymentMode,
                ReadinessStatus::Fail,
            )],
        };
        assert!(!contradictory.is_ready());

        // Nor can a passing check list override an explicit not-ready summary.
        let refused = ReadinessReport {
            ready: false,
            mode: DeploymentMode::Managed,
            checks: vec![check(ReadinessDependency::Database, ReadinessStatus::Pass)],
        };
        assert!(!refused.is_ready());
    }

    /// Readiness is routinely unauthenticated, so its wire format must not have
    /// anywhere to put configuration or secrets.
    #[test]
    fn readiness_and_bootstrap_reports_expose_no_secrets() {
        let report = ReadinessReport {
            ready: false,
            mode: DeploymentMode::Standalone,
            checks: vec![ReadinessCheck {
                name: ReadinessDependency::Issuer,
                status: ReadinessStatus::Fail,
                detail: Some("The configured issuer is not a valid HTTPS URL.".into()),
            }],
        };
        let value = serde_json::to_value(&report).expect("serialize");
        for leaked in [
            "database_url",
            "issuer",
            "bootstrap_password",
            "bootstrap_identifier",
            "signing_key",
        ] {
            assert!(value.get(leaked).is_none(), "{leaked} must not appear");
        }

        let status = BootstrapStatus {
            state: BootstrapState::Completed,
            completed_at: Some("2026-08-17T00:00:00Z".into()),
            rotation_required: true,
        };
        let value = serde_json::to_value(&status).expect("serialize");
        assert_eq!(value["state"], "completed");
        assert_eq!(value["rotation_required"], true);
        for leaked in ["identifier", "email", "password", "verifier", "user_id"] {
            assert!(value.get(leaked).is_none(), "{leaked} must not appear");
        }
    }

    #[test]
    fn readiness_dependency_names_are_a_closed_stable_set() {
        assert_eq!(
            serde_json::to_string(&ReadinessDependency::CutoverGate).unwrap(),
            r#""cutover_gate""#
        );
        assert_eq!(
            serde_json::to_string(&ReadinessDependency::SigningBackend).unwrap(),
            r#""signing_backend""#
        );
        assert!(serde_json::from_str::<ReadinessDependency>(r#""redis""#).is_err());

        // Bootstrap state has exactly two values; nothing suggests a partially
        // initialized deployment is servable.
        assert!(serde_json::from_value::<BootstrapState>(json!("in_progress")).is_err());
        assert!(serde_json::from_value::<BootstrapState>(json!("partial")).is_err());
    }
}
