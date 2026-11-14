//! Framework-independent operational application contracts.
//!
//! ```
//! use customer_identity_application::{Readiness, ReadinessProbe, Unavailable};
//! struct Available;
//! impl ReadinessProbe for Available {
//!     async fn check(&self) -> Result<(), Unavailable> { Ok(()) }
//! }
//! let operation = Readiness::new(Available);
//! # let _ = operation;
//! ```
pub mod administration;
pub mod customer;

use std::future::Future;

/// Sanitized inability to establish readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// Narrow persistence capability needed by the readiness operation.
pub trait ReadinessProbe: Send + Sync {
    /// Checks current installation compatibility without mutating persistence.
    fn check(&self) -> impl Future<Output = Result<(), Unavailable>> + Send;
}

/// Determines whether this process can serve its implemented capabilities.
pub struct Readiness<P> {
    /// Injected persistence capability.
    probe: P,
}

/// Constructor injection keeps runtime and database selection outside the use case.
impl<P: ReadinessProbe> Readiness<P> {
    /// Wraps the selected probe.
    pub fn new(probe: P) -> Self {
        Self { probe }
    }
    /// Returns a sanitized failure if the installation cannot be read or is incompatible.
    pub async fn execute(&self) -> Result<(), Unavailable> {
        self.probe.check().await
    }
}
pub mod account;
pub mod bootstrap;

pub mod challenge;

pub mod delivery;

pub mod enrollment;
pub mod passkey;

pub mod group;

pub mod resource;

pub mod client;

pub mod role;

pub mod authority;

pub mod signing;

pub mod protocol;

pub mod interaction;

pub mod organization;

pub mod administrator;

pub mod provider;

pub mod federation;

pub mod audit;

pub mod maintenance;

pub mod presentation;

pub mod connection;
pub mod connector;

pub mod agent;
/// Customer-owned agent consent views and revocation.
pub mod agent_access;
/// Internal authentication contract for delegated agent invocations.
pub mod agent_runtime;
/// Permanent actor and connector lifecycle boundaries.
pub mod lifecycle;
