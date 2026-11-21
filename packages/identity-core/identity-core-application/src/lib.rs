//! Shared password authentication and session lifecycle orchestration.
//!
//! Consumers inject capability-specific ports. Storage adapters must satisfy the
//! documented atomicity contracts; these use cases do not grant product permissions.

#[doc = include_str!("../README.md")]
/// Library integration and verification guide.
pub mod guide {}

pub mod authentication;
pub mod passkey;
pub mod ports;
pub mod session;

/// Constrained external action contracts and safe result projections.
pub mod connected_action;
pub mod delegation;
pub mod vault;
