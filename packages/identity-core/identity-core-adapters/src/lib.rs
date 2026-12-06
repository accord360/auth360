//! Concrete infrastructure implementations of application-owned ports.
//!
//! Crypto configuration and resource limits remain outside the domain/application.

#![doc = include_str!("../README.md")]

pub mod clock;
pub mod passkey;
pub mod password;
mod random;
pub mod session_token;

pub mod opaque_token;

pub mod envelope;

pub mod signing;

pub mod ovh_kms;

#[cfg(feature = "aws-kms")]
pub mod kms;

pub mod vault_envelope;

pub mod google_calendar;

pub mod provider_token;

pub mod oauth_connector;

/// Shared outbound transactional email handoff; products own templates and queues.
pub mod relay_mail;
