//! Shared application contracts for identity authentication.
//!
//! Currently exposes a clock port and session input/error types. Authentication
//! use cases and transactional storage ports are planned but not implemented.

pub mod ports;
pub mod session;
