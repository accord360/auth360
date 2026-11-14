//! Shared identity, credential and session rules without storage or transport I/O.
//!
//! These values describe local state; constructing them does not authenticate a
//! caller or prove that a record exists. Application services enforce authority.

pub mod credential;
pub mod identity;
pub mod passkey;
pub mod session;

pub mod connection;
pub mod delegation;
pub mod provider_scope;
