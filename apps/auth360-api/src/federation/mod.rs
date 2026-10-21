//! Upstream federation, separate from Auth360's downstream OAuth issuer.
pub(crate) mod protocol;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) mod account;
pub(crate) mod api;
pub(crate) mod providers;
mod service;
