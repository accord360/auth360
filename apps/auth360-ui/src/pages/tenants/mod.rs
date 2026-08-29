//! `/tenants` and its `:tenant_id`-scoped children.

pub mod index;
#[path = "$tenant_id/mod.rs"]
pub mod tenant_id;
