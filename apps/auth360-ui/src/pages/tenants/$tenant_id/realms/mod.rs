//! `/tenants/:tenant_id/realms/:realm_id`-scoped children (managed mode).

#[path = "$realm_id/mod.rs"]
pub mod realm_id;
