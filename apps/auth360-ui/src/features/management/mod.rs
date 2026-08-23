//! Management-plane administration: the Tenant's own User directory, Tenant Groups, roles, and
//! resource sets. These identities and mappings are wholly separate from Realm Users and Realm
//! Groups — see [`crate::features::realm`] for the application-identity plane.

pub mod groups;
pub mod resource_sets;
pub mod users;
