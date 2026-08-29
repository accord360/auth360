//! Management-plane reusable feature logic shared across more than one `pages/**` screen. Page
//! bodies live under `pages/tenants/$tenant_id/**`; this module holds only what those pages
//! import from each other. These identities and mappings are wholly separate from Realm Users
//! and Realm Groups — see [`crate::features::realm`] for the application-identity plane.

pub mod role_grant;
