use dioxus::prelude::*;

use crate::pages::{
    console::Console,
    index::Landing,
    not_found::NotFound,
    realm::realm_id::{
        clients::{StandaloneRealmClient, StandaloneRealmClients},
        groups::{StandaloneRealmGroup, StandaloneRealmGroups},
        index::StandaloneRealm,
        resources::{StandaloneRealmResource, StandaloneRealmResources},
        roles::StandaloneRealmRoles,
        users::{StandaloneRealmUser, StandaloneRealmUsers},
    },
    signup::Signup,
    tenants::tenant_id::realms::realm_id::{
        clients::{TenantRealmClient, TenantRealmClients},
        groups::{TenantRealmGroup, TenantRealmGroups},
        index::TenantRealm,
        resources::{TenantRealmResource, TenantRealmResources},
        roles::TenantRealmRoles,
        users::{TenantRealmUser, TenantRealmUsers},
    },
    tenants::{
        index::Tenants,
        tenant_id::{
            groups::{TenantGroup, TenantGroups},
            index::Tenant,
            resource_sets::TenantResourceSets,
            users::{TenantUser, TenantUsers},
        },
    },
};

#[derive(Routable, Clone, PartialEq)]
pub enum Route {
    #[route("/")]
    Landing {},
    #[route("/register")]
    Signup {},
    #[layout(crate::AppShell)]
    #[route("/console")]
    Console {},
    #[route("/tenants")]
    Tenants {},
    #[route("/tenants/:tenant_id")]
    Tenant { tenant_id: String },
    #[route("/tenants/:tenant_id/groups")]
    TenantGroups { tenant_id: String },
    #[route("/tenants/:tenant_id/groups/:group_id")]
    TenantGroup { tenant_id: String, group_id: String },
    #[route("/tenants/:tenant_id/users")]
    TenantUsers { tenant_id: String },
    #[route("/tenants/:tenant_id/users/:user_id")]
    TenantUser { tenant_id: String, user_id: String },
    #[route("/tenants/:tenant_id/resource-sets")]
    TenantResourceSets { tenant_id: String },
    #[nest("/tenants/:tenant_id/realms/:realm_id")]
    #[layout(crate::pages::tenants::tenant_id::realms::realm_id::route::TenantRealmLayout)]
    #[route("/users")]
    TenantRealmUsers { tenant_id: String, realm_id: String },
    #[route("/users/:realm_user_id")]
    TenantRealmUser {
        tenant_id: String,
        realm_id: String,
        realm_user_id: String,
    },
    #[route("/groups")]
    TenantRealmGroups { tenant_id: String, realm_id: String },
    #[route("/groups/:group_id")]
    TenantRealmGroup {
        tenant_id: String,
        realm_id: String,
        group_id: String,
    },
    #[route("/roles")]
    TenantRealmRoles { tenant_id: String, realm_id: String },
    #[route("/resources")]
    TenantRealmResources { tenant_id: String, realm_id: String },
    #[route("/resources/:resource_id")]
    TenantRealmResource {
        tenant_id: String,
        realm_id: String,
        resource_id: String,
    },
    #[route("/clients")]
    TenantRealmClients { tenant_id: String, realm_id: String },
    #[route("/clients/:client_id")]
    TenantRealmClient {
        tenant_id: String,
        realm_id: String,
        client_id: String,
    },
    #[route("/")]
    TenantRealm { tenant_id: String, realm_id: String },
    #[end_layout]
    #[end_nest]
    #[nest("/realm/:realm_id")]
    #[layout(crate::pages::realm::realm_id::route::StandaloneRealmLayout)]
    #[route("/users")]
    StandaloneRealmUsers { realm_id: String },
    #[route("/users/:realm_user_id")]
    StandaloneRealmUser {
        realm_id: String,
        realm_user_id: String,
    },
    #[route("/groups")]
    StandaloneRealmGroups { realm_id: String },
    #[route("/groups/:group_id")]
    StandaloneRealmGroup { realm_id: String, group_id: String },
    #[route("/roles")]
    StandaloneRealmRoles { realm_id: String },
    #[route("/resources")]
    StandaloneRealmResources { realm_id: String },
    #[route("/resources/:resource_id")]
    StandaloneRealmResource {
        realm_id: String,
        resource_id: String,
    },
    #[route("/clients")]
    StandaloneRealmClients { realm_id: String },
    #[route("/clients/:client_id")]
    StandaloneRealmClient { realm_id: String, client_id: String },
    #[route("/")]
    StandaloneRealm { realm_id: String },
    #[end_layout]
    #[end_nest]
    #[route("/:..segments")]
    NotFound { segments: Vec<String> },
}

#[cfg(test)]
mod tests {
    use super::Route;

    #[test]
    fn public_landing_and_management_routes_are_separate() {
        assert_eq!(Route::Landing {}.to_string(), "/");
        assert_eq!(Route::Signup {}.to_string(), "/register");
        assert_eq!(Route::Tenants {}.to_string(), "/tenants");
        // The "Log in" CTA's redirect target is asserted in `pages/index.rs`'s own
        // `landing_offers_login_redirecting_back_to_the_tenant_directory` test.
    }

    #[test]
    fn standalone_realm_users_is_reachable_without_a_pre_known_realm_user_id() {
        assert_eq!(
            Route::StandaloneRealmUsers {
                realm_id: "r1".into()
            }
            .to_string(),
            "/realm/r1/users"
        );
    }
}
