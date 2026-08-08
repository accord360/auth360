use std::{fmt, str::FromStr};

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RealmId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceId(pub String);

impl fmt::Display for RealmId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for RealmId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("rlm_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid realm identifier")
        }
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ClientId {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("cli_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid client identifier")
        }
    }
}

impl fmt::Display for ResourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ResourceId {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("res_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid resource identifier")
        }
    }
}

#[derive(Routable, Clone, PartialEq)]
pub enum Route {
    #[layout(crate::AppShell)]
    #[route("/")]
    Home {},
    #[route("/realms")]
    Realms {},
    #[route("/realms/:realm_id")]
    RealmOverview { realm_id: RealmId },
    #[route("/realms/:realm_id/clients")]
    Clients { realm_id: RealmId },
    #[route("/realms/:realm_id/clients/:client_id")]
    ClientDetail {
        realm_id: RealmId,
        client_id: ClientId,
    },
    #[route("/realms/:realm_id/resources")]
    Resources { realm_id: RealmId },
    #[route("/realms/:realm_id/resources/:resource_id")]
    ResourceDetail {
        realm_id: RealmId,
        resource_id: ResourceId,
    },
    #[route("/realms/:realm_id/security/keys")]
    SigningKeys { realm_id: RealmId },
    #[route("/realms/:realm_id/audit")]
    Audit { realm_id: RealmId },
    #[route("/realms/:realm_id/developer")]
    Developer { realm_id: RealmId },
    #[route("/realms/:realm_id/:..segments")]
    RealmNotFound {
        realm_id: RealmId,
        segments: Vec<String>,
    },
    #[route("/:..segments")]
    NotFound { segments: Vec<String> },
}

#[component]
pub fn Home() -> Element {
    rsx! {
        header { class: "page-header",
            div {
                h1 { class: "page-title", "Auth360 control plane" }
                p { class: "page-description", "Select a realm to manage the authorization kernel. Future identity, authorization, and agent domains remain unavailable until their server capabilities exist." }
            }
        }
        crate::components::authority::AuthorityCapabilityUnavailable { name: "Operator authentication and fine-grained administration".to_string() }
    }
}

#[component]
pub fn RealmOverview(realm_id: RealmId) -> Element {
    rsx! { crate::features::realms::RealmOverviewPage { realm_id } }
}

#[component]
pub fn Realms() -> Element {
    rsx! { crate::features::realms::RealmsPage {} }
}

#[component]
pub fn Clients(realm_id: RealmId) -> Element {
    rsx! { crate::features::clients::ClientsPage { realm_id } }
}

#[component]
pub fn ClientDetail(realm_id: RealmId, client_id: ClientId) -> Element {
    rsx! { crate::features::clients::ClientDetailPage { realm_id, client_id } }
}

#[component]
pub fn Resources(realm_id: RealmId) -> Element {
    rsx! { crate::features::resources::ResourcesPage { realm_id } }
}

#[component]
pub fn ResourceDetail(realm_id: RealmId, resource_id: ResourceId) -> Element {
    rsx! { crate::features::resources::ResourceDetailPage { realm_id, resource_id } }
}

#[component]
pub fn SigningKeys(realm_id: RealmId) -> Element {
    rsx! { crate::features::security::SigningKeysPage { realm_id } }
}

#[component]
pub fn Audit(realm_id: RealmId) -> Element {
    rsx! { crate::features::audit::AuditPage { realm_id } }
}

#[component]
pub fn Developer(realm_id: RealmId) -> Element {
    rsx! { crate::features::developer::DeveloperPage { realm_id } }
}

#[component]
pub fn RealmNotFound(realm_id: RealmId, segments: Vec<String>) -> Element {
    rsx! { crate::components::compositions::UnavailableState { capability: format!("Realm route /{}", segments.join("/")) } }
}

#[component]
pub fn NotFound(segments: Vec<String>) -> Element {
    rsx! { crate::components::compositions::ErrorState { message: format!("No console route exists for /{}", segments.join("/")), request_id: None } }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::{ClientId, RealmId, ResourceId, Route};

    #[test]
    fn typed_ids_reject_cross_entity_and_malformed_route_values() {
        assert!(RealmId::from_str("rlm_example").is_ok());
        assert!(RealmId::from_str("cli_example").is_err());
        assert!(ClientId::from_str("cli_example").is_ok());
        assert!(ResourceId::from_str("res_example").is_ok());
    }

    #[test]
    fn realm_context_is_preserved_in_canonical_links() {
        let route = Route::ClientDetail {
            realm_id: RealmId("rlm_example".into()),
            client_id: ClientId("cli_example".into()),
        };
        assert_eq!(route.to_string(), "/realms/rlm_example/clients/cli_example");
    }
}
