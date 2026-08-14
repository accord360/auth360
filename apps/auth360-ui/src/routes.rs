use std::{fmt, str::FromStr};

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};
use url::form_urlencoded;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RealmId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UserId(pub String);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CollectionRouteQuery {
    pub search: String,
    pub status: String,
    pub cursor: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditRouteQuery {
    pub event_type: String,
    pub object_type: String,
    pub object_id: String,
    pub outcome: String,
    pub request_id: String,
    pub trace_id: String,
    pub from: String,
    pub until: String,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuditEventId(pub String);

fn parse_query(value: &str) -> std::collections::HashMap<String, String> {
    form_urlencoded::parse(value.as_bytes())
        .filter(|(key, value)| key.len() <= 32 && value.len() <= 512)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

impl From<&str> for CollectionRouteQuery {
    fn from(value: &str) -> Self {
        let mut values = parse_query(value);
        Self {
            search: values.remove("search").unwrap_or_default(),
            status: values.remove("status").unwrap_or_default(),
            cursor: values.remove("cursor").filter(|value| !value.is_empty()),
        }
    }
}

impl fmt::Display for CollectionRouteQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        if !self.search.is_empty() {
            serializer.append_pair("search", &self.search);
        }
        if !self.status.is_empty() {
            serializer.append_pair("status", &self.status);
        }
        if let Some(cursor) = &self.cursor {
            serializer.append_pair("cursor", cursor);
        }
        formatter.write_str(&serializer.finish())
    }
}

impl From<&str> for AuditRouteQuery {
    fn from(value: &str) -> Self {
        let mut values = parse_query(value);
        Self {
            event_type: values.remove("event_type").unwrap_or_default(),
            object_type: values.remove("object_type").unwrap_or_default(),
            object_id: values.remove("object_id").unwrap_or_default(),
            outcome: values.remove("outcome").unwrap_or_default(),
            request_id: values.remove("request_id").unwrap_or_default(),
            trace_id: values.remove("trace_id").unwrap_or_default(),
            from: values.remove("from").unwrap_or_default(),
            until: values.remove("until").unwrap_or_default(),
            cursor: values.remove("cursor").filter(|value| !value.is_empty()),
        }
    }
}

impl fmt::Display for AuditRouteQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        for (name, value) in [
            ("event_type", self.event_type.as_str()),
            ("object_type", self.object_type.as_str()),
            ("object_id", self.object_id.as_str()),
            ("outcome", self.outcome.as_str()),
            ("request_id", self.request_id.as_str()),
            ("trace_id", self.trace_id.as_str()),
            ("from", self.from.as_str()),
            ("until", self.until.as_str()),
        ] {
            if !value.is_empty() {
                serializer.append_pair(name, value);
            }
        }
        if let Some(cursor) = &self.cursor {
            serializer.append_pair("cursor", cursor);
        }
        formatter.write_str(&serializer.finish())
    }
}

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

impl fmt::Display for UserId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for UserId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let suffix = value.strip_prefix("usr_");
        if suffix.is_some_and(|suffix| {
            suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            Ok(Self(value.into()))
        } else {
            Err("invalid User identifier")
        }
    }
}

impl fmt::Display for AuditEventId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for AuditEventId {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("aev_") && value.len() <= 128 {
            Ok(Self(value.into()))
        } else {
            Err("invalid audit event identifier")
        }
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
    #[route("/login/:interaction")]
    HostedUserLogin { interaction: String },
    #[layout(crate::AppShell)]
    #[route("/")]
    Home {},
    #[route("/realms")]
    Realms {},
    #[route("/realms/:realm_id")]
    RealmOverview { realm_id: RealmId },
    #[route("/realms/:realm_id/clients?:..query")]
    Clients {
        realm_id: RealmId,
        query: CollectionRouteQuery,
    },
    #[route("/realms/:realm_id/clients/:client_id")]
    ClientDetail {
        realm_id: RealmId,
        client_id: ClientId,
    },
    #[route("/realms/:realm_id/users?:..query")]
    Users {
        realm_id: RealmId,
        query: CollectionRouteQuery,
    },
    #[route("/realms/:realm_id/users/:user_id")]
    UserDetail { realm_id: RealmId, user_id: UserId },
    #[route("/realms/:realm_id/resources")]
    Resources { realm_id: RealmId },
    #[route("/realms/:realm_id/resources/:resource_id")]
    ResourceDetail {
        realm_id: RealmId,
        resource_id: ResourceId,
    },
    #[route("/realms/:realm_id/security/keys")]
    SigningKeys { realm_id: RealmId },
    #[route("/realms/:realm_id/audit?:..query")]
    Audit {
        realm_id: RealmId,
        query: AuditRouteQuery,
    },
    #[route("/realms/:realm_id/audit/:audit_event_id")]
    AuditDetail {
        realm_id: RealmId,
        audit_event_id: AuditEventId,
    },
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
pub fn HostedUserLogin(interaction: String) -> Element {
    rsx! { crate::features::login::HostedUserLoginPage { interaction } }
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
pub fn Clients(realm_id: RealmId, query: CollectionRouteQuery) -> Element {
    rsx! { crate::features::clients::ClientsPage { realm_id, query } }
}

#[component]
pub fn ClientDetail(realm_id: RealmId, client_id: ClientId) -> Element {
    rsx! { crate::features::clients::ClientDetailPage { realm_id, client_id } }
}

#[component]
pub fn Users(realm_id: RealmId, query: CollectionRouteQuery) -> Element {
    rsx! { crate::features::users::UsersPage { realm_id, query } }
}

#[component]
pub fn UserDetail(realm_id: RealmId, user_id: UserId) -> Element {
    rsx! { crate::features::users::UserDetailPage { realm_id, user_id } }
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
pub fn Audit(realm_id: RealmId, query: AuditRouteQuery) -> Element {
    rsx! { crate::features::audit::AuditPage { realm_id, query } }
}

#[component]
pub fn AuditDetail(realm_id: RealmId, audit_event_id: AuditEventId) -> Element {
    rsx! { crate::features::audit::AuditDetailPage { realm_id, audit_event_id } }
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

    use super::{
        AuditRouteQuery, ClientId, CollectionRouteQuery, RealmId, ResourceId, Route, UserId,
    };

    #[test]
    fn typed_ids_reject_cross_entity_and_malformed_route_values() {
        assert!(RealmId::from_str("rlm_example").is_ok());
        assert!(RealmId::from_str("cli_example").is_err());
        assert!(ClientId::from_str("cli_example").is_ok());
        assert!(ResourceId::from_str("res_example").is_ok());
        assert!(UserId::from_str("usr_0123456789abcdef0123456789abcdef").is_ok());
        assert!(UserId::from_str("opr_0123456789abcdef0123456789abcdef").is_err());
    }

    #[test]
    fn realm_context_is_preserved_in_canonical_links() {
        let route = Route::ClientDetail {
            realm_id: RealmId("rlm_example".into()),
            client_id: ClientId("cli_example".into()),
        };
        assert_eq!(route.to_string(), "/realms/rlm_example/clients/cli_example");
        let user = Route::UserDetail {
            realm_id: RealmId("rlm_example".into()),
            user_id: UserId("usr_0123456789abcdef0123456789abcdef".into()),
        };
        assert_eq!(
            user.to_string(),
            "/realms/rlm_example/users/usr_0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn collection_queries_round_trip_only_supported_fields() {
        let query = CollectionRouteQuery::from("search=Agent+App&status=active&ignored=secret");
        assert_eq!(query.search, "Agent App");
        assert_eq!(query.status, "active");
        assert_eq!(query.to_string(), "search=Agent+App&status=active");

        let audit = AuditRouteQuery::from("event_type=realm.created&outcome=success");
        assert_eq!(audit.event_type, "realm.created");
        assert_eq!(
            audit.to_string(),
            "event_type=realm.created&outcome=success"
        );
    }

    #[test]
    fn deep_linked_filter_state_is_restored_for_every_supported_audit_field() {
        let canonical = "event_type=client.created&object_type=client&object_id=cli_1\
&outcome=success&request_id=req_1&trace_id=trc_1&from=2026-01-01T00%3A00%3A00Z\
&until=2026-02-01T00%3A00%3A00Z&cursor=opaque";
        let restored = AuditRouteQuery::from(canonical);

        assert_eq!(restored.object_id, "cli_1");
        assert_eq!(restored.from, "2026-01-01T00:00:00Z");
        assert_eq!(restored.cursor.as_deref(), Some("opaque"));
        assert_eq!(restored.to_string(), canonical);
        assert_eq!(
            AuditRouteQuery::from(restored.to_string().as_str()),
            restored
        );
    }

    #[test]
    fn unsupported_and_oversized_query_values_never_reach_the_management_api() {
        // An unmodelled filter must not survive the round trip as if it were honoured.
        let injected = CollectionRouteQuery::from("search=app&realm_id=rlm_other&limit=10000");
        assert_eq!(injected.search, "app");
        assert_eq!(injected.to_string(), "search=app");

        let oversized = format!("search={}", "a".repeat(513));
        assert!(
            CollectionRouteQuery::from(oversized.as_str())
                .search
                .is_empty()
        );

        let empty_cursor = CollectionRouteQuery::from("cursor=");
        assert_eq!(empty_cursor.cursor, None);
    }
}
