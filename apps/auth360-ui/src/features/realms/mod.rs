//! Realm collection, creation, overview, and revision-safe configuration.

use dioxus::prelude::*;
use shared::{
    CollectionQuery, ConsolePermission, CreateRealmRequest, LifecycleStatus, Realm,
    RealmSecurityConfig, UpdateRealmRequest,
};

use crate::{
    api::server_functions::{
        create_realm, get_realm, get_realm_issuer_base, list_realms, update_realm,
    },
    components::{
        button::Button,
        compositions::{
            EmptyState, ErrorState, InlineCopy, JsonInspector, LoadingTable, StatusBadge,
        },
    },
    routes::{RealmId, Route},
};

#[component]
pub fn RealmsPage() -> Element {
    let operator = try_consume_context::<crate::state::WorkspaceStateContext>();
    // Realms are read back scoped to the selected Workspace, so a new Realm has
    // to be created there. Creating it in some other Workspace the Account owns
    // would leave it invisible in the collection that just created it.
    let creation_workspace_id = operator.and_then(|operator| operator.selected_workspace_id());
    let can_create = creation_workspace_id.is_some()
        && operator.is_some_and(|operator| {
            operator.permits(ConsolePermission::RealmManage, None)
                || operator
                    .owner_workspace_id()
                    .is_some_and(|owned| creation_workspace_id.as_deref() == Some(owned.as_str()))
        });
    let creation_workspace_id = creation_workspace_id.unwrap_or_default();
    let mut realms = use_server_future(|| {
        list_realms(CollectionQuery {
            limit: Some(50),
            ..Default::default()
        })
    })?;
    let issuer_base = use_server_future(get_realm_issuer_base)?;
    let realm_directory = try_consume_context::<crate::state::RealmDirectoryContext>();
    let navigator = use_navigator();
    let mut creating = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut slug = use_signal(String::new);
    let mut mutation_error = use_signal(|| None::<String>);
    let derived_issuer = issuer_base()
        .and_then(Result::ok)
        .map(|base| derive_realm_issuer(&base, &slug()))
        .unwrap_or_default();
    let submitted_issuer = derived_issuer.clone();
    rsx! {
        header { class: "page-header",
            div {
                h1 { class: "page-title", "Realms" }
                p { class: "page-description", "Logical authorization servers and trust boundaries. Aggregate identity counts are intentionally unavailable until their backend models exist." }
            }
            if can_create { div { class: "page-actions",
                Button { onclick: move |_| creating.set(!creating()), if creating() { "Cancel" } else { "Create realm" } }
            } }
        }
        if can_create && creating() {
            section { class: "panel", style: "margin-bottom: 1rem",
                div { class: "panel-header", h2 { class: "panel-title", "New realm" } }
                form { class: "panel-body", onsubmit: move |event| {
                    event.prevent_default();
                    let input = CreateRealmRequest {
                        workspace_id: creation_workspace_id.clone(),
                        slug: slug().trim().into(),
                        name: name().trim().into(),
                        issuer: submitted_issuer.clone(),
                        security: RealmSecurityConfig::default(),
                    };
                    spawn(async move {
                        match create_realm(input).await {
                            Ok(realm) => {
                                realms.restart();
                                if let Some(directory) = realm_directory {
                                    directory.refresh();
                                }
                                creating.set(false);
                                mutation_error.set(None);
                                navigator.push(Route::RealmOverview { realm_id: RealmId(realm.id) });
                            }
                            Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))),
                        }
                    });
                },
                    div { class: "form-grid",
                        label { class: "field", span { "Name" } input { class: "text-input", required: true, maxlength: 200, value: name, oninput: move |event| name.set(event.value()) } }
                        label { class: "field", span { "Slug" } input { class: "text-input mono", required: true, placeholder: "agents-prod", value: slug, oninput: move |event| slug.set(event.value()) } }
                        label { class: "field full", span { "Issuer" } input { class: "text-input mono", required: true, r#type: "url", readonly: true, placeholder: "Enter a slug to derive the issuer", value: derived_issuer } span { class: "field-help", "Automatically derived from the Auth360 API host and slug. The issuer is a durable trust identifier; only local loopback HTTP is accepted in development." } }
                    }
                    if let Some(Err(error)) = issuer_base() { p { class: "error-text", role: "alert", "Cannot derive issuer: {error}" } }
                    if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                    div { class: "form-actions", Button { r#type: "submit", "Create realm" } }
                }
            }
        }
        section { class: "panel",
            div { class: "panel-header", h2 { class: "panel-title", "Configured realms" } }
            match realms() {
                None => rsx! { LoadingTable { rows: 5 } },
                Some(Err(error)) => rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } },
                Some(Ok(page)) if page.items.is_empty() => rsx! { EmptyState { title: "No realms".to_string(), description: "Create the first realm through the control API or the forthcoming validated creation form.".to_string() } },
                Some(Ok(page)) => rsx! {
                    div { class: "table-wrap",
                        table { class: "data-table",
                            caption { class: "sr-only", "Configured Auth360 realms" }
                            thead { tr { th { scope: "col", "Name" } th { scope: "col", "Issuer" } th { scope: "col", "Status" } th { scope: "col", "Revision" } } }
                            tbody {
                                for realm in page.items {
                                    tr { key: "{realm.id}",
                                        td { Link { class: "entity-link", to: Route::RealmOverview { realm_id: RealmId(realm.id.clone()) }, "{realm.name}" } div { InlineCopy { label: "Realm ID".to_string(), value: realm.id.clone(), mono: true } } }
                                        td { InlineCopy { label: "Realm issuer".to_string(), value: realm.issuer.clone(), mono: true } }
                                        td { StatusBadge { label: format!("{:?}", realm.status), tone: status_tone(realm.status).to_string() } }
                                        td { "{realm.revision}" }
                                    }
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

#[component]
pub fn RealmOverviewPage(realm_id: RealmId) -> Element {
    let id = realm_id.0.clone();
    let realm = use_server_future(move || get_realm(id.clone()))?;
    match realm() {
        None => rsx! { LoadingTable { rows: 6 } },
        Some(Err(error)) => {
            rsx! { ErrorState { message: crate::state::safe_error_message(&error), request_id: None } }
        }
        Some(Ok(realm)) => rsx! { RealmDetails { realm } },
    }
}

#[component]
fn RealmDetails(realm: Realm) -> Element {
    let can_manage = try_consume_context::<crate::state::WorkspaceStateContext>()
        .is_some_and(|operator| operator.permits(ConsolePermission::RealmManage, Some(&realm.id)));
    let mut dirty = use_context::<crate::state::DirtyStateContext>();
    use_drop(move || dirty.set(false));
    let mut current = use_signal(|| realm.clone());
    let mut editing = use_signal(|| false);
    let mut name = use_signal(|| realm.name.clone());
    let mut access_ttl = use_signal(|| realm.security.access_token_ttl_seconds.to_string());
    let mut mutation_error = use_signal(|| None::<String>);
    let mut submitting = use_signal(|| false);
    let value = current();
    let can_share = try_consume_context::<crate::state::WorkspaceStateContext>()
        .is_some_and(|operator| operator.owns_workspace(&value.workspace_id));
    let raw = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into());
    rsx! {
        div { class: "management-detail",
        header { class: "page-header",
            div { h1 { class: "page-title", "{value.name}" } p { class: "page-description", InlineCopy { label: "Realm ID".to_string(), value: value.id.clone(), mono: true } } }
            div { class: "page-actions", StatusBadge { label: format!("{:?}", value.status), tone: status_tone(value.status).to_string() } if can_manage { Button { onclick: move |_| { if editing() { name.set(current().name.clone()); access_ttl.set(current().security.access_token_ttl_seconds.to_string()); dirty.set(false); } editing.set(!editing()); }, if editing() { "Cancel" } else { "Edit" } } } }
        }
        if can_manage && editing() {
            section { class: "panel", style: "margin-bottom: 1rem", div { class: "panel-header", h2 { class: "panel-title", "Revision-safe update" } }
                form { class: "panel-body", onsubmit: move |event| { event.prevent_default(); let existing = current(); let Ok(ttl) = access_ttl().parse::<u32>() else { mutation_error.set(Some("Access-token TTL must be a number".into())); return; }; let mut security = existing.security.clone(); security.access_token_ttl_seconds = ttl; let id = existing.id.clone(); let input = UpdateRealmRequest { expected_revision: existing.revision, name: name().trim().into(), status: existing.status, security }; submitting.set(true); spawn(async move { match update_realm(id, input).await { Ok(updated) => { name.set(updated.name.clone()); access_ttl.set(updated.security.access_token_ttl_seconds.to_string()); current.set(updated); editing.set(false); mutation_error.set(None); dirty.set(false); }, Err(error) => mutation_error.set(Some(crate::state::safe_error_message(&error))) } submitting.set(false); }); },
                    div { class: "form-grid", label { class: "field", span { "Name" } input { class: "text-input", disabled: submitting(), required: true, value: name, oninput: move |event| { name.set(event.value()); dirty.set(true); } } } label { class: "field", span { "Access-token TTL (seconds)" } input { class: "text-input", disabled: submitting(), r#type: "number", min: 60, max: 3600, required: true, value: access_ttl, oninput: move |event| { access_ttl.set(event.value()); dirty.set(true); } } } }
                    p { class: "field-help", "The update includes the current revision. A concurrent change returns a conflict instead of overwriting security configuration." }
                    if let Some(error) = mutation_error() { p { class: "error-text", role: "alert", "{error}" } }
                    div { class: "form-actions", Button { r#type: "submit", disabled: submitting(), if submitting() { "Saving…" } else { "Save realm" } } }
                }
            }
        }
        div { class: "detail-grid",
            section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Configuration" } }
                div { class: "panel-body", dl { class: "definition-list",
                    dt { "Issuer" } dd { InlineCopy { label: "Realm issuer".to_string(), value: value.issuer.clone(), mono: true } }
                    dt { "Workspace" } dd { InlineCopy { label: "Workspace ID".to_string(), value: value.workspace_id.clone(), mono: true } }
                    dt { "Created by Account" } dd { InlineCopy { label: "Creator Account ID".to_string(), value: value.created_by_account_id.clone().unwrap_or_else(|| "Migration provenance".into()), mono: true } }
                    dt { "Created by Workspace User" } dd { InlineCopy { label: "Creator Workspace User ID".to_string(), value: value.created_by_workspace_user_id.clone().unwrap_or_else(|| "Migration provenance".into()), mono: true } }
                    dt { "Slug" } dd { "{value.slug}" }
                    dt { "Revision" } dd { "{value.revision}" }
                    dt { "Access-token TTL" } dd { "{value.security.access_token_ttl_seconds} seconds" }
                    dt { "Agent-token TTL" } dd { "{value.security.agent_token_ttl_seconds} seconds" }
                    dt { "OIDC" } dd { if value.security.oidc_enabled { "Configured (not advertised until implemented)" } else { "Disabled" } }
                } }
            }
            section { class: "panel", div { class: "panel-header", h2 { class: "panel-title", "Safe raw data" } }
                div { class: "panel-body", JsonInspector { value: raw, label: "Safe Realm JSON".to_string() } }
            }
        }
        if can_share { crate::features::access::AccessPanel { workspace_id: value.workspace_id.clone(), realm_id: value.id.clone(), client_id: None } }
        }
    }
}

fn status_tone(status: LifecycleStatus) -> &'static str {
    match status {
        LifecycleStatus::Active => "success",
        LifecycleStatus::Disabled => "danger",
    }
}

fn derive_realm_issuer(base: &str, slug: &str) -> String {
    let slug = slug.trim();
    if slug.is_empty() {
        String::new()
    } else {
        format!("{}/realms/{slug}", base.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use dioxus::prelude::*;
    use shared::{LifecycleStatus, Realm, RealmSecurityConfig};

    use super::{RealmDetails, derive_realm_issuer};
    use crate::state::DirtyStateContext;

    const REALMS_SOURCE: &str = include_str!("mod.rs");

    #[test]
    fn realm_creation_targets_the_selected_workspace_and_never_a_hardcoded_one() {
        // A Realm is read back scoped to the selected Workspace. Creating it
        // anywhere else — an arbitrary owned Workspace, or a hardcoded fallback
        // such as the reserved platform Workspace — makes it invisible in the
        // collection that just created it.
        assert!(REALMS_SOURCE.contains("selected_workspace_id()"));
        // Test fixtures legitimately name example Workspaces, so only the
        // production half of this module is checked.
        let production = REALMS_SOURCE
            .split_once("#[cfg(test)]")
            .expect("this module has a test section")
            .0;
        let hardcoded_workspace = ["\"", "wsp", "_"].concat();
        assert!(
            !production.contains(&hardcoded_workspace),
            "Realm creation must not fall back to a hardcoded Workspace identifier"
        );
    }

    #[test]
    fn creating_a_realm_refreshes_the_shell_realm_directory() {
        // The shell and this page each load their own Realm collection, so a
        // create that only restarts the local one leaves the sidebar selector
        // showing a stale list.
        assert!(REALMS_SOURCE.contains("directory.refresh()"));
    }

    fn realm(status: LifecycleStatus) -> Realm {
        Realm {
            id: "rlm_example".into(),
            workspace_id: "wsp_example".into(),
            created_by_account_id: Some("acc_creator".into()),
            created_by_workspace_user_id: Some("wusr_creator".into()),
            slug: "agents-prod".into(),
            name: "Agents Production".into(),
            issuer: "https://auth.example/realms/agents-prod".into(),
            status,
            security: RealmSecurityConfig::default(),
            revision: 4,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-02-01T00:00:00Z".into(),
        }
    }

    fn render(realm: Realm) -> String {
        #[component]
        fn Harness(realm: Realm) -> Element {
            let dirty = use_signal(|| false);
            use_context_provider(|| DirtyStateContext(dirty));
            rsx! { RealmDetails { realm } }
        }

        let mut dom = VirtualDom::new_with_props(Harness, HarnessProps { realm });
        dom.rebuild_in_place();
        dioxus_ssr::render(&dom)
    }

    #[test]
    fn derives_realm_issuer_from_api_base_and_slug() {
        assert_eq!(
            derive_realm_issuer("http://localhost:3001/", " finsnap-dev "),
            "http://localhost:3001/realms/finsnap-dev"
        );
        assert_eq!(derive_realm_issuer("http://localhost:3001", ""), "");
    }

    #[test]
    fn realm_configuration_shows_trusted_metadata_and_the_revision_it_will_submit() {
        let html = render(realm(LifecycleStatus::Active));
        assert!(html.contains("https://auth.example/realms/agents-prod"));
        assert!(html.contains("Agents Production"));
        assert!(html.contains("rlm_example"));
        // The revision is visible because the update is revision-checked, not last-write-wins.
        assert!(html.contains(">4<"));
        assert!(html.contains("data-tone=\"success\""));
    }

    #[test]
    fn a_disabled_realm_reads_as_disabled_rather_than_missing() {
        let html = render(realm(LifecycleStatus::Disabled));
        assert!(html.contains("Disabled"));
        assert!(html.contains("data-tone=\"danger\""));
        assert!(html.contains("https://auth.example/realms/agents-prod"));
    }

    #[test]
    fn realm_views_report_only_modelled_fields_and_invent_no_aggregates() {
        let html = render(realm(LifecycleStatus::Active));
        for invented in ["Users", "Clients:", "Health", "Environment", "Sessions"] {
            assert!(
                !html.contains(invented),
                "the realm view must not advertise an unmodelled `{invented}` projection"
            );
        }

        // The raw inspector renders the transport contract verbatim, so its field set
        // is the guard against an unreviewed field reaching operators.
        let serialized = serde_json::to_value(realm(LifecycleStatus::Active)).unwrap();
        let mut fields: Vec<&str> = serialized
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "created_at",
                "created_by_account_id",
                "created_by_workspace_user_id",
                "id",
                "issuer",
                "name",
                "revision",
                "security",
                "slug",
                "status",
                "updated_at",
                "workspace_id"
            ]
        );
    }
}
