//! API-owned OpenAPI and locally bundled Scalar documentation.
use axum::{Json, Router, http::header, routing::get};
use utoipa::OpenApi;

/// Inventory of implemented HTTP operations, expanded as capabilities ship.
#[derive(OpenApi)]
#[openapi(
    info(title = "Customer Identity API", description = "Independent customer identity service. Directory administration, password authentication and own-account operations. Additional authorization-server and lifecycle capabilities are in development."),
    paths(crate::delegation_history_http::customer,crate::delegation_history_http::administrator,crate::provider_broker_http::access_token,crate::lifecycle_http::agent_disable,crate::lifecycle_http::connector_disable,crate::lifecycle_http::agent_delete,crate::lifecycle_http::connector_delete,crate::lifecycle_http::agent_deletion_preview,crate::lifecycle_http::connector_deletion_preview,crate::agent_http::bindings,crate::agent_http::add_binding,crate::agent_http::remove_binding,crate::agent_access_http::list,crate::agent_access_http::read,crate::agent_access_http::revoke,crate::agent_action_http::execute,crate::agent_http::options,crate::agent_http::list,crate::agent_http::read,crate::agent_http::create, crate::agent_http::provision,crate::agent_http::update,crate::connection_http::available,crate::connection_http::start,crate::connection_http::callback,crate::connection_http::disconnect,crate::connection_http::list, crate::connection_http::read, crate::connector_http::list,crate::connector_http::read,crate::connector_http::create,crate::connector_http::update,crate::presentation_http::organization_role,crate::presentation_http::organization_customer_invitations,crate::presentation_http::organization_admin_invitations,crate::presentation_http::administrator_view,crate::presentation_http::customer_security,crate::presentation_http::authentication_options,crate::http::live, crate::http::ready, crate::business_http::admin_login, crate::business_http::admin_profile, crate::business_http::admin_update_profile, crate::business_http::admin_password, crate::business_http::admin_session, crate::business_http::admin_sessions, crate::business_http::admin_revoke, crate::business_http::admin_logout, crate::business_http::customer_login, crate::business_http::customer_profile, crate::business_http::customer_update_profile, crate::business_http::customer_password, crate::business_http::customer_session, crate::business_http::customer_sessions, crate::business_http::customer_revoke, crate::business_http::customer_logout, crate::directory_http::create, crate::directory_http::list, crate::directory_http::read, crate::directory_http::update, crate::directory_http::settings, crate::directory_http::update_settings, crate::directory_http::disable, crate::directory_http::enable, crate::directory_http::retire, crate::customer_http::create, crate::customer_http::list, crate::customer_http::read, crate::customer_http::update, crate::customer_http::suspend, crate::customer_http::reactivate, crate::customer_http::revoke_sessions, crate::enrollment_http::signup, crate::enrollment_http::activation, crate::enrollment_http::verification, crate::enrollment_http::accept_invitation, crate::enrollment_http::recovery_complete, crate::enrollment_http::verification_resend, crate::enrollment_http::recovery_start, crate::enrollment_http::invite, crate::enrollment_http::activation_resend, crate::group_http::create, crate::group_http::read, crate::group_http::list, crate::group_http::update, crate::group_http::retire, crate::group_http::members, crate::group_http::add_member, crate::group_http::remove_member, crate::resource_http::create, crate::resource_http::read, crate::resource_http::list, crate::resource_http::update, crate::resource_http::retire, crate::resource_http::create_scope, crate::resource_http::list_scopes, crate::resource_http::catalog, crate::resource_http::update_scope, crate::resource_http::retire_scope, crate::client_http::create, crate::client_http::read, crate::client_http::list, crate::client_http::update, crate::client_http::retire, crate::client_http::secret, crate::role_http::create, crate::role_http::read, crate::role_http::list, crate::role_http::update, crate::role_http::retire, crate::role_http::users_list, crate::role_http::users_add, crate::role_http::users_remove, crate::role_http::groups_list, crate::role_http::groups_add, crate::role_http::groups_remove, crate::authority_http::users_list, crate::authority_http::users_add, crate::authority_http::users_remove, crate::authority_http::groups_list, crate::authority_http::groups_add, crate::authority_http::groups_remove, crate::authority_http::preview, crate::signing_http::stage, crate::signing_http::read, crate::signing_http::list, crate::signing_http::activate, crate::signing_http::retire, crate::signing_http::public_jwks, crate::protocol_http::token, crate::protocol_http::discovery, crate::protocol_http::introspect, crate::protocol_http::revoke, crate::protocol_http::userinfo, crate::protocol_http::logout, crate::interaction_http::authorize, crate::interaction_http::read, crate::interaction_http::authenticate, crate::interaction_http::authentication, crate::interaction_http::consent, crate::organization_http::admin_list, crate::organization_http::admin_create, crate::organization_http::admin_read, crate::organization_http::admin_update, crate::organization_http::admin_members, crate::organization_http::admin_update_member, crate::organization_http::admin_remove_member, crate::organization_http::admin_transfer, crate::organization_http::admin_disable, crate::organization_http::admin_enable, crate::organization_http::customer_list, crate::organization_http::customer_create, crate::organization_http::customer_read, crate::organization_http::customer_update, crate::organization_http::customer_members, crate::organization_http::customer_update_member, crate::organization_http::customer_remove_member, crate::organization_http::customer_transfer, crate::organization_http::customer_disable, crate::organization_http::customer_enable, crate::organization_http::admin_invite, crate::organization_http::admin_resend, crate::organization_http::customer_invite, crate::organization_http::customer_resend, crate::organization_http::accept_invitation, crate::administrator_http::list, crate::administrator_http::read, crate::administrator_http::suspend, crate::administrator_http::reactivate, crate::administrator_http::grants, crate::administrator_http::set_grant, crate::administrator_http::remove_grant, crate::administrator_http::invite, crate::administrator_http::recovery, crate::administrator_http::accept_invitation, crate::administrator_http::complete_recovery, crate::provider_http::create, crate::provider_http::list, crate::provider_http::read, crate::provider_http::update, crate::provider_http::retire, crate::provider_http::secret, crate::federation_http::start, crate::federation_http::link_start, crate::federation_http::callback, crate::federation_http::links, crate::federation_http::unlink, crate::federation_http::enroll_password, crate::audit_http::list),
    components(schemas(crate::http::HealthResponse)),
    servers((url = "/", description = "This deployment")),
    tags((name = "Health", description = "Process liveness and dependency readiness"))
)]
struct CustomerApi;

/// Generates the same deterministic document used by HTTP and contract tooling.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut document = CustomerApi::openapi();
    if let Some(components) = &mut document.components {
        components.add_security_scheme(
            "bearerAuth",
            utoipa::openapi::security::SecurityScheme::Http(utoipa::openapi::security::Http::new(
                utoipa::openapi::security::HttpAuthScheme::Bearer,
            )),
        );
    }
    document
}

/// Mounts the official Scalar integration with its embedded JavaScript bundle.
pub fn router() -> Router {
    let configuration = serde_json::json!({
        "url": "/openapi.json",
        "persistAuth": false,
        "withDefaultFonts": false,
        "telemetry": false,
        "agent": { "disabled": true }
    });
    scalar_api_reference::axum::router("/docs", &configuration).route(
        "/openapi.json",
        get(|| async { ([(header::CACHE_CONTROL, "no-store")], Json(openapi())) }),
    )
}
