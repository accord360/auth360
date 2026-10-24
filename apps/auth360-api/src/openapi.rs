//! API-owned contract export. This module performs no I/O or application startup.
//!
//! The independent mounted-route inventory under docs/migrations is the
//! completeness baseline. Tests require both mode documents to match it.

use utoipa::{
    Modify, OpenApi,
    openapi::security::{ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityScheme},
};

use crate::config::DeploymentMode;

struct SecuritySchemes;

impl Modify for SecuritySchemes {
    fn modify(&self, document: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = document.components.as_mut() {
            components.add_security_scheme(
                "clientBasic",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Basic)),
            );
            components.add_security_scheme(
                "realmBearer",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
            components.add_security_scheme(
                "managementSession",
                SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(
                    "auth360_management_session",
                ))),
            );
        }
    }
}

#[derive(OpenApi)]
#[openapi(
    info(title = "Auth360 API", version = "0.1.0"),
    paths(
        crate::federation::api::management_providers,
        crate::federation::api::management_start,
        crate::federation::api::management_complete,
        crate::federation::api::realm_providers,
        crate::federation::api::realm_start,
        crate::federation::api::realm_complete,
        crate::federation::account::management_methods,
        crate::federation::account::management_password,
        crate::federation::account::management_unlink,
        crate::federation::account::realm_methods,
        crate::federation::account::realm_password,
        crate::federation::account::realm_unlink,
        crate::federation::providers::management_list,
        crate::federation::providers::management_create,
        crate::federation::providers::management_read,
        crate::federation::providers::management_update,
        crate::health,
        crate::console_operations::account_sessions,
        crate::console_operations::revoke_account_session,
        crate::console_operations::revoke_account_sessions,
        crate::console_operations::notifications,
        crate::console_operations::read_notification,
        crate::console_operations::read_all_notifications,

        crate::ready,
        crate::discovery::authorization_server_metadata,
        crate::discovery::jwks,
        crate::discovery::openid_configuration,
        crate::realm_authentication::authenticate,
        crate::realm_authentication::logout,
        crate::oauth::authorize,
        crate::oauth::token,
        crate::oauth::revoke,
        crate::oauth::introspect,
        crate::oauth::userinfo,
        crate::oauth::end_session_get,
        crate::oauth::end_session_post,
        crate::management_identity::rotate_credential,
        crate::management_identity::start_signup,
        crate::management_identity::resend_signup,
        crate::management_identity::verify_signup,
        crate::management_identity::authenticate,
        crate::management_identity::resolve_session,
        crate::management_identity::logout,
        crate::realm_identity::complete_recovery,
        crate::oauth::interaction_view,
        crate::oauth::interaction_login,
        crate::oauth::interaction_consent,
    ),
    modifiers(&SecuritySchemes)
)]
struct PublicApi;

#[derive(OpenApi)]
#[openapi(paths(
    crate::console_operations::tenant_overview,
    crate::console_operations::tenant_audit,
    crate::tenant_groups::list_groups,
    crate::tenant_groups::group_directory,
    crate::tenant_groups::create_group,
    crate::tenant_groups::delete_group,
    crate::tenant_groups::read_group,
    crate::tenant_groups::update_group,
    crate::tenant_groups::add_member,
    crate::tenant_groups::remove_member,
    crate::tenant_onboarding::list_invitations,
    crate::tenant_onboarding::create_invitation,
    crate::tenant_onboarding::resend_invitation,
    crate::tenant_onboarding::revoke_invitation,
    crate::realm_identity::provision_management_user,
    crate::tenant_resource_sets::list_resource_sets,
    crate::tenant_resource_sets::set_directory,
    crate::tenant_resource_sets::create_resource_set,
    crate::tenant_resource_sets::delete_resource_set,
    crate::tenant_resource_sets::read_resource_set,
    crate::tenant_resource_sets::update_resource_set,
    crate::tenant_resource_sets::resolution,
    crate::tenant_roles::list_group_role_mappings,
    crate::tenant_roles::create_group_role_mapping,
    crate::tenant_roles::revoke_group_role_mapping,
    crate::tenant_roles::list_user_role_mappings,
    crate::tenant_roles::create_user_role_mapping,
    crate::tenant_roles::revoke_user_role_mapping,
    crate::tenant_roles::list_roles,
    crate::tenant_roles::role_directory,
    crate::tenant_roles::read_role,
    crate::tenant_roles::create_role,
    crate::tenant_roles::delete_role,
    crate::tenant_roles::update_role,
    crate::tenant_directory::list_tenant_users,
    crate::tenant_directory::user_directory,
    crate::tenant_directory::read_tenant_user,
    crate::tenant_directory::revoke_tenant_user,
    crate::tenant_directory::list_tenants,
    crate::tenant_directory::tenant_directory,
    crate::tenant_directory::select_tenant,
    crate::tenant_directory::tenant_context,
    crate::tenant_realms::create_realm,
    crate::tenant_realms::list_realms,
    crate::tenant_realms::realm_directory,
    crate::tenant_realms::read_realm,
    crate::tenant_realms::update_realm,
    crate::management_authorization::list_permissions,
    crate::management_authorization::list_permission_catalog
))]
struct TenantApi;

#[derive(OpenApi)]
#[openapi(paths(
    crate::console_operations::realm_overview,
    crate::console_operations::realm_audit,
    crate::console_operations::realm_sessions,
    crate::console_operations::revoke_realm_session,
    crate::console_operations::revoke_realm_sessions,
    crate::realm_groups::create_group,
    crate::realm_groups::list_groups,
    crate::realm_groups::entity_directory,
    crate::realm_groups::read_group,
    crate::realm_groups::update_group,
    crate::realm_groups::delete_group,
    crate::realm_groups::add_member,
    crate::realm_groups::remove_member,
    crate::realm_roles::scope_catalog,
    crate::realm_roles::create_role,
    crate::realm_roles::list_roles,
    crate::realm_roles::role_directory,
    crate::realm_roles::read_role,
    crate::realm_roles::update_role,
    crate::realm_roles::delete_role,
    crate::realm_roles::grant_user_role,
    crate::realm_roles::grant_group_role,
    crate::realm_roles::revoke_user_role,
    crate::realm_roles::revoke_group_role,
    crate::realm_roles::effective_authority,
    crate::realm_oauth_admin::update_resource,
    crate::realm_oauth_admin::delete_resource,
    crate::realm_oauth_admin::update_scope,
    crate::realm_oauth_admin::delete_scope,
    crate::realm_oauth_admin::update_security,
    crate::realm_oauth_admin::onboarding,
    crate::realm_oauth_admin::rotate_signing_key,
    crate::secret_custody::list_secrets,
    crate::secret_custody::read_secret,
    crate::secret_custody::create_secret,
    crate::federation::providers::list,
    crate::federation::providers::create,
    crate::federation::providers::read,
    crate::federation::providers::update,
    crate::secret_custody::replace_secret,
    crate::secret_custody::rewrap_secret,
    crate::secret_custody::retire_secret,
    crate::secret_custody::custody_metadata,
    crate::realm_oauth_admin::client_directory,
    crate::realm_oauth_admin::resource_directory,
    crate::realm_oauth_admin::resource_summary,
    crate::realm_oauth_admin::scope_directory,
    crate::realm_oauth_admin::read_scope,
    crate::realm_oauth_admin::read_client,
    crate::realm_oauth_admin::read_resource,
    crate::realm_oauth_admin::list_clients,
    crate::realm_oauth_admin::create_client,
    crate::realm_oauth_admin::update_client,
    crate::realm_oauth_admin::delete_client,
    crate::realm_oauth_admin::add_redirect_uri,
    crate::realm_oauth_admin::remove_redirect_uri,
    crate::realm_oauth_admin::list_credentials,
    crate::realm_oauth_admin::create_credential,
    crate::realm_oauth_admin::revoke_credential,
    crate::realm_oauth_admin::list_resources,
    crate::realm_oauth_admin::create_resource,
    crate::realm_oauth_admin::create_scope,
    crate::realm_oauth_admin::allow_scope,
    crate::realm_oauth_admin::revoke_scope,
    crate::realm_identity::update_user,
    crate::realm_identity::delete_user,
    crate::realm_identity::add_identifier,
    crate::realm_identity::list_users,
    crate::realm_identity::entity_directory,
    crate::realm_identity::create_user,
    crate::realm_identity::read_user,
    crate::realm_identity::start_recovery,
    crate::client_access::grant_group_access,
    crate::client_access::revoke_group_access,
    crate::client_access::resolve_access,
    crate::client_access::list_access,
    crate::client_access::grant_user_access,
    crate::client_access::revoke_user_access,
))]
struct RealmApi;

/// Build a deterministic, deployment-independent contract for the selected mode.
pub fn document(mode: DeploymentMode) -> utoipa::openapi::OpenApi {
    let mut document = PublicApi::openapi();
    if mode == DeploymentMode::Managed {
        document.merge(TenantApi::openapi());
        // Both verbs intentionally mount the same membership-removal handler.
        // OpenAPI requires a unique operation ID for each method/path pair.
        if let Some(operation) = document
            .paths
            .paths
            .get_mut("/tenants/{tenant_id}/groups/{group_id}/users/{user_id}")
            .and_then(|item| item.patch.as_mut())
        {
            operation.operation_id = Some("tenant_groups_remove_member_patch".into());
        }
    }
    let mut realm_document = RealmApi::openapi();
    if mode == DeploymentMode::Standalone {
        let managed_prefix = "/tenants/{tenant_id}/realms/{realm_id}";
        realm_document.paths.paths = realm_document
            .paths
            .paths
            .into_iter()
            .map(|(path, mut item)| {
                for operation in [
                    &mut item.get,
                    &mut item.post,
                    &mut item.patch,
                    &mut item.delete,
                    &mut item.put,
                    &mut item.head,
                    &mut item.options,
                    &mut item.trace,
                ]
                .into_iter()
                .flatten()
                {
                    if let Some(parameters) = operation.parameters.as_mut() {
                        parameters.retain(|parameter| match parameter {
                            utoipa::openapi::RefOr::T(parameter) => parameter.name != "tenant_id",
                            utoipa::openapi::RefOr::Ref(_) => true,
                        });
                    }
                }
                (path.replacen(managed_prefix, "/realm/{realm_id}", 1), item)
            })
            .collect();
    }
    document.merge(realm_document);
    document.info.description = Some(format!(
        "Auth360 {} deployment. The independent mounted-route inventory is \
         docs/migrations/api-operations.json.",
        mode.as_str()
    ));
    document
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn operation_set(value: &serde_json::Value) -> BTreeSet<String> {
        value["paths"]
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(path, item)| {
                item.as_object()
                    .unwrap()
                    .keys()
                    .filter(|method| {
                        matches!(
                            method.as_str(),
                            "get"
                                | "post"
                                | "patch"
                                | "put"
                                | "delete"
                                | "head"
                                | "options"
                                | "trace"
                        )
                    })
                    .map(move |method| format!("{} {path}", method.to_uppercase()))
            })
            .collect()
    }

    #[test]
    fn every_mounted_method_matches_the_independent_router_inventory() {
        let inventory: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/migrations/api-operations.json"))
                .unwrap();
        for (mode, key) in [
            (DeploymentMode::Managed, "managed"),
            (DeploymentMode::Standalone, "standalone"),
        ] {
            let mut value = serde_json::to_value(document(mode)).unwrap();
            let expected: BTreeSet<String> = inventory[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|operation| {
                    format!(
                        "{} {}",
                        operation["method"].as_str().unwrap(),
                        operation["path"].as_str().unwrap()
                    )
                })
                .collect();
            assert_eq!(operation_set(&value), expected);
            value["paths"]["/authenticate"]
                .as_object_mut()
                .unwrap()
                .remove("post");
            assert_ne!(
                operation_set(&value),
                expected,
                "a missing method must fail completeness"
            );
        }
    }

    #[test]
    fn protocol_and_management_contracts_preserve_distinct_wire_formats() {
        let value = serde_json::to_value(document(DeploymentMode::Managed)).unwrap();
        let token = &value["paths"]["/realms/{realm_slug}/oauth/token"]["post"];
        assert!(token["requestBody"]["content"]["application/x-www-form-urlencoded"].is_object());
        assert_eq!(token["security"][0]["clientBasic"], serde_json::json!([]));
        assert_eq!(
            token["responses"]["400"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/OAuthErrorResponse"
        );
        let authorize = &value["paths"]["/realms/{realm_slug}/oauth/authorize"]["get"];
        assert!(authorize["responses"]["302"]["headers"]["Location"].is_object());
        assert!(
            authorize["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(
                    |parameter| parameter["name"] == "code_challenge" && parameter["in"] == "query"
                )
        );
        assert_eq!(
            value["components"]["securitySchemes"]["managementSession"]["in"],
            "cookie"
        );
        assert_eq!(
            value["paths"]["/realms/{realm_slug}/oidc/userinfo"]["get"]["security"][0]["realmBearer"],
            serde_json::json!([])
        );
        assert!(
            value["paths"]["/realm/session/logout"]["post"]["responses"]["204"]
                .get("content")
                .is_none()
        );
        assert_eq!(
            value["components"]["schemas"]["TenantUserSummary"]["properties"]["joined_at"]["format"],
            "date-time"
        );
        assert_eq!(
            value["components"]["schemas"]["TenantCreateRoleRequest"]["properties"]["permissions"]
                ["items"]["type"],
            "string"
        );
        assert_eq!(
            value["components"]["schemas"]["TenantUserSummary"]["properties"]["email"]["type"],
            serde_json::json!(["string", "null"])
        );
        let introspection = &value["components"]["schemas"]["TokenIntrospectionResponse"];
        assert_eq!(introspection["properties"]["scope"]["type"], "string");
        assert!(
            !introspection["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field == "scope")
        );
        assert_eq!(
            value["components"]["schemas"]["MappingRevoked"]["properties"]["revoked_role_mappings"]
                ["type"],
            "integer"
        );
        assert_eq!(
            value["components"]["schemas"]["MappingRevoked"]["properties"]["revoked_role_mappings"]
                ["minimum"],
            0
        );
    }

    #[test]
    fn contracts_are_deterministic_and_mode_specific_without_database_state() {
        let managed = document(DeploymentMode::Managed);
        let standalone = document(DeploymentMode::Standalone);
        assert!(managed.paths.paths.contains_key("/tenants"));
        assert!(!standalone.paths.paths.contains_key("/tenants"));
        assert!(standalone.paths.paths.contains_key("/authenticate"));
        assert_eq!(
            managed.to_json().unwrap(),
            document(DeploymentMode::Managed).to_json().unwrap()
        );
        assert!(
            managed
                .components
                .unwrap()
                .schemas
                .contains_key("SecretInput")
        );
    }

    #[test]
    fn standalone_onboarding_has_only_realm_path_parameters() {
        let value = serde_json::to_value(document(DeploymentMode::Standalone)).unwrap();
        let parameters = value["paths"]["/realm/{realm_id}/onboarding"]["get"]["parameters"]
            .as_array()
            .unwrap();
        assert!(
            parameters
                .iter()
                .any(|parameter| parameter["name"] == "realm_id")
        );
        assert!(
            !parameters
                .iter()
                .any(|parameter| parameter["name"] == "tenant_id")
        );
    }

    #[test]
    fn standalone_mutations_drop_tenant_parameters_and_callbacks_keep_the_wire_shape() {
        let value = serde_json::to_value(document(DeploymentMode::Standalone)).unwrap();
        for (path, item) in value["paths"].as_object().unwrap() {
            if !path.starts_with("/realm/") {
                continue;
            }
            for (_, operation) in item.as_object().unwrap() {
                if let Some(parameters) = operation
                    .get("parameters")
                    .and_then(|parameters| parameters.as_array())
                {
                    assert!(
                        parameters
                            .iter()
                            .all(|parameter| parameter["name"] != "tenant_id")
                    );
                }
            }
        }
        let callback =
            &value["paths"]["/realm/{realm_id}/oauth-clients/{client_id}/redirect-uris"]["post"];
        assert!(callback["responses"]["201"].get("content").is_none());
        let removal = &value["paths"]["/realm/{realm_id}/oauth-clients/{client_id}/redirect-uris/{redirect_uri_id}"]
            ["delete"];
        assert!(removal["responses"]["200"]["content"]["application/json"]["schema"].is_object());
    }
}
