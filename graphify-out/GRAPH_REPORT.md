# Graph Report - auth360  (2026-08-27)

## Corpus Check
- 334 files · ~302,883 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 3459 nodes · 9288 edges · 196 communities (156 shown, 40 thin omitted)
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 355 edges (avg confidence: 0.83)
- Token cost: 0 input · 1,059,027 output

## Community Hubs (Navigation)
- Oauth
- Realm Oauth Admin + related
- Identity
- Server
- Tenant Realms + related
- Realm
- Management Identity
- Management Authorization
- Tenant Roles
- Plane Audit
- Realm Groups
- Tenant Resource Sets
- Client Access
- Tenant Groups
- Main
- Tenant Directory
- Lib
- Realm Roles
- Tenant Onboarding
- Oauth
- Lib
- Lib
- Spec + related
- Backend + related
- Config
- Tenant
- Identity + related
- Management
- Realm Identity
- Realm Identity
- Identity Console
- Spec + related
- Lib
- Realm Authentication
- Spec
- Mod
- Error
- Session Policy
- Routes
- Spec
- Principal Identity Browser E2e
- Verifier
- Architecture + related
- Spec
- Tenant
- Lib
- Identity
- Deployment
- Lib
- Identifier
- Identity Plane Schema
- Design
- SKILL
- Realm Authentication
- Identity
- Credential + related
- Throttle
- Design + related
- Resource Sets
- Component
- Communication
- Users + related
- Component
- Management Authorization + related
- Discovery
- Realm Roles
- Main
- Signing
- Ids
- Component
- Management Authorization
- Component
- Design
- Tasks
- Identity
- Identity + related
- Component
- Spec + related
- Spec
- Identity Plane Migration
- Spec + related
- Audit
- Seed Hello Oauth
- Identity
- Component
- Standards + related
- Spec
- Resource Set Migration
- Workspace Groups Schema
- Groups + related
- Component
- Spec
- Lib
- Spec
- Tenant
- Spec
- Config
- Resource Set Parity
- Mod
- Threat Model
- Spec
- Spec
- Identity Plane Journeys
- Identity Plane Security Checks
- Bootstrap
- Component
- Component
- Spec
- Lib
- Spec
- Spec
- Spec
- Spec
- Credential
- Seed Signing Key
- Lib
- Identity Plane Backfill
- Unified Identity Legacy Fixture
- Spec
- Spec
- Component
- Spec
- Spec
- Spec
- Tenant
- Component
- Mod
- Tasks
- Proposal
- Spec
- Spec + related
- Todo Scaffolding Removed
- Mod
- Form Values
- Spec
- Lib
- Main
- Migration Tests
- Tasks
- Design
- Spec
- Spec
- Spec
- Proposal
- Spec
- Spec
- Spec
- Design
- Spec
- Spec
- Spec
- Spec
- Spec
- Spec
- Spec
- Spec
- Spec
- Lock
- Android Chrome 192x192
- Android Chrome 512x512
- Apple Touch Icon
- Favicon 16x16
- Favicon 32x32
- .openspec
- .openspec
- .openspec
- Spec
- Tasks
- .openspec
- Spec
- Spec
- Spec
- Spec
- Spec
- Spec
- Cargo
- Cargo
- Cargo
- Cargo

## God Nodes (most connected - your core abstractions)
1. `KernelError` - 277 edges
2. `ManagementRequestContext` - 107 edges
3. `SecretInput` - 76 edges
4. `TestCommunication` - 47 edges
5. `new_id()` - 45 edges
6. `require_realm_authority()` - 41 edges
7. `require_permission()` - 40 edges
8. `ConsolePermission` - 38 edges
9. `SecretKey` - 33 edges
10. `create_fixture()` - 33 edges

## Surprising Connections (you probably didn't know these)
- `Validate Fullstack Project Skill` --semantically_similar_to--> `CI and Delivery Documentation`  [INFERRED] [semantically similar]
  .agents/skills/validate-fullstack-project/SKILL.md → docs/ci-cd.md
- `Decision: Separate Browser Authorization Interaction from Login Presentation` --references--> `management_permission_definitions table`  [AMBIGUOUS]
  openspec/changes/archive/2026-08-09-establish-operator-access/design.md → docs/management-authorization.md
- `Decision: Local Operator Login Names with Argon2id` --semantically_similar_to--> `Bootstrap Secret Leakage Controls`  [INFERRED] [semantically similar]
  openspec/changes/archive/2026-08-09-establish-operator-access/design.md → docs/threat-model.md
- `ManagementVerificationRequest` --references--> `SecretInput`  [EXTRACTED]
  apps/auth360-ui/src/auth/server.rs → packages/shared/src/lib.rs
- `ManagementLogoutRequest` --references--> `SecretInput`  [EXTRACTED]
  apps/auth360-ui/src/auth/server.rs → packages/shared/src/lib.rs

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **OpenSpec Spec-Driven Workflow Pipeline** — agents_skills_openspec_propose_skill, agents_skills_openspec_apply_change_skill, agents_skills_openspec_archive_change_skill, agents_skills_openspec_sync_specs_skill, agents_skills_openspec_update_change_skill, agents_skills_openspec_explore_skill, concept_openspec_spec_driven_workflow [EXTRACTED 1.00]
- **Two Identity Planes Documented Across Guides** — docs_architecture, docs_customer_onboarding, docs_admin_console, concept_two_identity_planes [EXTRACTED 1.00]
- **Standalone/Managed Deployment Mode Configuration** — docker_compose, docs_deployment, docs_architecture, concept_standalone_managed_deployment_mode [INFERRED 0.90]
- **Identity-Plane Migration Phase Gate** — ipm_expand_phase, ipm_backfill_phase, ipm_cutover_phase, ipm_cleanup_phase, ipm_identity_plane_migration_gate [INFERRED 0.85]
- **Management Authorization Decision Resolution** — ma_require_permission_function, ma_resource_sets, ma_roles_table, ma_user_role_mappings_shapes [INFERRED 0.85]
- **Plane Isolation Mechanisms** — tm_digest_purpose_authplane, tm_session_handle_newtypes, tm_session_policy_csrf [INFERRED 0.85]
- **Operator Bootstrap and Authentication Flow** — openspec_changes_archive_2026_08_09_establish_operator_access_operator_principal, openspec_changes_archive_2026_08_09_establish_operator_access_oauth_authorization_code_capability, openspec_changes_archive_2026_08_09_establish_operator_access_bootstrap_control_plane [INFERRED 0.80]
- **Realm Principal/User/Credential Subtype Model** — openspec_changes_archive_2026_08_11_establish_principal_identity_principal_identity_core_capability, openspec_changes_archive_2026_08_11_establish_principal_identity_human_user_lifecycle_capability, openspec_changes_archive_2026_08_11_establish_principal_identity_user_password_credentials_capability [EXTRACTED 0.90]
- **Workspace Group Client Access Resolution** — openspec_changes_archive_2026_08_16_add_workspace_groups_workspace_group_directory_capability, openspec_changes_archive_2026_08_16_add_workspace_groups_client_user_assignment_capability, openspec_changes_archive_2026_08_11_establish_principal_identity_admin_console_users_capability [EXTRACTED 0.90]
- **Operator Identity Retired in Favor of Account + Workspace User + Realm Subject Model** — openspec_changes_archive_2026_08_16_unify_workspace_users_and_app_assignments_design_operator_identity_root, openspec_changes_archive_2026_08_16_unify_workspace_users_and_app_assignments_design_account, openspec_changes_archive_2026_08_16_unify_workspace_users_and_app_assignments_design_workspace_user, openspec_changes_archive_2026_08_16_unify_workspace_users_and_app_assignments_design_realm_user_subjects_table [EXTRACTED 1.00]
- **Administration Roles and Client Assignments Kept Structurally Independent** — openspec_changes_archive_2026_08_16_unify_workspace_users_and_app_assignments_design_client_user_assignments_table, openspec_changes_archive_2026_08_16_unify_workspace_users_and_app_assignments_specs_client_user_assignment_spec_separation_of_access_and_administration, openspec_changes_archive_2026_08_16_unify_workspace_users_and_app_assignments_specs_management_authorization_spec_authorize_current_workspace_user, openspec_changes_archive_2026_08_17_add_resource_set_authorization_design_workspace_resource_sets_table [INFERRED 0.85]
- **Forward-Only Migration with Parity Gate Pattern Across Changes** — openspec_changes_archive_2026_08_16_retire_todo_scaffolding_tasks_forward_only_migration, openspec_changes_archive_2026_08_16_unify_workspace_users_and_app_assignments_design_migration_plan, openspec_changes_archive_2026_08_17_add_resource_set_authorization_design_effective_permission_parity_gate [INFERRED 0.80]
- **Refresh token revocation and introspection lifecycle** — openspec_changes_archive_2026_08_22_add_oauth21_oidc_discovery_specs_oauth_token_revocation_spec_revoke_refresh_token_requirement, openspec_changes_archive_2026_08_22_add_oauth21_oidc_discovery_specs_oauth_token_introspection_spec_introspect_token_state_requirement, openspec_changes_archive_2026_08_22_add_oauth21_oidc_discovery_design_refresh_tokens_table [INFERRED 0.85]
- **OpenID Connect authentication layer (discovery, ID tokens, UserInfo)** — openspec_changes_archive_2026_08_22_add_oauth21_oidc_discovery_specs_openid_connect_discovery_spec_publish_openid_provider_discovery_requirement, openspec_changes_archive_2026_08_22_add_oauth21_oidc_discovery_specs_openid_connect_discovery_spec_issue_id_token_requirement, openspec_changes_archive_2026_08_22_add_oauth21_oidc_discovery_specs_openid_connect_discovery_spec_userinfo_endpoint_requirement [EXTRACTED 0.95]
- **Resource-set authorization composition (define, assign, bound custom roles)** — openspec_changes_archive_2026_08_17_add_resource_set_authorization_specs_resource_set_authorization_spec_define_resource_sets_requirement, openspec_changes_archive_2026_08_17_add_resource_set_authorization_specs_resource_set_authorization_spec_assign_roles_over_resource_set_requirement, openspec_changes_archive_2026_08_17_add_resource_set_authorization_specs_resource_set_authorization_spec_bound_custom_roles_requirement [EXTRACTED 0.95]
- **Two Identity Planes Realized Across Directory, Authorization, and Console Specs** — concept_two_identity_planes, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_management_user_directory_spec, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_admin_console_users_spec, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_management_authorization_spec [EXTRACTED 1.00]
- **Standalone/Managed Modes Share Bootstrap and Authorization Behavior** — concept_standalone_managed_modes, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_first_admin_bootstrap_spec, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_management_authorization_spec, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_design [EXTRACTED 1.00]
- **Guided Resource Set to Role to Assignment Console Flow** — concept_resource_set_role_assignment_flow, openspec_changes_archive_2026_08_23_improve_management_console_administration_specs_management_console_usability_spec, openspec_changes_archive_2026_08_23_improve_management_console_administration_specs_resource_set_authorization_spec, openspec_changes_archive_2026_08_23_improve_management_console_administration_specs_tenant_management_spec [EXTRACTED 1.00]
- **Identity-plane separation: management vs Realm plane specs work together** — openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_tenant_management_spec, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_realm_user_directory_spec, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_realm_group_directory_spec, openspec_changes_archive_2026_08_23_separate_management_and_realm_identities_specs_resource_set_authorization_spec [INFERRED 0.85]
- **Ten defect fixes converge on shared realm OAuth admin/discovery/oauth code** — code_apps_auth360_api_src_realm_oauth_admin_rs, code_apps_auth360_api_src_oauth_rs, code_apps_auth360_api_src_discovery_rs, concept_defect2_client_type_credential_race, concept_defect4_pool_self_starvation, concept_defect9_checklist_ignores_credential_expiry, concept_defect10_wrong_discovery_url_path [EXTRACTED 1.00]
- **fix-realm-oauth-onboarding-defects amends improve-realm-oauth-onboarding's not-yet-archived deltas** — openspec_changes_fix_realm_oauth_onboarding_defects_proposal, openspec_changes_improve_realm_oauth_onboarding_proposal, concept_defect7_standalone_cannot_reach_user_provisioning, concept_defect8_activation_delivery_failure_orphans_user, concept_defect9_checklist_ignores_credential_expiry, concept_defect10_wrong_discovery_url_path [EXTRACTED 1.00]
- **OAuth token issuance, introspection, and revocation lifecycle** — openspec_specs_oauth_authorization_code_spec_issue_and_rotate_realm_token_material, openspec_specs_oauth_token_introspection_spec_introspect_a_tokens_state, openspec_specs_oauth_token_revocation_spec_revoke_a_refresh_token, openspec_changes_improve_realm_oauth_onboarding_specs_oauth_client_credentials_spec_issue_machine_access_tokens_with_client_credentials [INFERRED 0.85]
- **Guided Realm OAuth onboarding: readiness, examples, and secrecy** — openspec_changes_improve_realm_oauth_onboarding_specs_realm_oauth_onboarding_spec_present_authoritative_routable_realm_connection_details, openspec_changes_improve_realm_oauth_onboarding_specs_realm_oauth_onboarding_spec_show_server_authoritative_onboarding_readiness, openspec_changes_improve_realm_oauth_onboarding_specs_realm_oauth_onboarding_spec_provide_grant_appropriate_runnable_examples, openspec_changes_improve_realm_oauth_onboarding_specs_realm_oauth_onboarding_spec_keep_onboarding_secrets_out_of_persisted_and_rendered_state [EXTRACTED 1.00]
- **Two identity planes never touch: management vs realm users** — realm_core_management_users_plane, realm_core_realm_users_plane, openspec_specs_management_user_directory_spec_keep_management_and_application_authorization_separate, openspec_specs_client_user_assignment_spec_separate_application_access_from_administration [INFERRED 0.90]
- **Realm Ownership Across Standalone and Managed Deployment Modes** — tenant_management_realm_ownership, realm_management_tenant_ownership, standalone_idp_deployment_single_realm_idp [INFERRED 0.85]
- **OIDC Token Issuance and Session Lifecycle** — signing_key_management_generate_key, openid_connect_discovery_id_token_issuance, oidc_session_management_end_session_endpoint [INFERRED 0.80]
- **Bounded Authorization Resolution Pattern** — resource_set_authorization_role_assignment, realm_application_authorization_role_mapping, resource_scope_management_constrain_client_scopes [INFERRED 0.75]

## Communities (196 total, 40 thin omitted)

### Community 0 - "Oauth"
Cohesion: 0.07
Nodes (124): a_grant_without_the_openid_scope_has_no_id_token(), a_realms_scope_catalog_change_updates_scopes_supported_and_the_etag(), a_refresh_grant_renews_the_id_token_but_keeps_the_original_auth_time(), acquire_refresh_token(), acquire_token_response_with_scope(), acquire_tokens(), active_realm_id(), an_unauthenticated_introspection_request_is_rejected() (+116 more)

### Community 1 - "Realm Oauth Admin + related"
Cohesion: 0.06
Nodes (101): client_preset(), client_protocol_rejects_each_unsafe_transition(), Clock, is_loopback(), new_id(), normalize_email(), parse_optional_future_time(), presets_expand_to_only_compatible_protocols() (+93 more)

### Community 2 - "Identity"
Cohesion: 0.06
Nodes (96): add_onboarding_callback(), add_realm_group_member(), add_realm_user_identifier(), add_standalone_onboarding_callback(), add_standalone_realm_group_member(), add_standalone_realm_user_identifier(), add_tenant_group_member(), AddOnboardingCallback (+88 more)

### Community 3 - "Server"
Cohesion: 0.07
Nodes (89): access_config(), api_base(), append_cookie(), auth_document(), authenticate(), authenticate_interaction(), authenticate_management_user(), clear_cookie() (+81 more)

### Community 4 - "Tenant Realms + related"
Cohesion: 0.06
Nodes (88): String, Vec, TestCommunication, a_pending_signup_cannot_claim_an_address_that_was_verified_first(), a_user_in_two_tenants_holds_independent_authority(), authenticated(), built_in_set(), management_plane() (+80 more)

### Community 5 - "Realm"
Cohesion: 0.06
Nodes (77): AsRef, ClientAccessEntry, ClientGroupMappingId, ClientUserMappingId, Err, FromStr, AddRealmGroupUserMappingRequest, ApplicationAuthority (+69 more)

### Community 6 - "Management Identity"
Cohesion: 0.09
Nodes (72): a_replayed_verification_token_creates_no_second_tenant(), authenticate(), AuthenticateRequest, AuthenticationResult, AuthUserRow, bootstrap_credential_can_only_rotate_until_reauthentication(), clear_throttle(), count() (+64 more)

### Community 7 - "Management Authorization"
Cohesion: 0.10
Nodes (56): a_clean_install_reaches_cleaned_with_no_legacy_schema(), a_populated_legacy_database_upgrades_through_every_phase_to_cleaned(), a_workspace_user_with_no_legacy_authority_resolves_to_none(), apply_through_migration_control(), direct_role_assignment_resolves_to_exactly_its_legacy_permission_set(), group_derived_authority_resolves_to_exactly_its_legacy_permission_set(), PgPool, run_backfill_and_cutover() (+48 more)

### Community 8 - "Tenant Roles"
Cohesion: 0.14
Nodes (59): require_permission(), require_tenant_mapping(), a_custom_role_is_tenant_owned_and_cannot_carry_platform_authority(), a_group_mapping_is_created_listed_and_revoked(), a_mapped_role_cannot_be_deleted_and_a_foreign_role_is_not_mappable(), a_mapping_over_a_set_that_moved_is_refused(), an_unmapped_custom_role_can_be_updated_but_stale_built_in_and_mapped_roles_cannot(), audit() (+51 more)

### Community 9 - "Plane Audit"
Cohesion: 0.10
Nodes (33): RealmRequestContext, String, a_legacy_audit_event_resolves_to_its_replacement_identity_without_being_rewritten(), a_management_action_records_the_realm_identity_only_as_its_target(), a_realm_action_creates_no_management_attribution(), a_rolled_back_mutation_leaves_no_audit_event(), an_anonymous_failure_records_no_actor_and_no_revision(), append() (+25 more)

### Community 10 - "Realm Groups"
Cohesion: 0.13
Nodes (52): a_realm_group_is_not_a_management_group(), a_stale_revision_cannot_update_a_group(), add_member(), AddMemberRequest, an_unused_realm_group_can_be_deleted_but_a_group_with_members_cannot(), audit(), claim(), create_group() (+44 more)

### Community 11 - "Tenant Resource Sets"
Cohesion: 0.15
Nodes (52): a_kind_wide_tenant_selector_covers_realms_clients_and_groups(), a_selector_carrying_the_wrong_identifiers_is_rejected_by_field(), a_set_cannot_name_another_tenants_resource(), a_set_still_targeted_by_a_role_mapping_cannot_be_deleted(), an_exact_set_names_resources_and_a_kind_wide_set_covers_later_ones(), audit(), authenticated(), create_realm() (+44 more)

### Community 12 - "Client Access"
Cohesion: 0.12
Nodes (51): access_app(), access_carries_no_management_identity_and_stays_in_its_realm(), access_follows_group_membership_and_lifecycle(), AccessGranted, audit(), ClientAccessListing, direct_and_group_derived_access_are_reported_separately(), DirectAccess (+43 more)

### Community 13 - "Tenant Groups"
Cohesion: 0.15
Nodes (50): a_member_cannot_administer_groups(), a_stale_revision_cannot_update_a_group(), add_member(), AddMemberRequest, an_unused_group_can_be_deleted_but_a_group_with_members_cannot(), audit(), authenticated(), create_group() (+42 more)

### Community 14 - "Main"
Cohesion: 0.10
Nodes (44): AccessTokenClaims, AppState, Audience, bearer_token(), decode_segment(), hello(), hello_message(), Jwk (+36 more)

### Community 15 - "Tenant Directory"
Cohesion: 0.12
Nodes (48): a_member_cannot_revoke_anyone(), a_tenant_cannot_be_left_without_an_owner(), a_user_lists_only_the_tenants_they_are_mapped_to(), add_member(), audit(), authenticated(), directory_app(), list_tenant_users() (+40 more)

### Community 16 - "Lib"
Cohesion: 0.07
Nodes (38): AccountLifecycleRequest, ActivateWorkspaceInvitationRequest, AuthenticateAccountRequest, AuthenticateInteractionRequest, CompleteConsoleLoginRequest, console_session_contract_secrets_are_redacted_in_debug_output(), ConsoleLoginStart, ConsoleSessionEstablished (+30 more)

### Community 17 - "Realm Roles"
Cohesion: 0.18
Nodes (46): ManagementRequestContext, Option, audit(), AuthorityQuery, create_role(), CreateRoleRequest, define_permission(), DefinePermissionRequest (+38 more)

### Community 18 - "Tenant Onboarding"
Cohesion: 0.13
Nodes (46): a_foreign_tenant_is_not_disclosed(), a_resend_rotates_the_secret_and_leaves_one_live_invitation(), a_revoked_invitation_never_activates(), activate_verified_invitations(), an_expired_invitation_never_activates(), an_unauthenticated_caller_cannot_invite(), an_unknown_email_keeps_a_pending_invitation_until_that_exact_email_verifies(), audit() (+38 more)

### Community 19 - "Oauth"
Cohesion: 0.09
Nodes (36): authorization_request_json(), AuthorizationRequest, AuthorizingRealmGroup, CodeChallengeMethod, ConsentDecision, ConsentDecisionSummary, ConsentScopeView, GrantType (+28 more)

### Community 20 - "Lib"
Cohesion: 0.07
Nodes (45): AccountCredentialId, AccountIdentifierId, AccountIdentifierSummary, AccountPasswordCredentialSummary, AccountSecuritySummary, AccountSessionEstablished, AccountStatus, AccountSummary (+37 more)

### Community 21 - "Lib"
Cohesion: 0.08
Nodes (45): AccountId, AccountSessionId, ClientGroupAssignmentId, ClientUserAssignmentId, GroupRoleAssignmentId, ManagementRoleId, AccountSessionStatus, AccountSessionSummary (+37 more)

### Community 22 - "Spec + related"
Cohesion: 0.05
Nodes (44): Todo Management Capability (Retired), Forward-Only Migration Principle, Retire Todo Scaffolding Change, todos Table (Dropped), Account (Global Sign-in Root), client_user_assignments Table, Bounded Compatibility Cutover Phase, Shared Dioxus Copy Component (+36 more)

### Community 23 - "Backend + related"
Cohesion: 0.09
Nodes (38): call(), call_no_content(), client(), get(), json(), management_session_cookie(), public_json(), Option (+30 more)

### Community 24 - "Config"
Cohesion: 0.12
Nodes (26): bootstrap_credentials(), bootstrap_credentials_from_env(), bootstrap_inputs_are_paired_validated_and_redacted(), communication_mode_for(), deployment_mode_requires_complete_distinct_security_configuration(), DeploymentMode, direct_or_file(), local_environment_is_the_only_console_link_sink() (+18 more)

### Community 25 - "Tenant"
Cohesion: 0.11
Nodes (36): GroupRoleMappingId, CreateCustomRoleRequest, CreateGroupRequest, CreateResourceSetRequest, CreateTenantInvitationRequest, CreateTenantRequest, GroupRevisionRequest, GroupRoleMappingSummary (+28 more)

### Community 26 - "Identity + related"
Cohesion: 0.08
Nodes (34): client_access_listing(), ClientAccessListing, DirectClientAccess, get_realm_group(), get_standalone_realm_group(), GroupClientAccess, RealmGroupDetail, RealmGroupMember (+26 more)

### Community 27 - "Management"
Cohesion: 0.10
Nodes (28): AuthenticateUserRequest, CreateUserRequest, management_contract_secrets_are_redacted_in_debug_output(), ManagementAuthenticationFailure, ResolveUserSessionRequest, RevokeUserSessionRequest, Debug, Formatter (+20 more)

### Community 28 - "Realm Identity"
Cohesion: 0.21
Nodes (37): add_identifier(), audit(), complete_credential_recovery(), complete_recovery(), create_user(), list_users(), load_identifiers(), load_realm_user() (+29 more)

### Community 29 - "Realm Identity"
Cohesion: 0.17
Nodes (35): a_created_user_cannot_authenticate_until_they_claim_it(), a_foreign_realms_users_are_not_reachable(), a_realm_credential_is_not_a_management_credential(), a_resend_invalidates_the_previous_recovery_link(), a_tenant_mapping_does_not_grant_standalone_realm_authority(), AddIdentifierRequest, CompleteRecoveryRequest, create_realm_user() (+27 more)

### Community 30 - "Identity Console"
Cohesion: 0.12
Nodes (27): BreadcrumbSegment, breadcrumb(), can(), DirectoryRows(), IdentityShell(), managed_breadcrumbs(), management_breadcrumbs_link_ancestors_and_mark_the_current_page(), ManagementShell() (+19 more)

### Community 31 - "Spec + related"
Cohesion: 0.06
Nodes (36): ID token construction sits next to access-token claims decision, Introspection and end_session authorization decision, signing_keys table, UserInfo verifies tokens locally against signing_keys.public_jwk decision, add-oauth21-oidc-discovery change goal, authorization-server-discovery modified capability, oauth-token-introspection capability, oauth-token-revocation capability (+28 more)

### Community 32 - "Lib"
Cohesion: 0.14
Nodes (21): app(), AppState, health(), identity_router(), initialize_bootstrap(), managed_readiness_requires_the_gate_and_a_mode_matching_bootstrap(), next_generation_router_keeps_standalone_realm_routes_out_of_managed(), next_generation_router_keeps_tenant_routes_out_of_standalone() (+13 more)

### Community 33 - "Realm Authentication"
Cohesion: 0.13
Nodes (34): authenticate(), AuthenticateRequest, AuthenticationResult, clear_throttle(), create_session(), create_verified_session(), logout(), LogoutRequest (+26 more)

### Community 34 - "Spec"
Cohesion: 0.11
Nodes (33): One-Time Bootstrap of First Management Administrator, Client Access Separate from Management Administration, Expand/Backfill/Cutover/Cleanup Migration Phases, *_mappings Naming Rule for Many-to-Many Tables, Realm as Complete OAuth Authorization Server, Guided Resource Set to Role to Assignment Flow, Shared Authentication Mechanics, Not Identity Persistence, Shared Semantic Visual Theme (+25 more)

### Community 35 - "Mod"
Cohesion: 0.15
Nodes (26): CodeSnippet(), CollectionPager(), ConfirmDestructiveAction(), ConsoleActionRow(), ConsoleBreadcrumb(), ConsolePageHeader(), ConsolePanel(), copy_exact_text() (+18 more)

### Community 36 - "Error"
Cohesion: 0.13
Nodes (13): Result, configuration_errors_are_actionable_and_distinct_from_internal_errors(), KernelError, Error, From, Into, IntoResponse, Option (+5 more)

### Community 37 - "Session Policy"
Cohesion: 0.13
Nodes (17): cookie_attributes_keep_handles_out_of_script_and_off_plaintext_transports(), expiry_is_derived_from_the_policy_lifetime(), management_and_realm_sessions_are_separated_three_ways(), ManagementSessionHandle, now(), RealmSessionHandle, DateTime, Option (+9 more)

### Community 38 - "Routes"
Cohesion: 0.18
Nodes (26): Console(), Landing(), NotFound(), realm_context(), Element, Option, Resource, String (+18 more)

### Community 39 - "Spec"
Cohesion: 0.11
Nodes (29): Bootstrap Control Plane, OAuth Authorization Code Capability, Operator Principal, Security Audit Event (Transactional), OAuth Authorization Code Spec (establish-operator-access), Operator Identity Spec (establish-operator-access), Realm Management Spec (establish-operator-access), Security Audit Spec (establish-operator-access) (+21 more)

### Community 40 - "Principal Identity Browser E2e"
Cohesion: 0.11
Nodes (19): bodyText(), browserLogs, CdpClient, clickButton(), evaluate(), eventually(), foreignRealmId, login() (+11 more)

### Community 41 - "Verifier"
Cohesion: 0.14
Nodes (21): digest(), DigestPurpose, every_purpose_is_domain_separated(), generate_handle(), generated_handles_are_prefixed_high_entropy_and_unique(), identical_handles_produce_unrelated_verifiers_across_planes(), key(), keyed_digest() (+13 more)

### Community 42 - "Architecture + related"
Cohesion: 0.14
Nodes (25): Hello Resource Server Example README, Authorization Kernel (Resource-Set Scoped), Bootstrap Administrator Mechanism, Management Signup Flow, OAuth 2.1/OIDC Issuance, Readiness Diagnostics (/health, /ready), Realm User Onboarding via Claim/Recovery, Secret Key Generation and Rotation (+17 more)

### Community 43 - "Spec"
Cohesion: 0.09
Nodes (26): Capability: oauth-client-management, Capability: security-audit, Capability: signing-key-management, Decision: Generate Metadata from One Capability Model, Decision: Map Errors Deliberately and Fail Closed, Decision: Extend auth360-api as Modular Monolith, Req: Disable a client, Req: Exclude secrets from audit data (+18 more)

### Community 44 - "Tenant"
Cohesion: 0.13
Nodes (26): GroupId, GroupUserMappingId, AddGroupUserMappingRequest, GroupDetail, GroupStatus, GroupSummary, GroupUserMappingSummary, ManagementAccessSource (+18 more)

### Community 45 - "Lib"
Cohesion: 0.12
Nodes (22): ManagementAssignmentId, AuthorizationServerMetadata, CapabilityManifest, ConsoleCapability, ConsolePermission, CreateCustomRoleRequest, CreateWorkspaceInvitationRequest, EffectivePermission (+14 more)

### Community 46 - "Identity"
Cohesion: 0.10
Nodes (21): create_realm_group(), create_realm_user(), create_standalone_realm_group(), create_standalone_realm_user(), CreateRealmGroup, CreateRealmUser, DirectoryEntry, list_realm_groups() (+13 more)

### Community 47 - "Deployment"
Cohesion: 0.13
Nodes (17): Item, Iterator, BootstrapState, BootstrapStatus, check(), DeploymentMode, LivenessReport, readiness_fails_closed_on_any_failing_dependency() (+9 more)

### Community 48 - "Lib"
Cohesion: 0.09
Nodes (15): Ok, BuiltInManagementRole, canonical_permission_codes_satisfy_the_stored_code_pattern(), ClientCredentialMetadata, CreatedClientSecret, Page<T>, pages_and_extended_errors_remain_backward_compatible(), D (+7 more)

### Community 49 - "Identifier"
Cohesion: 0.15
Nodes (14): an_admissible_lookup_yields_its_row(), BoundedLookup, BoundedLookup<T>, conditions_accumulate_and_cannot_be_rehabilitated(), every_rejection_produces_one_indistinguishable_failure(), identifiers_normalize_for_matching_and_retain_display_form(), NormalizedIdentifier, Row (+6 more)

### Community 50 - "Identity Plane Schema"
Cohesion: 0.29
Nodes (23): a_management_group_rejects_a_user_from_another_tenant(), a_refresh_family_permits_one_live_token(), audit_events_cannot_record_a_cross_plane_actor(), bootstrap_and_gate_state_are_singletons(), every_published_migration_applies_unchanged_before_the_expand_phase(), identifier_uniqueness_is_global_for_management_and_per_realm_for_realms(), management_and_realm_identities_cannot_be_substituted(), management_group() (+15 more)

### Community 51 - "Design"
Cohesion: 0.15
Nodes (24): discovery.rs, oauth.rs (token issuance), realm_identity.rs, realm_oauth_admin.rs, apps/auth360-ui/src/api/identity.rs, apps/auth360-ui/src/routes.rs, Defect 10: Onboarding's advertised discovery URL uses wrong path shape, Defect 1: DPoP enforced only for client_credentials (+16 more)

### Community 52 - "SKILL"
Cohesion: 0.17
Nodes (22): Evolve Database Schema Skill, Implement Fullstack Feature Skill, OpenSpec Apply Change Skill, OpenSpec Archive Change Skill, OpenSpec Explore Skill, OpenSpec Propose Skill, OpenSpec Sync Specs Skill, OpenSpec Update Change Skill (+14 more)

### Community 53 - "Realm Authentication"
Cohesion: 0.28
Nodes (22): a_claimed_user_signs_in_and_receives_a_realm_cookie(), a_realm_session_handle_resolves_only_in_its_own_plane_and_realm(), a_session_dies_with_the_credential_and_the_lifecycle(), a_session_in_a_disabled_realm_fails_closed_without_a_sweep(), CandidateRow, each_lifecycle_invalidates_sessions_and_logins_on_its_own(), every_rejection_is_the_same_rejection(), failures_are_throttled_per_realm_and_success_clears_the_bucket() (+14 more)

### Community 54 - "Identity"
Cohesion: 0.14
Nodes (23): create_realm_role(), create_standalone_realm_role(), create_tenant_role(), CreateRealmRole, CreateTenantRole, EffectiveAuthority, list_onboarding_clients(), list_realm_roles() (+15 more)

### Community 55 - "Credential + related"
Cohesion: 0.22
Nodes (18): a_missing_credential_verifies_against_the_dummy_and_still_fails(), a_stored_credential_verifies_only_under_its_own_plane_pepper(), mechanics(), PasswordMechanics, Arc, Self, Semaphore, the_shared_password_policy_is_enforced_on_both_planes() (+10 more)

### Community 56 - "Throttle"
Cohesion: 0.14
Nodes (13): AuthPlane, a_policy_that_would_disable_throttling_is_refused(), AttemptBucket, buckets_are_stable_distinct_and_hold_no_plaintext(), key(), Result, Self, Vec (+5 more)

### Community 57 - "Design + related"
Cohesion: 0.12
Nodes (22): Decision: Explicit, Development-Limited Bootstrap Admin, Capability: realm-management, Decision: Opaque Typed IDs and Redundant Realm Constraints, Req: Create an isolated realm, Req: Enforce the realm boundary, Req: Protect the bootstrap control plane, Req: Read and update realm configuration, Decision: Map Each Management Route to an Action Descriptor (+14 more)

### Community 58 - "Resource Sets"
Cohesion: 0.15
Nodes (16): list_management_permission_catalog(), list_tenant_resource_sets(), ManagementPermissionCatalogEntry, resolve_tenant_resource_set(), ResolvedResourceSet, CustomRolesPanel(), ManagementPermissionPicker(), permission_matches() (+8 more)

### Community 59 - "Component"
Cohesion: 0.25
Nodes (17): Pagination(), PaginationContent(), PaginationEllipsis(), PaginationItem(), PaginationLink(), PaginationLinkKind, PaginationLinkProps, PaginationLinkSize (+9 more)

### Community 60 - "Communication"
Cohesion: 0.17
Nodes (13): Communication, CommunicationKind, CommunicationPort, DevelopmentLogCommunication, DisabledCommunication, from_mode(), Arc, Debug (+5 more)

### Community 61 - "Users + related"
Cohesion: 0.13
Nodes (13): list_tenant_realms(), list_tenant_user_role_mappings(), list_tenant_users(), tenant_context(), TenantContext, TenantUserRoleMapping, TenantUserSummary, TenantPage() (+5 more)

### Community 62 - "Component"
Cohesion: 0.14
Nodes (17): Attribute, Callback, Element, Option, ReadSignal, String, Vec, Styles (+9 more)

### Community 63 - "Management Authorization + related"
Cohesion: 0.12
Nodes (19): Template Guide Documentation, Capability: resource-scope-management, Req: Constrain client scopes, Req: Register resource scopes, Req: Register a resource server, Console Composition Sequence, Realm-plane Authorization (realm_roles::resolve, client_access.rs), Relationship to OAuth (scopes model) (+11 more)

### Community 64 - "Discovery"
Cohesion: 0.33
Nodes (17): active_realm(), authorization_server_metadata(), cache_headers(), DiscoveryRealm, jwks(), openid_configuration(), protocol_issuance_ready(), router() (+9 more)

### Community 65 - "Realm Roles"
Cohesion: 0.29
Nodes (18): a_management_role_produces_no_application_authority(), a_mapped_role_cannot_be_deleted(), a_realm_role_cannot_be_composed_from_management_permissions(), an_unmapped_realm_role_can_be_updated_but_a_mapped_role_cannot(), application_authority_is_the_union_of_direct_and_group_roles(), authority(), define(), fixture() (+10 more)

### Community 66 - "Main"
Cohesion: 0.14
Nodes (14): App(), AppShell(), content_security_policy(), load_development_env(), main(), require_same_origin_mutation(), router(), Body (+6 more)

### Community 67 - "Signing"
Cohesion: 0.21
Nodes (12): generated_key_is_public_only_and_can_sign(), GeneratedKey, KeyBackend, LocalDevelopmentKeyBackend, Result, Self, Send, String (+4 more)

### Community 68 - "Ids"
Cohesion: 0.12
Nodes (7): IdentifierError, IdentifierFacts, Plane, Display, Error, Formatter, Result

### Community 69 - "Component"
Cohesion: 0.17
Nodes (15): Input(), PasswordInput(), Attribute, Element, EventHandler, KeyboardEvent, Option, Vec (+7 more)

### Community 70 - "Management Authorization"
Cohesion: 0.17
Nodes (16): Identity-Plane Migration, Req: Define separable built-in operator roles, Decision: Separate Browser Authorization Interaction from Login Presentation, Two Identity Planes Model (After), Unified Account/Workspace Model (Before), Built-in Role: Auditor, Built-in Role: Developer, Built-in Role: Platform Operator (+8 more)

### Community 71 - "Component"
Cohesion: 0.18
Nodes (14): AlertDialogActionProps, AlertDialogActionsProps, AlertDialogCancelProps, AlertDialogDescriptionProps, AlertDialogRootProps, AlertDialogTitleProps, AlertDialog(), AlertDialogAction() (+6 more)

### Community 72 - "Design"
Cohesion: 0.16
Nodes (15): packages/shared/src/lib.rs (RealmSecurityConfig), Section 4: Backfill And Parity, Implement client-credentials as separate non-human issuance path, Defect 5: Strict security_config deserialize, Generate examples from public data and placeholders, OAuthApplicationType presets (Native/SPA/Regular Web/M2M), oauth-client-credentials capability (new), Make the persisted issuer a routable public protocol address (+7 more)

### Community 73 - "Tasks"
Cohesion: 0.14
Nodes (15): Section 5: API Boundaries, Section 9: Bootstrap, Modes, And Health, Section 12: Cutover And Cleanup, Section 11: Dioxus UI And BFF, Section 13: Documentation And Configuration, Issue and rotate Realm token material (DPoP enforced identically across grants), Section 8: OAuth, Hosted Login, And Consent, Readiness reflects configured product mode (+7 more)

### Community 74 - "Identity"
Cohesion: 0.23
Nodes (14): create_onboarding_credential(), create_standalone_onboarding_credential(), create_tenant_invitation(), create_tenant_resource_set(), CreatedOnboardingCredential, CreateOnboardingCredential, CreateResourceSet, CreateTenantInvitation (+6 more)

### Community 75 - "Identity + related"
Cohesion: 0.19
Nodes (11): get_realm_user(), get_standalone_realm_user(), RealmUserDetail, update_realm_user(), update_standalone_realm_user(), UpdateRealmUser, LifecycleToggle(), RealmUserDetailPage() (+3 more)

### Community 76 - "Component"
Cohesion: 0.16
Nodes (11): Button(), ButtonSize, ButtonVariant, Attribute, Element, EventHandler, KeyboardEvent, MouseEvent (+3 more)

### Community 77 - "Spec + related"
Cohesion: 0.14
Nodes (14): Manage roles and Client assignments separately, Grant administration through roles and scoped assignments, Bound custom roles by the assigner's own permissions, Custom Role, Preserve separation between administration and Client access, Resource Set, Treat management permissions, Resource Sets, and assignments as three explicit stages decision, Derive stable identifiers while retaining administrator control decision (+6 more)

### Community 78 - "Spec"
Cohesion: 0.15
Nodes (13): Assign roles over a resource set, Bound custom roles by the assigner's own permissions, Define resource sets as named collections, Grant Client access through Groups (removed), Keep Group access separate from administration (removed), Keep Realm Groups out of management authorization, Manage Group membership explicitly (removed), Preserve separation between administration and Client access (+5 more)

### Community 79 - "Identity Plane Migration"
Cohesion: 0.18
Nodes (13): Migration Naming Convention, Decision: Normalized Kernel Tables, Forward-only Migrations, Backfill Migration Phase, Cleanup Migration Phase, Corrective-Forward, Not Rollback, Cutover Migration Phase, Expand Migration Phase, identity_plane_backfill.rs (+5 more)

### Community 80 - "Spec + related"
Cohesion: 0.18
Nodes (13): Capability: authorization-server-discovery, Decision: Resolve Realms from Trusted Context, Req: Keep discovery internally consistent, Req: Publish authorization-server metadata per realm, Req: Publish realm JWKS, Capability: management-authorization, Capability: oauth-authorization-code, Capability: operator-identity (+5 more)

### Community 81 - "Audit"
Cohesion: 0.32
Nodes (11): append_with_actor(), append_with_outcome(), AuditActor, AuditEvent, AuditMetadata, Option, Postgres, Result (+3 more)

### Community 82 - "Seed Hello Oauth"
Cohesion: 0.30
Nodes (11): crypto_error(), generate_signing_key(), GeneratedKey, main(), Box, Error, Result, String (+3 more)

### Community 83 - "Identity"
Cohesion: 0.21
Nodes (10): define_realm_permission(), define_standalone_realm_permission(), DefineRealmPermission, list_realm_permissions(), list_standalone_realm_permissions(), RealmPermissionSummary, RealmRolesPage(), RoleGrantRow() (+2 more)

### Community 84 - "Component"
Cohesion: 0.24
Nodes (11): Element, T, Select(), SelectGroupLabel(), SelectMulti(), SelectOption(), Styles, SelectGroupLabelProps (+3 more)

### Community 85 - "Standards + related"
Cohesion: 0.18
Nodes (12): KeyBackend trait, LocalDevelopmentKeyBackend (signing.rs), seed_signing_key.rs binary, signing_keys table, Standards and Conformance Manifest, Req: Preserve verification overlap, Management Authorization Known Gaps, Explicitly Unsupported Surface (+4 more)

### Community 86 - "Spec"
Cohesion: 0.18
Nodes (12): Configure complete Realm token policy, Present authoritative, routable Realm connection details, Show server-authoritative onboarding readiness, Activate the provisioned Realm credential by email, Provision a distinct Realm User from a management User, Task 1: Contracts and persistence, Task 4: Machine-to-machine protocol, Task 2: Realm administration API (+4 more)

### Community 87 - "Resource Set Migration"
Cohesion: 0.49
Nodes (10): apply_pre_resource_set_migrations(), apply_resource_set_migrations(), backfill_maps_every_assignment_and_deduplicates_by_target(), binding_selectors_reject_malformed_combinations(), custom_roles_are_workspace_scoped_and_built_ins_are_not(), Error, PgPool, Result (+2 more)

### Community 88 - "Workspace Groups Schema"
Cohesion: 0.49
Nodes (10): a_group_holds_at_most_one_active_assignment_per_client(), add_member(), apply_through_expand(), group_membership_cannot_cross_a_workspace_boundary(), group_slugs_are_unique_only_within_their_workspace(), membership_is_not_duplicated(), Error, PgPool (+2 more)

### Community 89 - "Groups + related"
Cohesion: 0.25
Nodes (9): list_tenant_group_role_mappings(), list_tenant_groups(), TenantGroupRoleMapping, DisableToggle(), Element, EventHandler, String, TenantGroupDetailPage() (+1 more)

### Community 90 - "Component"
Cohesion: 0.29
Nodes (9): Badge(), BadgeElement(), BadgeProps, BadgeVariant, Attribute, Element, Vec, Styles (+1 more)

### Community 91 - "Spec"
Cohesion: 0.18
Nodes (11): Apply lifecycle changes immediately (removed), Isolate Workspace User visibility (removed), Maintain one global Account per verified login identity (removed), Maintain Realm-local sessions and lifecycle, Own every application User through one Realm, Protect Account credentials and sessions (removed), Section 7: Realm Identity And Application Authorization, Resolve Realm subjects just in time (removed) (+3 more)

### Community 92 - "Lib"
Cohesion: 0.22
Nodes (11): Default, CreateRealmRequest, DpopPolicy, LifecycleStatus, OAuthClient, Realm, RealmOnboardingRealm, RealmSecurityConfig (+3 more)

### Community 93 - "Spec"
Cohesion: 0.24
Nodes (11): Terminate Realm Session via end_session_endpoint, Validate Post-Logout Redirect Against Registered URIs, OIDC Session Management Purpose, Publish OpenID Provider Discovery Document, Issue ID Token for openid Scope, OpenID Connect Discovery Purpose, Publish UserInfo Claims Endpoint, Generate an Allowlisted Realm Signing Key (+3 more)

### Community 94 - "Tenant"
Cohesion: 0.29
Nodes (7): ActivateTenantInvitationRequest, ManagementSignupVerification, Debug, Formatter, Result, StartManagementSignupRequest, VerifyManagementSignupRequest

### Community 95 - "Spec"
Cohesion: 0.18
Nodes (11): Update Custom Realm Application Role, Remove an Unused Realm Group Safely, Keep Realm Groups Out of Management Authorization, Provide a Built-in Administration Role Catalog, Bound Custom Roles by the Assigner's Own Permissions, Publish a Descriptive Management Permission Catalog, Resource Set Authorization Purpose, Define Resource Sets as Named Collections (+3 more)

### Community 96 - "Config"
Cohesion: 0.22
Nodes (5): BootstrapCredentials, Arc, Debug, Formatter, Into

### Community 97 - "Resource Set Parity"
Cohesion: 0.58
Nodes (9): apply_migrations_through_backfill(), both_paths_resolve_identical_permission_resource_pairs(), resource_set_pairs(), BTreeSet, PgPool, String, seed(), single_target_pairs() (+1 more)

### Community 98 - "Mod"
Cohesion: 0.33
Nodes (9): button_keeps_native_keyboard_activation_semantics_and_accessible_name(), detail_tabs_expose_accessible_tablist_semantics(), loading_states_are_announced_politely_instead_of_faking_empty_results(), pagination_reflects_server_supplied_cursors_only(), password_input_is_concealed_and_has_an_icon_toggle_by_default(), render(), Element, String (+1 more)

### Community 99 - "Threat Model"
Cohesion: 0.24
Nodes (10): Auth Kernel Threat Model, ConsolePermission (shared), DigestPurpose + AuthPlane Domain Separation, Plane Confusion Controls, Threat Model Protected Assets, Replay Controls (secrets, tokens, codes), ManagementSessionHandle / RealmSessionHandle Newtypes, SessionPolicy::requires_csrf (+2 more)

### Community 100 - "Spec"
Cohesion: 0.24
Nodes (10): Realm Application Authorization Purpose, Define Realm Application Roles, Map Roles to Realm Users and Groups, Realm Group Directory Purpose, Own Every Realm Group Through One Realm, Realm User Directory Purpose, Own Every Application User Through One Realm, Remove an Unused Tenant Group Safely (+2 more)

### Community 101 - "Spec"
Cohesion: 0.22
Nodes (10): Create an Isolated Realm, Realm Management Purpose, API Health Reflects Database Availability, Service Health Purpose, Readiness Reflects Configured Product Mode, UI Server Health is Available, Keep Deployment Modes Explicit, Standalone IdP Deployment Purpose (+2 more)

### Community 102 - "Identity Plane Journeys"
Cohesion: 0.38
Nodes (9): body(), code(), COOKIE(), expect(), jf(), psql_c(), identity-plane-journeys.sh script, step() (+1 more)

### Community 103 - "Identity Plane Security Checks"
Cohesion: 0.42
Nodes (9): bad(), chk(), code(), COOKIE(), jf(), pass(), identity-plane-security-checks.sh script, step() (+1 more)

### Community 104 - "Bootstrap"
Cohesion: 0.42
Nodes (8): bootstrap_is_transactional_concurrent_and_never_resets_credentials(), BootstrapStatus, configured_bootstrap(), ensure(), PgPool, Result, standalone_bootstrap_receives_only_direct_realm_authority(), uninitialized_deployment_without_inputs_stays_pending()

### Community 105 - "Component"
Cohesion: 0.28
Nodes (8): Dialog(), DialogDescription(), DialogTitle(), Element, Styles, DialogDescriptionProps, DialogRootProps, DialogTitleProps

### Community 106 - "Component"
Cohesion: 0.28
Nodes (8): Element, Styles, Tooltip(), TooltipContent(), TooltipTrigger(), TooltipContentProps, TooltipProps, TooltipTriggerProps

### Community 107 - "Spec"
Cohesion: 0.28
Nodes (9): Navigate Realm-owned OAuth administration separately from management administration, Manage roles and Client assignments separately, Present one human identity model, Separate application access from administration, Keep navigation resource state stable, Keep management and application authorization separate, Maintain global management Users, Management Users identity plane (+1 more)

### Community 108 - "Lib"
Cohesion: 0.28
Nodes (9): AccountContext, CreateWorkspaceUserRequest, SelectedWorkspaceContext, WorkspaceIdentitySummary, WorkspaceMembershipRole, WorkspaceMembershipSummary, WorkspaceSummary, WorkspaceUserStatus (+1 more)

### Community 109 - "Spec"
Cohesion: 0.22
Nodes (9): Issue Bounded Application Claims, Read and Update Realm Configuration, Enforce the Realm Boundary, Constrain Client Scopes, Resource Scope Management Purpose, Register a Resource Server, Register Resource Scopes, Record Security Mutations Atomically (+1 more)

### Community 110 - "Spec"
Cohesion: 0.25
Nodes (8): Create an isolated realm, Section 6: Management Identity And Tenants, Own every Realm through one Workspace/Tenant, Own managed Realms through Tenants, Read and update realm configuration, Read and update realm configuration (tolerant of minimal/legacy security_config), Realm Management Spec (archived), Realm Management Spec Delta (fix change, in-flight)

### Community 111 - "Spec"
Cohesion: 0.32
Nodes (8): Section 3: Expand Schema (4 forward-only migrations), Maintain one User per Account and Workspace (removed), Map Users to multiple Tenants, Name associative persistence as _mappings tables, Own every Realm Group through one Realm, Own Groups at Workspace scope (removed), Scope management Groups to one Tenant, Tenant Management Spec (archived)

### Community 112 - "Spec"
Cohesion: 0.25
Nodes (8): Edit supported Client protocol configuration safely, Retain application type separately from protocol configuration, Keep onboarding secrets out of persisted and rendered state, Provide grant-appropriate runnable examples, Preserve the BFF security boundary, Rotate confidential client secrets, Document runnable local integration, Serve one OAuth-protected hello endpoint

### Community 113 - "Credential"
Cohesion: 0.33
Nodes (5): PasswordMechanics<'a>, AppState, Option, Result, String

### Community 114 - "Seed Signing Key"
Cohesion: 0.29
Nodes (6): main(), Box, Error, Result, String, uuid_like()

### Community 115 - "Lib"
Cohesion: 0.33
Nodes (6): LegacyError, Error, From, IntoResponse, StatusCode, String

### Community 116 - "Identity Plane Backfill"
Cohesion: 0.81
Nodes (6): apply_through_expand(), cutover_rechecks_parity_before_advancing_the_gate(), cutover_refuses_a_backfill_that_no_longer_has_parity(), management_identity_state_is_preserved_by_backfill(), PgPool, seed_management_identity()

### Community 117 - "Unified Identity Legacy Fixture"
Cohesion: 0.71
Nodes (6): apply_pre_unification_migrations(), apply_through_expand(), populated_legacy_database_migrates_without_merging_email_text(), PgPool, unified_identity_constraints_fail_closed_after_cutover(), unified_identity_legacy_fixture_loads()

### Community 118 - "Spec"
Cohesion: 0.29
Nodes (7): Administer Managed Realm Lifecycle from the Console, Own Every Realm Through One Workspace, Invite a Management User to the Active Tenant, Tenant Management Purpose, Own Managed Realms Through Tenants, Administrator Removes a Management User from the Tenant, Map Users to Multiple Tenants

### Community 119 - "Spec"
Cohesion: 0.29
Nodes (7): Require Credential Recovery for Migrated Realm Subjects, Scope Identifiers and Credentials to a Realm User, Maintain Realm-Local Sessions and Lifecycle, Attribute Unified Human Actions, Preserve Append-Only History, Preserve Migration Provenance, Exclude Secrets from Audit Data

### Community 120 - "Component"
Cohesion: 0.33
Nodes (5): Attribute, Element, Vec, Skeleton(), Styles

### Community 121 - "Spec"
Cohesion: 0.33
Nodes (6): Attribute unified human actions, Section 10: Audit, Exclude secrets from audit data, Preserve migration provenance, Record security mutations atomically, Security Audit Spec (archived)

### Community 122 - "Spec"
Cohesion: 0.33
Nodes (6): Publish authorization-server metadata per realm, Collect bounded consent, Issue and rotate Realm token material, Introspect a token's state, Advertise the actual scope of revocation, Revoke a refresh token

### Community 123 - "Spec"
Cohesion: 0.33
Nodes (6): Preserve authorization interaction integrity, Separate creator visibility from ownership, Disable a client, Manage exact redirect URIs, Register OAuth clients, Authenticate and authorize the introspection caller

### Community 124 - "Tenant"
Cohesion: 0.33
Nodes (3): BuiltInRole, only_the_platform_operator_reaches_platform_scope(), realm_administrator_authority_stays_bounded()

### Community 125 - "Component"
Cohesion: 0.40
Nodes (4): Label(), Element, Styles, LabelProps

### Community 126 - "Mod"
Cohesion: 0.40
Nodes (3): Display, String, safe_error_message()

### Community 127 - "Tasks"
Cohesion: 0.40
Nodes (5): Assign roles over a resource set, Define resource sets as named collections, workspace_group_role_assignments table, workspace_resource_set_bindings table, workspace_resource_sets table

### Community 128 - "Proposal"
Cohesion: 0.40
Nodes (5): Add typed BFF/API operations for missing lifecycle actions decision, realm-application-authorization modified capability, realm-group-directory modified capability, realm-management modified capability, tenant-management modified capability

### Community 129 - "Spec"
Cohesion: 0.40
Nodes (5): Audit machine-token issuance without secrets, Bind machine authority to Client and resource configuration, client_credentials grant type, DPoP proof-of-possession policy, Issue machine access tokens with Client credentials

### Community 130 - "Spec + related"
Cohesion: 0.40
Nodes (5): Native/SPA/Regular Web/M2M presets, Create Clients from application presets, Task 5: Console onboarding and Client experience, Task 6: Documentation and end-to-end verification, OpenSpec config: spec-driven schema and rules

### Community 131 - "Todo Scaffolding Removed"
Cohesion: 0.83
Nodes (3): no_relation_references_the_retired_table(), PgPool, the_todos_table_is_absent_after_migrations()

### Community 132 - "Mod"
Cohesion: 0.50
Nodes (3): AuthorityCapabilityUnavailable(), Element, String

### Community 134 - "Spec"
Cohesion: 0.50
Nodes (4): Keep deployment modes explicit, Reuse the IdP core in managed Auth360, Ship a complete single-Realm IdP, Standalone IdP Deployment Spec (archived)

### Community 138 - "Tasks"
Cohesion: 0.67
Nodes (3): Provide a built-in administration role catalog, client_admin built-in role, group_admin built-in role

### Community 139 - "Design"
Cohesion: 0.67
Nodes (3): Revocation adds an explicit revoked_at column decision, refresh_tokens table, Shared Contracts task group

### Community 140 - "Spec"
Cohesion: 0.67
Nodes (3): Publish realm JWKS, Optionally require an application scope, Verify Realm access tokens locally

### Community 141 - "Spec"
Cohesion: 0.67
Nodes (3): Require an active exact Client assignment, Authenticate only through the requesting Realm, Authenticate the console through an Account

### Community 142 - "Spec"
Cohesion: 0.67
Nodes (3): Create the first Workspace atomically, Authorize the current Workspace User, Grant administration through roles and scoped assignments

## Ambiguous Edges - Review These
- `identity_plane_provenance table` → `Incident Response: Key Rotation`  [AMBIGUOUS]
  docs/runbooks/development-key-rotation.md · relation: references
- `management_permission_definitions table` → `Decision: Separate Browser Authorization Interaction from Login Presentation`  [AMBIGUOUS]
  openspec/changes/archive/2026-08-09-establish-operator-access/design.md · relation: references

## Knowledge Gaps
- **244 isolated node(s):** `auth360-api`, `Row`, `auth360-ui`, `HostedConsentRequest`, `Styles` (+239 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **40 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **What is the exact relationship between `identity_plane_provenance table` and `Incident Response: Key Rotation`?**
  _Edge tagged AMBIGUOUS (relation: references) - confidence is low._
- **What is the exact relationship between `management_permission_definitions table` and `Decision: Separate Browser Authorization Interaction from Login Presentation`?**
  _Edge tagged AMBIGUOUS (relation: references) - confidence is low._
- **Why does `KernelError` connect `Error` to `Oauth`, `Realm Oauth Admin + related`, `Tenant Realms + related`, `Management Identity`, `Management Authorization`, `Tenant Roles`, `Plane Audit`, `Realm Groups`, `Tenant Resource Sets`, `Client Access`, `Tenant Groups`, `Tenant Directory`, `Realm Roles`, `Tenant Onboarding`, `Lib`, `Config`, `Realm Identity`, `Realm Identity`, `Lib`, `Realm Authentication`, `Session Policy`, `Verifier`, `Identifier`, `Credential + related`, `Throttle`, `Communication`, `Discovery`, `Signing`, `Audit`, `Bootstrap`, `Credential`?**
  _High betweenness centrality (0.246) - this node is a cross-community bridge._
- **Why does `SecretInput` connect `Lib` to `Oauth`, `Realm Authentication`, `Identity`, `Server`, `Realm`, `Management Identity`, `Identity`, `Lib`, `Oauth`, `Lib`, `Realm Authentication`, `Lib`, `Tenant`, `Management`, `Realm Identity`, `Tenant`?**
  _High betweenness centrality (0.160) - this node is a cross-community bridge._
- **Why does `ConsolePermission` connect `Lib` to `Realm Oauth Admin + related`, `Management Authorization`, `Tenant Roles`, `Lib`, `Tenant`, `Lib`, `Lib`, `Tenant`, `Lib`, `Tenant`, `Realm Identity`?**
  _High betweenness centrality (0.042) - this node is a cross-community bridge._
- **What connects `auth360-api`, `Row`, `auth360-ui` to the rest of the system?**
  _244 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Oauth` be split into smaller, more focused modules?**
  _Cohesion score 0.06952519379844961 - nodes in this community are weakly interconnected._