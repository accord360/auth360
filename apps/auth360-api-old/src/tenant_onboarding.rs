//! Tenant onboarding: invitations into an existing Tenant.
//!
//! An invitation binds one normalized email to one Tenant, one inviter, one intended membership
//! role, an expiry, and a lifecycle state. It never carries a credential: joining a Tenant creates
//! a `tenant_user_mappings` row and nothing else, so a management User who belongs to three
//! Tenants still has exactly one identifier and one credential.
//!
//! Activation is driven by *verified email ownership*, not by presenting the token. An invited
//! address that already belongs to a verified management User is mapped immediately; an unknown
//! address keeps an expiring invitation that activates only once that exact email is verified
//! through signup. The token in the emailed link is what lets the recipient find the signup page,
//! not what proves who they are.
//!
//! This module is not yet routed: `unified_identity` remains authoritative until the cutover at
//! section 12.2.
#![allow(dead_code)]

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::{DateTime, Utc};

use crate::contracts::permissions::ConsolePermission;

use crate::{
    AppState,
    auth_mechanics::{
        AuthPlane,
        identifier::NormalizedIdentifier,
        verifier::{DigestPurpose, generate_handle, keyed_digest},
    },
    context::ManagementRequestContext,
    domain::{new_id, validate_name},
    error::KernelError,
    management_authorization::{AuthorityTarget, require_permission},
    management_identity::{no_store_headers, session_key},
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};

/// A Tenant directory response never returns more than this many invitations. The console pages
/// through them; an unbounded list would let one Tenant's history dominate a response.
const MAX_INVITATIONS: i64 = 200;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/invitations",
            get(list_invitations).post(create_invitation),
        )
        .route(
            "/tenants/{tenant_id}/invitations/{invitation_id}/resend",
            post(resend_invitation),
        )
        .route(
            "/tenants/{tenant_id}/invitations/{invitation_id}/revoke",
            post(revoke_invitation),
        )
}

fn invitation_verifier(state: &AppState, token: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(
        session_key(state)?,
        AuthPlane::Management,
        DigestPurpose::InvitationToken,
        token.as_bytes(),
    )
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateInvitationRequest {
    email: String,
    membership_role: String,
    display_name: Option<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct InvitationCreated {
    invitation_id: String,
    status: String,
    expires_at: Option<String>,
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/invitations", operation_id = "tenant_onboarding_create_invitation", params(("tenant_id" = String, Path)), request_body = CreateInvitationRequest, responses((status = 201, description = "Success", body = InvitationCreated), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn create_invitation(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Json(input): Json<CreateInvitationRequest>,
) -> Result<(StatusCode, HeaderMap, Json<InvitationCreated>), KernelError> {
    let normalized = NormalizedIdentifier::parse_email(&input.email)?;
    let email = normalized.normalized().to_owned();
    if !matches!(input.membership_role.as_str(), "owner" | "member") {
        return Err(KernelError::field_validation(
            "membership_role",
            "membership role must be owner or member",
        ));
    }
    let display_name = input
        .display_name
        .as_deref()
        .map(validate_name)
        .transpose()?;

    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::UserManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    // Does a verified, enabled management User already own this address? If so the invitation is
    // satisfied the moment it is created — there is nobody to verify, because the address is
    // already proven. No credential is created or copied.
    let existing: Option<(String, String)> = sqlx::query_as(
        "SELECT u.id, u.display_name
         FROM user_identifiers ui
         JOIN users u ON u.id = ui.user_id
         WHERE ui.kind='email' AND ui.normalized_value=$1
           AND ui.verified_at IS NOT NULL AND ui.disabled_at IS NULL
           AND u.status='active'",
    )
    .bind(&email)
    .fetch_optional(&mut *transaction)
    .await?;

    let invitation_id = new_id("tin");
    let token = generate_handle(&mut |buf| state.fill_random(buf), "inv")?;
    let verifier = invitation_verifier(&state, &token)?;
    let ttl = i32::try_from(state.security().invitation_ttl_seconds)
        .map_err(|_| KernelError::Internal)?;

    let created = if let Some((user_id, user_display_name)) = existing {
        sqlx::query(
            "INSERT INTO tenant_invitations(
                id, tenant_id, normalized_email, email, intended_membership_role, token_verifier,
                status, created_by_user_id, expires_at, activated_at
             ) VALUES($1, $2, $3, $3, $4, $5, 'activated', $6,
                      NOW()+make_interval(secs=>$7), NOW())",
        )
        .bind(&invitation_id)
        .bind(&tenant_id)
        .bind(&email)
        .bind(&input.membership_role)
        .bind(&verifier)
        .bind(&context.user_id)
        .bind(ttl)
        .execute(&mut *transaction)
        .await
        .map_err(|error| KernelError::from_write(error, "an invitation is already pending"))?;

        // The mapping is the whole membership. A User already mapped keeps their existing
        // lifecycle rather than being silently reset, but a revoked mapping is restored, which is
        // what re-inviting a removed member means.
        sqlx::query(
            "INSERT INTO tenant_user_mappings(
                id, tenant_id, user_id, display_name, membership_role, status
             ) VALUES($1, $2, $3, $4, $5, 'active')
             ON CONFLICT(tenant_id, user_id) DO UPDATE SET
                membership_role=EXCLUDED.membership_role,
                status='active',
                revoked_at=NULL,
                revision=tenant_user_mappings.revision+1,
                authorization_revision=tenant_user_mappings.authorization_revision+1,
                updated_at=NOW()",
        )
        .bind(new_id("tum"))
        .bind(&tenant_id)
        .bind(&user_id)
        .bind(display_name.unwrap_or(user_display_name))
        .bind(&input.membership_role)
        .execute(&mut *transaction)
        .await?;

        audit(
            &mut transaction,
            &context,
            &tenant_id,
            "tenant_invitation.activated",
            &invitation_id,
        )
        .await?;

        InvitationCreated {
            invitation_id,
            status: "activated".to_owned(),
            expires_at: None,
        }
    } else {
        let expires_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO tenant_invitations(
                id, tenant_id, normalized_email, email, intended_membership_role, token_verifier,
                status, created_by_user_id, expires_at
             ) VALUES($1, $2, $3, $3, $4, $5, 'pending', $6, NOW()+make_interval(secs=>$7))
             RETURNING expires_at",
        )
        .bind(&invitation_id)
        .bind(&tenant_id)
        .bind(&email)
        .bind(&input.membership_role)
        .bind(&verifier)
        .bind(&context.user_id)
        .bind(ttl)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| KernelError::from_write(error, "an invitation is already pending"))?;

        audit(
            &mut transaction,
            &context,
            &tenant_id,
            "tenant_invitation.created",
            &invitation_id,
        )
        .await?;

        send_invitation(&state, &email, &token)?;

        InvitationCreated {
            invitation_id,
            status: "pending".to_owned(),
            expires_at: Some(expires_at.to_rfc3339()),
        }
    };

    transaction.commit().await?;
    Ok((StatusCode::CREATED, no_store_headers(), Json(created)))
}

fn send_invitation(state: &AppState, email: &str, token: &str) -> Result<(), KernelError> {
    let mut url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
    url.set_path("/signup");
    url.query_pairs_mut().append_pair("invitation", token);
    state
        .communication()
        .send(&crate::communication::Communication {
            kind: crate::communication::CommunicationKind::AccessInvitation,
            recipient: email.to_owned(),
            action_url: url.into(),
        })
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct InvitationSummary {
    id: String,
    email: String,
    intended_membership_role: String,
    status: String,
    created_at: String,
    expires_at: String,
}

#[derive(sqlx::FromRow)]
struct InvitationRow {
    id: String,
    email: String,
    intended_membership_role: String,
    status: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/invitations", operation_id = "tenant_onboarding_list_invitations", params(("tenant_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<InvitationSummary>), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list_invitations(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<InvitationSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::UserRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let rows: Vec<InvitationRow> = sqlx::query_as(
        "SELECT id, email, intended_membership_role, status, created_at, expires_at
         FROM tenant_invitations
         WHERE tenant_id=$1
         ORDER BY created_at DESC
         LIMIT $2",
    )
    .bind(&tenant_id)
    .bind(MAX_INVITATIONS)
    .fetch_all(&mut *connection)
    .await?;

    let now = state.now();
    let summaries = rows
        .into_iter()
        .map(|row| InvitationSummary {
            // Expiry is derived rather than stored, so an invitation that lapsed a second ago
            // reads as expired without a sweeper having to have run.
            status: if row.status == "pending" && row.expires_at <= now {
                "expired".to_owned()
            } else {
                row.status
            },
            id: row.id,
            email: row.email,
            intended_membership_role: row.intended_membership_role,
            created_at: row.created_at.to_rfc3339(),
            expires_at: row.expires_at.to_rfc3339(),
        })
        .collect();

    Ok((no_store_headers(), Json(summaries)))
}

// ---------------------------------------------------------------------------
// Resend and revoke
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct InvitationResent {
    invitation_id: String,
    expires_at: String,
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/invitations/{invitation_id}/resend", operation_id = "tenant_onboarding_resend_invitation", params(("tenant_id" = String, Path), ("invitation_id" = String, Path)), responses((status = 200, description = "Success", body = InvitationResent), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn resend_invitation(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, invitation_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<InvitationResent>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::UserManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    let token = generate_handle(&mut |buf| state.fill_random(buf), "inv")?;
    let verifier = invitation_verifier(&state, &token)?;
    let ttl = i32::try_from(state.security().invitation_ttl_seconds)
        .map_err(|_| KernelError::Internal)?;

    // Rotating the verifier is what makes the previous link stop working. A resend that merely
    // extended the expiry would leave two live links for one membership.
    let resent: Option<(String, DateTime<Utc>)> = sqlx::query_as(
        "UPDATE tenant_invitations
         SET token_verifier=$1, expires_at=NOW()+make_interval(secs=>$2)
         WHERE id=$3 AND tenant_id=$4 AND status='pending'
         RETURNING email, expires_at",
    )
    .bind(&verifier)
    .bind(ttl)
    .bind(&invitation_id)
    .bind(&tenant_id)
    .fetch_optional(&mut *transaction)
    .await?;

    let (email, expires_at) = resent.ok_or_else(|| KernelError::not_found("invitation"))?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_invitation.resent",
        &invitation_id,
    )
    .await?;

    send_invitation(&state, &email, &token)?;
    transaction.commit().await?;

    Ok((
        no_store_headers(),
        Json(InvitationResent {
            invitation_id,
            expires_at: expires_at.to_rfc3339(),
        }),
    ))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/invitations/{invitation_id}/revoke", operation_id = "tenant_onboarding_revoke_invitation", params(("tenant_id" = String, Path), ("invitation_id" = String, Path)), responses((status = 204, description = "Success"), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn revoke_invitation(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, invitation_id)): Path<(String, String)>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::UserManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    let revoked = sqlx::query(
        "UPDATE tenant_invitations
         SET status='revoked', revoked_at=NOW()
         WHERE id=$1 AND tenant_id=$2 AND status='pending'",
    )
    .bind(&invitation_id)
    .bind(&tenant_id)
    .execute(&mut *transaction)
    .await?;

    if revoked.rows_affected() == 0 {
        return Err(KernelError::not_found("invitation"));
    }

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_invitation.revoked",
        &invitation_id,
    )
    .await?;
    transaction.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Activation on verified email ownership
// ---------------------------------------------------------------------------

/// Activates every live invitation addressed to `email`, which the caller has just proven the
/// User owns.
///
/// Runs inside the caller's transaction — signup verification — so a User either finishes signup
/// with all of their pending memberships or with none of them.
///
/// The match is on the exact normalized address. Nothing else about the invitation is trusted:
/// a stale `intended_membership_role` is used, but the target Tenant and the address were fixed
/// when the invitation was created and cannot be influenced by the person accepting it.
pub(crate) async fn activate_verified_invitations(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
    display_name: &str,
    normalized_email: &str,
) -> Result<u64, KernelError> {
    let invitations: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, tenant_id, intended_membership_role
         FROM tenant_invitations
         WHERE normalized_email=$1 AND status='pending' AND expires_at>NOW()
         ORDER BY created_at
         FOR UPDATE",
    )
    .bind(normalized_email)
    .fetch_all(&mut **transaction)
    .await?;

    let mut activated = 0;
    for (invitation_id, tenant_id, membership_role) in invitations {
        sqlx::query(
            "INSERT INTO tenant_user_mappings(
                id, tenant_id, user_id, display_name, membership_role, status
             ) VALUES($1, $2, $3, $4, $5, 'active')
             ON CONFLICT(tenant_id, user_id) DO UPDATE SET
                status='active',
                revoked_at=NULL,
                revision=tenant_user_mappings.revision+1,
                authorization_revision=tenant_user_mappings.authorization_revision+1,
                updated_at=NOW()",
        )
        .bind(new_id("tum"))
        .bind(&tenant_id)
        .bind(user_id)
        .bind(display_name)
        .bind(&membership_role)
        .execute(&mut **transaction)
        .await?;

        sqlx::query(
            "UPDATE tenant_invitations SET status='activated', activated_at=NOW() WHERE id=$1",
        )
        .bind(&invitation_id)
        .execute(&mut **transaction)
        .await?;

        // Attributed to the User who accepted, in the Tenant they joined. The inviter is already
        // recorded on the invitation row. Called before a session exists (signup creates one
        // afterward), so there is none to attribute here.
        plane_audit::append(
            transaction,
            AuditActor::management_session(user_id, None, Some(&tenant_id)),
            AuditEvent::new(
                "tenant_invitation.activated",
                AuditTarget::new("tenant_invitation", &invitation_id),
            ),
        )
        .await?;

        activated += 1;
    }

    Ok(activated)
}

async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: &str,
    event_type: &str,
    invitation_id: &str,
) -> Result<(), KernelError> {
    plane_audit::append(
        transaction,
        AuditActor::management(context, Some(tenant_id)),
        AuditEvent::new(
            event_type,
            AuditTarget::new("tenant_invitation", invitation_id),
        ),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::Body,
        http::{Method, Request, Response, StatusCode},
        middleware::from_fn_with_state,
    };
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;

    use super::router;
    use crate::{
        AppState,
        communication::TestCommunication,
        config::SecurityConfig,
        management_identity::{
            require_management,
            tests::{count, decode, signup},
        },
    };

    /// The public management routes plus the authenticated Tenant routes behind the management
    /// middleware — the shape the cutover at 12.2 will mount.
    fn tenant_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        crate::management_identity::public_router()
            .merge(router().layer(from_fn_with_state(state.clone(), require_management)))
            .with_state(state)
    }

    async fn authenticated(
        app: &Router,
        method: Method,
        uri: &str,
        session: &str,
        body: Option<Value>,
    ) -> Response<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", format!("auth360_management_session={session}"));
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&body).unwrap())
            }
            None => Body::empty(),
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn invite(
        app: &Router,
        session: &str,
        tenant: &str,
        email: &str,
        role: &str,
    ) -> Response<Body> {
        authenticated(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations"),
            session,
            Some(json!({ "email": email, "membership_role": role })),
        )
        .await
    }

    /// Signs an owner up and returns (session handle, tenant id).
    async fn owner(
        app: &Router,
        communication: &TestCommunication,
        email: &str,
    ) -> (String, String) {
        let verified = signup(app, communication, email).await;
        (
            verified["session_handle"].as_str().unwrap().to_owned(),
            verified["tenant_id"].as_str().unwrap().to_owned(),
        )
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_unknown_email_keeps_a_pending_invitation_until_that_exact_email_verifies(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = tenant_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;

        let response = invite(&app, &session, &tenant, "invitee@example.test", "member").await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created: Value = decode(response).await;
        assert_eq!(created["status"], "pending");

        // Nobody has proven they own the address yet, so no membership exists.
        assert_eq!(count(&pool, "tenant_user_mappings").await, 1);

        // The invited address completes its own signup, which is the proof of ownership.
        let verified = signup(&app, &communication, "invitee@example.test").await;
        let invitee = verified["user_id"].as_str().unwrap();

        let (mapping_role, mapping_status): (String, String) = sqlx::query_as(
            "SELECT membership_role, status FROM tenant_user_mappings
             WHERE tenant_id=$1 AND user_id=$2",
        )
        .bind(&tenant)
        .bind(invitee)
        .fetch_one(&pool)
        .await
        .expect("the invitation created a mapping into the inviting Tenant");
        assert_eq!(mapping_role, "member");
        assert_eq!(mapping_status, "active");

        let status: String = sqlx::query_scalar(
            "SELECT status FROM tenant_invitations WHERE normalized_email='invitee@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, "activated");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn inviting_a_verified_user_maps_them_immediately_without_duplicating_identity(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = tenant_app(pool.clone(), communication.clone());
        let (owner_session, owner_tenant) = owner(&app, &communication, "owner@example.test").await;
        let (_, other_tenant) = owner(&app, &communication, "other@example.test").await;

        let users_before = count(&pool, "users").await;
        let credentials_before = count(&pool, "user_credentials").await;
        let identifiers_before = count(&pool, "user_identifiers").await;

        let response = invite(
            &app,
            &owner_session,
            &owner_tenant,
            "other@example.test",
            "member",
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created: Value = decode(response).await;
        assert_eq!(created["status"], "activated");

        // The point of a global management User: a second Tenant membership copies nothing.
        assert_eq!(count(&pool, "users").await, users_before);
        assert_eq!(count(&pool, "user_credentials").await, credentials_before);
        assert_eq!(count(&pool, "user_identifiers").await, identifiers_before);

        let tenants: Vec<String> = sqlx::query_scalar(
            "SELECT tum.tenant_id FROM tenant_user_mappings tum
             JOIN user_identifiers ui ON ui.user_id = tum.user_id
             WHERE ui.normalized_value='other@example.test' AND tum.status='active'
             ORDER BY tum.tenant_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let mut expected = vec![owner_tenant, other_tenant];
        expected.sort();
        assert_eq!(tenants, expected);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_resend_rotates_the_secret_and_leaves_one_live_invitation(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = tenant_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;

        let created: Value =
            decode(invite(&app, &session, &tenant, "invitee@example.test", "member").await).await;
        let invitation = created["invitation_id"].as_str().unwrap().to_owned();
        let first: Vec<u8> =
            sqlx::query_scalar("SELECT token_verifier FROM tenant_invitations WHERE id=$1")
                .bind(&invitation)
                .fetch_one(&pool)
                .await
                .unwrap();

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations/{invitation}/resend"),
            &session,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let second: Vec<u8> =
            sqlx::query_scalar("SELECT token_verifier FROM tenant_invitations WHERE id=$1")
                .bind(&invitation)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_ne!(first, second, "a resend must invalidate the previous link");
        assert_eq!(
            count(&pool, "tenant_invitations").await,
            1,
            "a resend rotates one invitation rather than accumulating them"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_revoked_invitation_never_activates(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = tenant_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;

        let created: Value =
            decode(invite(&app, &session, &tenant, "invitee@example.test", "member").await).await;
        let invitation = created["invitation_id"].as_str().unwrap();

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations/{invitation}/revoke"),
            &session,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let mappings_before = count(&pool, "tenant_user_mappings").await;
        signup(&app, &communication, "invitee@example.test").await;

        // The invitee got their own Tenant from signing up, and nothing more.
        assert_eq!(
            count(&pool, "tenant_user_mappings").await,
            mappings_before + 1
        );
        let joined: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tenant_user_mappings WHERE tenant_id=$1")
                .bind(&tenant)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(joined, 1, "a revoked invitation admitted its invitee");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_expired_invitation_never_activates(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = tenant_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;

        let created: Value =
            decode(invite(&app, &session, &tenant, "invitee@example.test", "member").await).await;
        let invitation = created["invitation_id"].as_str().unwrap();
        sqlx::query(
            "UPDATE tenant_invitations SET expires_at=NOW()-INTERVAL '1 second' WHERE id=$1",
        )
        .bind(invitation)
        .execute(&pool)
        .await
        .unwrap();

        signup(&app, &communication, "invitee@example.test").await;

        let joined: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tenant_user_mappings WHERE tenant_id=$1")
                .bind(&tenant)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(joined, 1, "an expired invitation admitted its invitee");

        // Still pending in the row, but reported as expired, so the console can offer a resend.
        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/invitations"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed[0]["status"], "expired");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_foreign_tenant_is_not_disclosed(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = tenant_app(pool.clone(), communication.clone());
        let (outsider, _) = owner(&app, &communication, "outsider@example.test").await;
        let (_, tenant) = owner(&app, &communication, "owner@example.test").await;

        // Not-found, not forbidden: an outsider must not learn the Tenant exists.
        let response = invite(&app, &outsider, &tenant, "invitee@example.test", "member").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(count(&pool, "tenant_invitations").await, 0);

        let listed = authenticated(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/invitations"),
            &outsider,
            None,
        )
        .await;
        assert_eq!(listed.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_unauthenticated_caller_cannot_invite(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = tenant_app(pool.clone(), communication.clone());
        let (_, tenant) = owner(&app, &communication, "owner@example.test").await;

        let response = invite(
            &app,
            "not-a-session",
            &tenant,
            "invitee@example.test",
            "member",
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(count(&pool, "tenant_invitations").await, 0);
    }
}
