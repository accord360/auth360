use super::{
    protocol,
    providers::{Context, provider},
};
use crate::{
    AppState,
    auth_mechanics::{
        AuthPlane,
        verifier::{DigestPurpose, generate_handle, keyed_digest},
    },
    contracts::secrets::SecretInput,
    domain::new_id,
    error::KernelError,
    plane_audit::{self, AuditActor, AuditEvent, AuditPlane, AuditTarget},
    secret_custody::{SecretContext, SecretStore},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    pub provider_id: String,
    pub browser_binding: SecretInput,
    pub intent: String,
    pub session_handle: Option<SecretInput>,
    pub interaction: Option<SecretInput>,
    pub tenant_name: Option<String>,
}
#[derive(Serialize, utoipa::ToSchema)]
pub(super) struct Started {
    pub authorization_url: String,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Complete {
    pub state: SecretInput,
    pub browser_binding: SecretInput,
    pub code: SecretInput,
    pub session_handle: Option<SecretInput>,
}
#[derive(Serialize, utoipa::ToSchema)]
pub(super) struct Completed {
    pub session_handle: String,
    pub session_expires_at: DateTime<Utc>,
    pub interaction: Option<String>,
}
#[derive(sqlx::FromRow)]
struct Pending {
    id: String,
    provider_id: String,
    provider_revision: i64,
    intent: String,
    user_id: Option<String>,
    session_id: Option<String>,
    interaction_id: Option<String>,
    tenant_name: Option<String>,
}
impl Context {
    pub fn users(&self) -> &'static str {
        if self.realm_id.is_some() {
            "realm_users"
        } else {
            "users"
        }
    }
    pub fn sessions(&self) -> &'static str {
        if self.realm_id.is_some() {
            "realm_user_sessions"
        } else {
            "user_sessions"
        }
    }
    pub fn user_column(&self) -> &'static str {
        if self.realm_id.is_some() {
            "realm_user_id"
        } else {
            "user_id"
        }
    }
    pub fn auth_plane(&self) -> AuthPlane {
        if self.realm_id.is_some() {
            AuthPlane::Application
        } else {
            AuthPlane::Management
        }
    }
    pub fn key<'s>(&self, s: &'s AppState) -> Result<&'s crate::config::SecretKey, KernelError> {
        (if self.realm_id.is_some() {
            s.security().realm_session_key.as_ref()
        } else {
            s.security().account_session_key.as_ref()
        })
        .ok_or_else(|| KernelError::unavailable_capability("authentication"))
    }
    pub fn digest(
        &self,
        s: &AppState,
        purpose: DigestPurpose,
        value: &str,
    ) -> Result<Vec<u8>, KernelError> {
        let input = format!(
            "{}\0{value}",
            self.realm_id.as_deref().unwrap_or("management")
        );
        keyed_digest(self.key(s)?, self.auth_plane(), purpose, input.as_bytes())
    }
    fn callback(&self, s: &AppState) -> Result<String, KernelError> {
        let mut url = s
            .security()
            .public_ui_origin
            .clone()
            .ok_or_else(|| KernelError::unavailable_capability("public_ui_origin"))?;
        if let Some(realm) = &self.realm_id {
            url.set_path(&format!("/auth/federation/realm/{realm}/callback"));
        } else {
            url.set_path("/auth/federation/management/callback");
        }
        Ok(url.into())
    }
    pub async fn lock(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), KernelError> {
        if let Some(realm) = &self.realm_id {
            let active: Option<String> = sqlx::query_scalar(
                "SELECT id FROM realms WHERE id=$1 AND status='active' FOR NO KEY UPDATE",
            )
            .bind(realm)
            .fetch_optional(&mut **tx)
            .await?;
            if active.is_none() {
                return Err(KernelError::invalid_credentials());
            }
        }
        Ok(())
    }
}
#[derive(sqlx::FromRow)]
pub(super) struct Session {
    pub id: String,
    pub user_id: String,
    pub authenticated_at: DateTime<Utc>,
}
pub(super) async fn session(
    s: &AppState,
    p: &Context,
    tx: &mut Transaction<'_, Postgres>,
    handle: &str,
    recent: bool,
) -> Result<Session, KernelError> {
    if handle.len() > 512 {
        return Err(KernelError::invalid_credentials());
    }
    let verifier = keyed_digest(
        p.key(s)?,
        p.auth_plane(),
        DigestPurpose::Session,
        handle.as_bytes(),
    )?;
    let row:Option<Session>=sqlx::query_as(&format!("SELECT s.id,s.{} AS user_id,s.authenticated_at FROM {} s JOIN {} u ON u.id=s.{} WHERE ({}) AND s.handle_verifier=$2 AND s.revoked_at IS NULL AND s.expires_at>$3 AND s.security_revision=u.security_revision AND u.status='active' AND {}_session_method_live(s.id,$3) AND s.authentication_method<>'bootstrap' FOR UPDATE OF u,s",p.user_column(),p.sessions(),p.users(),p.user_column(),p.scope("s",1),p.prefix()))
        .bind(&p.realm_id).bind(verifier).bind(s.now()).fetch_optional(&mut **tx).await?;
    let row = row.ok_or_else(KernelError::invalid_credentials)?;
    if recent && row.authenticated_at < s.now() - chrono::Duration::minutes(10) {
        return Err(KernelError::Unauthorized(
            "Recent authentication required".into(),
        ));
    }
    Ok(row)
}
pub(super) async fn start(
    s: &AppState,
    mut p: Context,
    input: Start,
) -> Result<Started, KernelError> {
    if !["login", "link", "signup"].contains(&input.intent.as_str())
        || input.browser_binding.0.len() < 32
        || input.browser_binding.0.len() > 512
        || input.provider_id.len() > 128
        || input
            .tenant_name
            .as_ref()
            .is_some_and(|v| v.trim().is_empty() || v.len() > 120)
        || (p.realm_id.is_some() && input.tenant_name.is_some())
    {
        return Err(KernelError::validation("Invalid authentication request"));
    }
    p.provider_id = input.provider_id;
    let config = provider(&mut *s.db().acquire().await?, &p, false).await?;
    if !config.enabled {
        return Err(KernelError::invalid_credentials());
    }
    let state = generate_handle(&mut |b| s.fill_random(b), "ofs")?;
    let nonce = URL_SAFE_NO_PAD.encode(p.digest(s, DigestPurpose::FederationNonce, &state)?);
    let verifier = URL_SAFE_NO_PAD.encode(p.digest(s, DigestPurpose::FederationPkce, &state)?);
    let url = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        protocol::authorization_url(
            &config.issuer,
            &config.client_id,
            &p.callback(s)?,
            &state,
            &nonce,
            &verifier,
            s.federation_http.clone(),
        ),
    )
    .await
    .map_err(|_| KernelError::unavailable_capability("identity_provider"))??;
    let mut tx = s.db().begin().await?;
    p.lock(&mut tx).await?;
    let current = provider(&mut tx, &p, true).await?;
    if !current.enabled || current.revision != config.revision {
        return Err(KernelError::invalid_credentials());
    }
    let active:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM {}_authentication_transactions t WHERE ({}) AND provider_id=$2 AND expires_at>$3 AND consumed_at IS NULL",p.prefix(),p.scope("t",1)))
        .bind(&p.realm_id).bind(&p.provider_id).bind(s.now()).fetch_one(&mut *tx).await?;
    if active >= 1000 {
        return Err(KernelError::unavailable_capability(
            "authentication_capacity",
        ));
    }
    let owner = if input.intent == "link" {
        Some(
            session(
                s,
                &p,
                &mut tx,
                &input
                    .session_handle
                    .ok_or_else(KernelError::invalid_credentials)?
                    .0,
                true,
            )
            .await?,
        )
    } else {
        None
    };
    if input.intent == "signup" && !config.allow_signup {
        return Err(KernelError::forbidden());
    }
    let interaction_id = if let Some(handle) = input.interaction {
        let realm = p
            .realm_id
            .as_deref()
            .ok_or_else(KernelError::invalid_credentials)?;
        Some(crate::oauth::federation_interaction(&mut tx, s, realm, &handle.0).await?)
    } else {
        None
    };
    let id = new_id("atx");
    let query = if p.realm_id.is_some() {
        "INSERT INTO realm_authentication_transactions(id,realm_id,provider_id,provider_revision,state_verifier,browser_verifier,intent,realm_user_id,session_id,interaction_id,tenant_name,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)"
    } else {
        "INSERT INTO management_authentication_transactions(id,provider_id,provider_revision,state_verifier,browser_verifier,intent,user_id,session_id,interaction_id,tenant_name,expires_at) SELECT $1,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12 WHERE $2::text IS NULL"
    };
    sqlx::query(query)
        .bind(&id)
        .bind(&p.realm_id)
        .bind(&p.provider_id)
        .bind(config.revision)
        .bind(p.digest(s, DigestPurpose::FederationState, &state)?)
        .bind(p.digest(
            s,
            DigestPurpose::FederationBrowser,
            &input.browser_binding.0,
        )?)
        .bind(input.intent)
        .bind(owner.as_ref().map(|v| &v.user_id))
        .bind(owner.as_ref().map(|v| &v.id))
        .bind(interaction_id)
        .bind(input.tenant_name)
        .bind(s.now() + chrono::Duration::minutes(5))
        .execute(&mut *tx)
        .await?;
    audit_transaction(&mut tx, &p, &id, "authentication.started").await?;
    tx.commit().await?;
    Ok(Started {
        authorization_url: url,
    })
}
async fn client_secret(s: &AppState, p: &Context) -> Result<Option<String>, KernelError> {
    let mut tx = s.db().begin().await?;
    let row:Option<(String,i64)>=sqlx::query_as(&format!("SELECT r.id,r.active_version FROM {}_login_providers p JOIN encrypted_secret_records r ON r.id=p.secret_id WHERE ({}) AND p.id=$2 AND p.enabled AND r.plane=$3 AND r.realm_id IS NOT DISTINCT FROM $1 AND r.purpose='provider_client_secret' AND r.status='active'",p.prefix(),p.scope("p",1)))
        .bind(&p.realm_id).bind(&p.provider_id).bind(p.plane()).fetch_optional(&mut *tx).await?;
    let secret_id: Option<String> = sqlx::query_scalar(&format!(
        "SELECT secret_id FROM {}_login_providers p WHERE ({}) AND id=$2",
        p.prefix(),
        p.scope("p", 1)
    ))
    .bind(&p.realm_id)
    .bind(&p.provider_id)
    .fetch_one(&mut *tx)
    .await?;
    let Some((id, version)) = row else {
        return if secret_id.is_some() {
            Err(KernelError::unavailable_capability("provider_credential"))
        } else {
            Ok(None)
        };
    };
    let context = SecretContext {
        plane: p.plane().into(),
        realm_id: p.realm_id.clone(),
        purpose: "provider_client_secret".into(),
        record_id: id,
        version,
    };
    let envelope = crate::secret_custody::envelope(&mut tx, &context).await?;
    let store = s
        .custody
        .as_ref()
        .ok_or_else(|| KernelError::unavailable_capability("secret_custody"))?;
    let value = store.open(&context, &envelope).await?;
    let secret =
        String::from_utf8(value.to_vec()).map_err(|_| KernelError::invalid_credentials())?;
    tx.commit().await?;
    Ok(Some(secret))
}
pub(super) async fn complete(
    s: &AppState,
    mut p: Context,
    input: Complete,
) -> Result<Completed, KernelError> {
    if input.state.0.len() > 512 || input.browser_binding.0.len() > 512 || input.code.0.len() > 8192
    {
        return Err(KernelError::invalid_credentials());
    }
    // Consume once before network I/O. A failed exchange requires a fresh start, never a replay.
    let mut consume = s.db().begin().await?;
    let pending:Option<Pending>=sqlx::query_as(&format!("UPDATE {}_authentication_transactions t SET consumed_at=$4 WHERE ({}) AND state_verifier=$2 AND browser_verifier=$3 AND consumed_at IS NULL AND expires_at>$4 RETURNING id,provider_id,provider_revision,intent,{} AS user_id,session_id,interaction_id,tenant_name",p.prefix(),p.scope("t",1),p.user_column()))
        .bind(&p.realm_id).bind(p.digest(s,DigestPurpose::FederationState,&input.state.0)?)
        .bind(p.digest(s,DigestPurpose::FederationBrowser,&input.browser_binding.0)?).bind(s.now()).fetch_optional(&mut *consume).await?;
    let pending = pending.ok_or_else(KernelError::invalid_credentials)?;
    audit_transaction(
        &mut consume,
        &p,
        &pending.id,
        "authentication.exchange_started",
    )
    .await?;
    consume.commit().await?;
    p.provider_id = pending.provider_id.clone();
    let config = provider(&mut *s.db().acquire().await?, &p, false).await?;
    if !config.enabled || config.revision != pending.provider_revision {
        return Err(KernelError::invalid_credentials());
    }
    let identity = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        protocol::exchange(
            protocol::Exchange {
                issuer: &config.issuer,
                client_id: &config.client_id,
                secret: client_secret(s, &p).await?,
                callback: &p.callback(s)?,
                code: input.code.0,
                nonce: URL_SAFE_NO_PAD.encode(p.digest(
                    s,
                    DigestPurpose::FederationNonce,
                    &input.state.0,
                )?),
                verifier: URL_SAFE_NO_PAD.encode(p.digest(
                    s,
                    DigestPurpose::FederationPkce,
                    &input.state.0,
                )?),
                now: s.now(),
            },
            s.federation_http.clone(),
        ),
    )
    .await
    .map_err(|_| KernelError::unavailable_capability("identity_provider"))??;
    let mut tx = s.db().begin().await?;
    p.lock(&mut tx).await?;
    let config = provider(&mut tx, &p, true).await?;
    if !config.enabled || config.revision != pending.provider_revision {
        return Err(KernelError::invalid_credentials());
    }
    let linked:Option<(String,String,Option<DateTime<Utc>>)>=sqlx::query_as(&format!("SELECT e.id,e.{},e.revoked_at FROM {}_external_identities e WHERE ({}) AND provider_id=$2 AND issuer=$3 AND subject=$4 FOR UPDATE",p.user_column(),p.prefix(),p.scope("e",1)))
        .bind(&p.realm_id).bind(&p.provider_id).bind(&config.issuer).bind(&identity.subject).fetch_optional(&mut *tx).await?;
    let user = if pending.intent == "link" {
        let own = session(
            s,
            &p,
            &mut tx,
            &input
                .session_handle
                .as_ref()
                .ok_or_else(KernelError::invalid_credentials)?
                .0,
            true,
        )
        .await?;
        if pending.user_id.as_deref() != Some(&own.user_id)
            || pending.session_id.as_deref() != Some(&own.id)
        {
            return Err(KernelError::invalid_credentials());
        }
        if linked.as_ref().is_some_and(|(_, u, _)| u != &own.user_id) {
            return Err(KernelError::conflict("External identity is already linked"));
        }
        own.user_id
    } else if let Some((_, user, revoked)) = &linked {
        if revoked.is_some() {
            return Err(KernelError::invalid_credentials());
        }
        user.clone()
    } else {
        if !config.allow_signup || (p.realm_id.is_none() && pending.intent != "signup") {
            return Err(KernelError::Unauthorized(
                "Sign in to an existing account to link this provider".into(),
            ));
        }
        let email = identity.verified_email.as_deref().ok_or_else(|| {
            KernelError::Unauthorized(
                "A verified email is required; sign in and link an existing account".into(),
            )
        })?;
        create_user(s, &p, &mut tx, email, pending.tenant_name.as_deref()).await?
    };
    let active:Option<i64>=sqlx::query_scalar(&format!("SELECT u.security_revision FROM {} u WHERE ({}) AND u.id=$2 AND u.status='active' FOR UPDATE",p.users(),p.scope("u",1)))
        .bind(&p.realm_id).bind(&user).fetch_optional(&mut *tx).await?;
    let revision = active.ok_or_else(KernelError::invalid_credentials)?;
    let link = if let Some((id, _, _)) = linked {
        if pending.intent == "link" {
            sqlx::query(&format!(
                "UPDATE {}_external_identities SET revoked_at=NULL WHERE id=$1",
                p.prefix()
            ))
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        }
        id
    } else {
        let id = new_id("ext");
        let query = if p.realm_id.is_some() {
            "INSERT INTO realm_external_identities(id,realm_id,realm_user_id,provider_id,issuer,subject) VALUES($1,$2,$3,$4,$5,$6)"
        } else {
            "INSERT INTO management_external_identities(id,user_id,provider_id,issuer,subject) SELECT $1,$3,$4,$5,$6 WHERE $2::text IS NULL"
        };
        sqlx::query(query)
            .bind(&id)
            .bind(&p.realm_id)
            .bind(&user)
            .bind(&p.provider_id)
            .bind(&config.issuer)
            .bind(&identity.subject)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                KernelError::from_write(e, "External identity changed; restart linking")
            })?;
        id
    };
    let (handle, session_id, expires) = if let Some(realm) = &p.realm_id {
        crate::realm_authentication::create_session(s, &mut tx, realm, &user, revision).await?
    } else {
        crate::management_identity::create_session(s, &mut tx, &user, "password", None).await?
    };
    sqlx::query(&format!("UPDATE {} SET authentication_method='oidc',external_identity_id=$2,amr=ARRAY['oidc'] WHERE id=$1",p.sessions()))
        .bind(&session_id).bind(link).execute(&mut *tx).await?;
    let interaction = if let Some(id) = &pending.interaction_id {
        Some(
            crate::oauth::complete_federation_interaction(
                &mut tx,
                s,
                p.realm_id
                    .as_deref()
                    .ok_or_else(KernelError::invalid_credentials)?,
                id,
                &user,
                &session_id,
            )
            .await?,
        )
    } else {
        None
    };
    let actor = if let Some(realm) = &p.realm_id {
        AuditActor::realm_session(&user, Some(&session_id), realm)
    } else {
        AuditActor::management_session(&user, Some(&session_id), None)
    };
    let mut target = AuditTarget::new("authentication_transaction", &pending.id);
    if let Some(realm) = &p.realm_id {
        target = target.in_realm(realm);
    }
    plane_audit::append(
        &mut tx,
        actor,
        AuditEvent::new(
            if pending.intent == "link" {
                "identity.linked"
            } else {
                "federation.authenticated"
            },
            target,
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(Completed {
        session_handle: handle,
        session_expires_at: expires,
        interaction,
    })
}
async fn create_user(
    s: &AppState,
    p: &Context,
    tx: &mut Transaction<'_, Postgres>,
    email: &str,
    tenant_name: Option<&str>,
) -> Result<String, KernelError> {
    let normalized = crate::auth_mechanics::identifier::NormalizedIdentifier::parse_email(email)?;
    let identifiers = if p.realm_id.is_some() {
        "realm_user_identifiers"
    } else {
        "user_identifiers"
    };
    let exists:bool=sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM {identifiers} i WHERE ({}) AND kind='email' AND normalized_value=$2 AND disabled_at IS NULL)",p.scope("i",1)))
        .bind(&p.realm_id).bind(normalized.normalized()).fetch_one(&mut **tx).await?;
    if exists {
        return Err(KernelError::Unauthorized(
            "Sign in to your existing account and link this provider".into(),
        ));
    }
    if p.realm_id.is_none()
        && s.security().deployment_mode == crate::config::DeploymentMode::Standalone
    {
        return Err(KernelError::forbidden());
    }
    let user = new_id(if p.realm_id.is_some() { "rusr" } else { "usr" });
    let display = email.chars().take(200).collect::<String>();
    let query = if p.realm_id.is_some() {
        "INSERT INTO realm_users(id,realm_id,display_name,status) VALUES($1,$2,$3,'active')"
    } else {
        "INSERT INTO users(id,display_name,status) SELECT $1,$3,'active' WHERE $2::text IS NULL"
    };
    sqlx::query(query)
        .bind(&user)
        .bind(&p.realm_id)
        .bind(&display)
        .execute(&mut **tx)
        .await?;
    let query = if p.realm_id.is_some() {
        "INSERT INTO realm_user_identifiers(id,realm_id,realm_user_id,kind,value,normalized_value,is_primary,verified_at) VALUES($1,$2,$3,'email',$4,$5,TRUE,NOW())"
    } else {
        "INSERT INTO user_identifiers(id,user_id,kind,value,normalized_value,is_primary,verified_at) SELECT $1,$3,'email',$4,$5,TRUE,NOW() WHERE $2::text IS NULL"
    };
    sqlx::query(query)
        .bind(new_id(if p.realm_id.is_some() { "ruid" } else { "uid" }))
        .bind(&p.realm_id)
        .bind(&user)
        .bind(normalized.display())
        .bind(normalized.normalized())
        .execute(&mut **tx)
        .await
        .map_err(|e| KernelError::from_write(e, "Account already exists; use verified linking"))?;
    if p.realm_id.is_none() {
        if let Some(name) = tenant_name {
            crate::management_identity::create_federated_tenant(tx, &user, &display, name).await?;
        } else {
            let eligible:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tenant_invitations WHERE normalized_email=$1 AND status='pending' AND expires_at>NOW())")
                .bind(normalized.normalized()).fetch_one(&mut **tx).await?;
            if !eligible {
                return Err(KernelError::validation(
                    "Choose a Tenant name or use an eligible invitation",
                ));
            }
        }
        crate::tenant_onboarding::activate_verified_invitations(
            tx,
            &user,
            &display,
            normalized.normalized(),
        )
        .await?;
    }
    Ok(user)
}

async fn audit_transaction(
    tx: &mut Transaction<'_, Postgres>,
    p: &Context,
    id: &str,
    action: &str,
) -> Result<(), KernelError> {
    let (plane, target) = if let Some(realm) = &p.realm_id {
        (
            AuditPlane::Application,
            AuditTarget::new("authentication_transaction", id).in_realm(realm),
        )
    } else {
        (
            AuditPlane::Management,
            AuditTarget::new("authentication_transaction", id),
        )
    };
    plane_audit::append(
        tx,
        AuditActor::Anonymous(plane),
        AuditEvent::new(action, target),
    )
    .await
}
