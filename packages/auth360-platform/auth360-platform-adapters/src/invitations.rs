//! Verifier-backed workspace invitations with atomic membership and mail outbox.
use crate::deployments::{Error, authorize};
use auth360_platform_domain::{Action, Role};
use identity_core_adapters::{envelope::LocalSecretEnvelope, opaque_token::HmacTokenProtector};
use identity_core_application::{
    ports::{
        envelope::{EnvelopeContext, SecretEnvelope},
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Independent invitation crypto uses the platform's purpose-separated keys.
pub struct Invitations {
    pool: PgPool,
    protector: HmacTokenProtector,
    envelope: LocalSecretEnvelope,
    origin: String,
}
/// Safe preview returned only to the intended currently verified recipient.
#[derive(Serialize, utoipa::ToSchema)]
pub struct Preview {
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub role: String,
}
/// Secret-bearing mail payload; intentionally has no Debug implementation.
#[derive(Serialize, Deserialize)]
pub(crate) struct Mail {
    pub recipient: String,
    pub subject: String,
    pub body: String,
}
pub(crate) fn context(workspace: Uuid, id: Uuid) -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Management,
            subject: IdentityId::from_uuid(workspace),
            purpose: TokenPurpose::Invitation,
        },
        record: IdentityId::from_uuid(id),
    }
}
async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    workspace: Uuid,
    actor: Uuid,
    id: Uuid,
    action: &str,
) -> Result<(), Error> {
    sqlx::query("INSERT INTO platform_audit(id,workspace_id,actor_id,action,resource_id) VALUES($1,$2,$3,$4,$5)").bind(Uuid::new_v4()).bind(workspace).bind(actor).bind(action).bind(id).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
impl Invitations {
    /// Fixed callback origin is trusted deployment configuration, never request input.
    pub fn new(
        pool: PgPool,
        verifier_key: &[u8; 32],
        encryption_key: &[u8; 32],
        origin: String,
    ) -> Result<Self, Error> {
        let parsed = url::Url::parse(&origin).map_err(|_| Error::Invalid)?;
        if parsed.origin().ascii_serialization() != origin
            || !(parsed.scheme() == "https"
                || (parsed.scheme() == "http"
                    && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1"))))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            pool,
            protector: HmacTokenProtector::new(verifier_key),
            envelope: LocalSecretEnvelope::new(encryption_key).map_err(|_| Error::Unavailable)?,
            origin,
        })
    }
    /// Rotation-compatible invitation delivery envelopes, first key writes.
    pub fn with_keys(
        pool: PgPool,
        verifier_key: &[u8; 32],
        keys: &[[u8; 32]],
        origin: String,
    ) -> Result<Self, Error> {
        let mut value = Self::new(
            pool,
            verifier_key,
            keys.first().ok_or(Error::Invalid)?,
            origin,
        )?;
        value.envelope = LocalSecretEnvelope::with_keys(keys).map_err(|_| Error::Invalid)?;
        Ok(value)
    }
    /// Create an invitation and encrypted durable delivery in one transaction.
    pub async fn create(
        &self,
        workspace: Uuid,
        actor: Uuid,
        email: &str,
        requested: Role,
        revision: i64,
    ) -> Result<Uuid, Error> {
        let email = email.trim().to_lowercase();
        if email.is_empty()
            || email.len() > 320
            || !email.contains('@')
            || email.contains(['\r', '\n'])
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        let role = authorize(&mut tx, workspace, actor, Action::ReadStatus).await?;
        if !role.permits_membership_change(None, Some(requested)) {
            return Err(Error::Forbidden);
        }
        let (name, kind, current): (String, String, i64) =
            sqlx::query_as("SELECT name,kind,revision FROM platform_workspaces WHERE id=$1")
                .bind(workspace)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        if kind != "team" || current != revision {
            return Err(Error::Conflict);
        }
        let pending:i64=sqlx::query_scalar("SELECT count(*) FROM platform_invitations WHERE workspace_id=$1 AND consumed_by IS NULL AND revoked_at IS NULL AND expires_at>now()").bind(workspace).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if pending >= 100 {
            return Err(Error::Quota);
        }
        let duplicate:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM platform_invitations WHERE workspace_id=$1 AND recipient_email=$2 AND consumed_by IS NULL AND revoked_at IS NULL AND expires_at>now())").bind(workspace).bind(&email).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if duplicate {
            return Err(Error::Conflict);
        }
        let id = Uuid::new_v4();
        let secret = self.protector.generate().map_err(|_| Error::Unavailable)?;
        let verifier = self.protector.derive(context(workspace, id).token, &secret);
        sqlx::query("INSERT INTO platform_invitations(id,workspace_id,recipient_email,role,created_by,token_verifier) VALUES($1,$2,$3,$4,$5,$6)").bind(id).bind(workspace).bind(&email).bind(requested.as_str()).bind(actor).bind(verifier.expose_bytes().as_slice()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let outbox = Uuid::new_v4();
        let payload = Mail {
            recipient: email,
            subject: "Auth360 workspace invitation".into(),
            body: format!(
                "You have been invited to {name} with the {} role. Sign in with this verified email address, then explicitly accept. Workspace access does not grant product administrator access.\n\n{}/invitations/accept?token={id}.{}\n\nThis invitation expires in seven days.",
                requested.as_str(),
                self.origin,
                secret.expose_secret()
            ),
        };
        let encrypted = self
            .envelope
            .seal(
                context(workspace, outbox),
                &serde_json::to_vec(&payload).map_err(|_| Error::Unavailable)?,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        sqlx::query("INSERT INTO platform_notification_outbox(id,workspace_id,invitation_id,protected_payload) VALUES($1,$2,$3,$4)").bind(outbox).bind(workspace).bind(id).bind(encrypted).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query(
            "UPDATE platform_workspaces SET revision=revision+1,updated_at=now() WHERE id=$1",
        )
        .bind(workspace)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        audit(&mut tx, workspace, actor, id, "invitation.created").await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(id)
    }
    async fn evidence(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        token: &str,
        email: &str,
    ) -> Result<(Uuid, Uuid, String, Role, Uuid), Error> {
        let (selector, secret) = token.split_once('.').ok_or(Error::Forbidden)?;
        let id = Uuid::parse_str(selector).map_err(|_| Error::Forbidden)?;
        let secret = SessionToken::new(secret.into()).map_err(|_| Error::Forbidden)?;
        // Lookup the workspace first, then lock workspace before invitation like
        // every membership/invitation writer; never invert the lock order.
        let workspace: Option<Uuid> =
            sqlx::query_scalar("SELECT workspace_id FROM platform_invitations WHERE id=$1")
                .bind(id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let workspace = workspace.ok_or(Error::Forbidden)?;
        let name: String =
            sqlx::query_scalar("SELECT name FROM platform_workspaces WHERE id=$1 FOR UPDATE")
                .bind(workspace)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        type Row = (String, String, Uuid, Vec<u8>);
        let row:Option<Row>=sqlx::query_as("SELECT recipient_email,role,created_by,token_verifier FROM platform_invitations WHERE workspace_id=$1 AND id=$2 AND expires_at>now() AND consumed_by IS NULL AND revoked_at IS NULL FOR UPDATE").bind(workspace).bind(id).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        let (recipient, role, creator, verifier) = row.ok_or(Error::Forbidden)?;
        if recipient != email.trim().to_lowercase()
            || !self.protector.verify(
                context(workspace, id).token,
                &secret,
                &TokenVerifier::from_bytes(verifier.try_into().map_err(|_| Error::Unavailable)?),
            )
        {
            return Err(Error::Forbidden);
        }
        let role = Role::parse(&role).ok_or(Error::Unavailable)?;
        let current = authorize(tx, workspace, creator, Action::ReadStatus).await?;
        if !current.permits_membership_change(None, Some(role)) {
            return Err(Error::Forbidden);
        }
        Ok((id, workspace, name, role, creator))
    }
    /// Preview requires current verified email evidence from the trusted issuer.
    pub async fn preview(&self, token: &str, email: &str) -> Result<Preview, Error> {
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        let (_, workspace, name, role, _) = self.evidence(&mut tx, token, email).await?;
        Ok(Preview {
            workspace_id: workspace,
            workspace_name: name,
            role: role.as_str().into(),
        })
    }
    /// Explicit one-use acceptance never merges principals by email.
    pub async fn accept(&self, token: &str, email: &str, actor: Uuid) -> Result<Uuid, Error> {
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        let (id, workspace, _, role, _) = self.evidence(&mut tx, token, email).await?;
        let enabled: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM platform_principals WHERE id=$1 AND enabled)",
        )
        .bind(actor)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        if !enabled {
            return Err(Error::Forbidden);
        }
        let existing:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM platform_memberships WHERE workspace_id=$1 AND principal_id=$2)").bind(workspace).bind(actor).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if existing {
            return Err(Error::Conflict);
        }
        sqlx::query(
            "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,$3)",
        )
        .bind(workspace)
        .bind(actor)
        .bind(role.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        sqlx::query(
            "UPDATE platform_invitations SET consumed_by=$3 WHERE workspace_id=$1 AND id=$2",
        )
        .bind(workspace)
        .bind(id)
        .bind(actor)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        sqlx::query(
            "UPDATE platform_workspaces SET revision=revision+1,updated_at=now() WHERE id=$1",
        )
        .bind(workspace)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        audit(&mut tx, workspace, actor, id, "invitation.accepted").await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(workspace)
    }
    /// Cancel a pending invitation under the caller's current delegation ceiling.
    pub async fn revoke(
        &self,
        workspace: Uuid,
        actor: Uuid,
        id: Uuid,
        revision: i64,
    ) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        let role = authorize(&mut tx, workspace, actor, Action::ReadStatus).await?;
        let current: i64 =
            sqlx::query_scalar("SELECT revision FROM platform_workspaces WHERE id=$1")
                .bind(workspace)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let target:Option<String>=sqlx::query_scalar("SELECT role FROM platform_invitations WHERE workspace_id=$1 AND id=$2 AND consumed_by IS NULL AND revoked_at IS NULL").bind(workspace).bind(id).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let target = target
            .as_deref()
            .and_then(Role::parse)
            .ok_or(Error::Forbidden)?;
        if !role.permits_membership_change(Some(target), None) {
            return Err(Error::Forbidden);
        }
        if current != revision {
            return Err(Error::Conflict);
        }
        sqlx::query(
            "UPDATE platform_invitations SET revoked_at=now() WHERE workspace_id=$1 AND id=$2",
        )
        .bind(workspace)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        sqlx::query(
            "UPDATE platform_workspaces SET revision=revision+1,updated_at=now() WHERE id=$1",
        )
        .bind(workspace)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        audit(&mut tx, workspace, actor, id, "invitation.revoked").await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
