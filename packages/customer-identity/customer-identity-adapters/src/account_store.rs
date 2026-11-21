//! Atomic own-account/profile/password/session operations over separated identity planes.
use crate::identity_store::{PgIdentityStore, SessionRow, audit, directory};
use customer_identity_application::{
    account::{AccountOperations, AccountProfile, OwnPassword, OwnSession},
    administration::AdministrationError as Error,
};
use identity_core_application::{
    authentication::input::PasswordHash, session::token::SessionToken,
};
use identity_core_domain::{
    identity::{IdentityId, IdentityRef, IdentityScope},
    session::SessionId,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Current actor validation, performed under the mutation gate for protected writes.
impl PgIdentityStore {
    /// Initial-credential sessions may enter only explicit password/recovery workflows.
    pub(crate) async fn actor(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: IdentityScope,
        token: &SessionToken,
        allow_rotation: bool,
    ) -> Result<SessionRow, Error> {
        let actor = self
            .session_row(tx, scope, token)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Unauthenticated)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        if actor.revoked
            || !actor.eligible
            || actor.issued_revision != actor.current_revision
            || now < actor.created
            || now >= actor.expires
        {
            return Err(Error::Unauthenticated);
        }
        if actor.must_rotate && !allow_rotation {
            return Err(Error::Forbidden);
        }
        Ok(actor)
    }
}
/// Safe projection query; account IDs come only from an authenticated session.
async fn profile(
    tx: &mut Transaction<'_, Postgres>,
    scope: IdentityScope,
    id: Uuid,
) -> Result<AccountProfile, Error> {
    let query = match scope {
        IdentityScope::Management => {
            "SELECT display_name,normalized_identifier,revision FROM customer_administrators WHERE $1::uuid IS NULL AND id=$2"
        }
        IdentityScope::Application { .. } => {
            "SELECT u.display_name,i.normalized_identifier,u.revision FROM customer_users u JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) WHERE u.identity_directory_id=$1 AND u.id=$2"
        }
    };
    let (display_name, identifier, revision): (String, String, i64) = sqlx::query_as(query)
        .bind(directory(scope))
        .bind(id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    Ok(AccountProfile {
        identity: IdentityRef::new(IdentityId::from_uuid(id), scope),
        display_name,
        identifier,
        revision: revision as u64,
    })
}
/// Every security decision and corresponding write share a serialization boundary.
impl AccountOperations for PgIdentityStore {
    /// Projects only the currently authenticated own account.
    async fn profile(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
    ) -> Result<AccountProfile, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self.actor(&mut tx, scope, token, false).await?;
        let result = profile(&mut tx, scope, actor.owner).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    /// Rejects stale profile revisions and appends one same-plane audit event.
    async fn update_profile(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        revision: u64,
        name: String,
    ) -> Result<AccountProfile, Error> {
        if name.trim().is_empty()
            || name.chars().count() > 200
            || revision == 0
            || revision > i64::MAX as u64
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self.actor(&mut tx, scope, token, false).await?;
        let query = match scope {
            IdentityScope::Management => {
                "UPDATE customer_administrators SET display_name=$3,revision=revision+1 WHERE $1::uuid IS NULL AND id=$2 AND revision=$4"
            }
            IdentityScope::Application { .. } => {
                "UPDATE customer_users SET display_name=$3,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND revision=$4"
            }
        };
        let count = sqlx::query(query)
            .bind(directory(scope))
            .bind(actor.owner)
            .bind(name)
            .bind(revision as i64)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?
            .rows_affected();
        if count != 1 {
            return Err(Error::Conflict);
        }
        audit(
            &mut tx,
            scope,
            actor.owner,
            "profile.updated",
            actor.owner,
            revision as i64 + 1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        let result = profile(&mut tx, scope, actor.owner).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    /// Retrieves PHC only for the password use case, never for a public response.
    async fn own_password(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
    ) -> Result<OwnPassword, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self.actor(&mut tx, scope, token, true).await?;
        let query = match scope {
            IdentityScope::Management => {
                "SELECT password_hash,revision FROM customer_administrator_credentials WHERE $1::uuid IS NULL AND administrator_id=$2"
            }
            IdentityScope::Application { .. } => {
                "SELECT password_hash,revision FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2"
            }
        };
        let (hash, revision): (String, i64) = sqlx::query_as(query)
            .bind(directory(scope))
            .bind(actor.owner)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(OwnPassword {
            identity: IdentityRef::new(IdentityId::from_uuid(actor.owner), scope),
            hash: PasswordHash::new(hash).map_err(|_| Error::Unavailable)?,
            revision: revision as u64,
        })
    }
    /// Original credential and actor state must still be current after expensive hashing.
    async fn replace_password(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        revision: u64,
        hash: &PasswordHash,
    ) -> Result<(), Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self.actor(&mut tx, scope, token, true).await?;
        let query = match scope {
            IdentityScope::Management => {
                "UPDATE customer_administrator_credentials SET password_hash=$3,revision=revision+1 WHERE $1::uuid IS NULL AND administrator_id=$2 AND revision=$4"
            }
            IdentityScope::Application { .. } => {
                "UPDATE customer_user_credentials SET password_hash=$3,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND revision=$4 AND EXISTS(SELECT 1 FROM identity_directories d WHERE d.id=$1 AND d.passwords_allowed AND NOT d.passkey_required)"
            }
        };
        if sqlx::query(query)
            .bind(directory(scope))
            .bind(actor.owner)
            .bind(hash.expose_secret())
            .bind(revision as i64)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?
            .rows_affected()
            != 1
        {
            return Err(Error::Conflict);
        }
        let query = match scope {
            IdentityScope::Management => {
                "UPDATE customer_administrators SET must_rotate_credential=false,security_revision=security_revision+1,revision=revision+1 WHERE $1::uuid IS NULL AND id=$2"
            }
            IdentityScope::Application { .. } => {
                "UPDATE customer_users SET security_revision=security_revision+1,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2"
            }
        };
        sqlx::query(query)
            .bind(directory(scope))
            .bind(actor.owner)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        audit(
            &mut tx,
            scope,
            actor.owner,
            "password.changed",
            actor.owner,
            revision as i64 + 1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
    /// Keyset pagination never returns another identity's session selector or metadata.
    async fn sessions(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        after: Option<SessionId>,
        limit: u16,
    ) -> Result<Vec<OwnSession>, Error> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self.actor(&mut tx, scope, token, false).await?;
        let query = match scope {
            IdentityScope::Management => {
                "SELECT id,issued_at_seconds,expires_at_seconds,revoked,revision FROM customer_administrator_sessions WHERE $1::uuid IS NULL AND administrator_id=$2 AND ($3::uuid IS NULL OR id>$3) ORDER BY id LIMIT $4"
            }
            IdentityScope::Application { .. } => {
                "SELECT id,issued_at_seconds,expires_at_seconds,revoked,revision FROM customer_user_sessions WHERE identity_directory_id=$1 AND user_id=$2 AND ($3::uuid IS NULL OR id>$3) ORDER BY id LIMIT $4"
            }
        };
        let rows: Vec<(Uuid, i64, i64, bool, i64)> = sqlx::query_as(query)
            .bind(directory(scope))
            .bind(actor.owner)
            .bind(after.map(|v| *v.as_uuid()))
            .bind(limit as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(
                |(id, issued_at, expires_at, revoked, revision)| OwnSession {
                    id: SessionId::from_uuid(id),
                    issued_at,
                    expires_at,
                    revoked,
                    revision: revision as u64,
                },
            )
            .collect())
    }
    /// Revokes an owned target or the acting session for logout; mutation and audit are atomic.
    async fn revoke(
        &self,
        scope: IdentityScope,
        token: &SessionToken,
        target: Option<SessionId>,
        revision: Option<u64>,
    ) -> Result<identity_core_application::ports::session::RevocationOutcome, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self.actor(&mut tx, scope, token, false).await?;
        let target = target.map(|v| *v.as_uuid()).unwrap_or(actor.id);
        let query = match scope {
            IdentityScope::Management => {
                "SELECT revoked,revision FROM customer_administrator_sessions WHERE $1::uuid IS NULL AND administrator_id=$2 AND id=$3"
            }
            IdentityScope::Application { .. } => {
                "SELECT revoked,revision FROM customer_user_sessions WHERE identity_directory_id=$1 AND user_id=$2 AND id=$3"
            }
        };
        let (revoked, current): (bool, i64) = sqlx::query_as(query)
            .bind(directory(scope))
            .bind(actor.owner)
            .bind(target)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::NotFound)?;
        if revision.is_some_and(|r| r != current as u64) {
            return Err(Error::Conflict);
        }
        if !revoked {
            let query = match scope {
                IdentityScope::Management => {
                    "UPDATE customer_administrator_sessions SET revoked=true,revision=revision+1 WHERE $1::uuid IS NULL AND id=$2"
                }
                IdentityScope::Application { .. } => {
                    "UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2"
                }
            };
            sqlx::query(query)
                .bind(directory(scope))
                .bind(target)
                .execute(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
            audit(
                &mut tx,
                scope,
                actor.owner,
                "session.revoked",
                target,
                current + 1,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(if revoked {
            identity_core_application::ports::session::RevocationOutcome::AlreadyRevoked
        } else {
            identity_core_application::ports::session::RevocationOutcome::Revoked
        })
    }
}

/// Shared-core revocation uses the same atomic account operation, not a second policy.
impl identity_core_application::ports::session::SessionRevoker for PgIdentityStore {
    /// Rechecks current actor lifetime and ownership under the security mutation gate.
    async fn revoke(
        &self,
        request: identity_core_application::ports::session::RevokeSession<'_>,
    ) -> Result<
        identity_core_application::ports::session::RevocationOutcome,
        identity_core_application::ports::session::RevokeError,
    > {
        use identity_core_application::ports::session::RevokeError;
        AccountOperations::revoke(
            self,
            request.scope,
            request.actor_token,
            Some(request.target),
            None,
        )
        .await
        .map_err(|error| match error {
            Error::NotFound => RevokeError::TargetUnavailable,
            Error::Unavailable => RevokeError::Unavailable,
            _ => RevokeError::InvalidActor,
        })
    }
}
