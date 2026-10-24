//! Scoped recipient invitations with current inviter authority and encrypted durable delivery.
use crate::{
    challenge_store::PgChallengeStore,
    notification_store::{enqueue, notification_context},
    organization_store::{
        OrganizationAccess, OrganizationPrincipal, authorize_org, member, org_audit, organization,
    },
};
use customer_identity_application::{
    administration::AdministrationError as Error,
    delivery::DeliveryPurpose,
    organization::{
        OrganizationActor, OrganizationInvitation, OrganizationInvitations, OrganizationMember,
    },
};
use customer_identity_domain::{customer::normalize_identifier, organization::OrganizationRole};
use identity_core_application::{
    ports::{
        envelope::SecretEnvelope,
        opaque_token::{OpaqueTokenProtector, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Invitation state never exposes verifier bytes in an HTTP projection.
#[derive(sqlx::FromRow)]
struct InvitationRow {
    /// Exact organization owner.
    organization_id: Uuid,
    /// Stored normalized recipient.
    recipient: String,
    /// Approved nonowner role.
    role: String,
    /// Optional administrative inviter.
    inviter_administrator_id: Option<Uuid>,
    /// Optional customer inviter.
    inviter_user_id: Option<Uuid>,
    /// Current opaque proof verifier.
    token_verifier: Vec<u8>,
    /// Optimistic resend revision.
    revision: i64,
    /// Exclusive expiry.
    expires_at_seconds: i64,
    /// Terminal consumption.
    consumed: bool,
}
/// Administrators may invite members; only owners may delegate an organization admin role.
fn invitation_role(actor: &OrganizationPrincipal, role: OrganizationRole) -> Result<(), Error> {
    if role == OrganizationRole::Owner {
        return Err(Error::Forbidden);
    }
    match actor {
        OrganizationPrincipal::Administrator(_) => Ok(()),
        OrganizationPrincipal::Customer(_, Some(OrganizationRole::Owner)) => Ok(()),
        OrganizationPrincipal::Customer(_, Some(OrganizationRole::Admin))
            if role == OrganizationRole::Member =>
        {
            Ok(())
        }
        _ => Err(Error::Forbidden),
    }
}
/// Safe persisted invitation read constrained by directory.
async fn invitation(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    id: IdentityId,
) -> Result<InvitationRow, Error> {
    sqlx::query_as("SELECT organization_id,recipient,role,inviter_administrator_id,inviter_user_id,token_verifier,revision,expires_at_seconds,consumed FROM customer_organization_invitations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)
}
/// Current inviter authority, independent of whether the original login session still exists.
async fn current_inviter(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    row: &InvitationRow,
) -> Result<(), Error> {
    let valid = if let Some(admin) = row.inviter_administrator_id {
        sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM customer_administrators a JOIN customer_administrator_grants g ON g.administrator_id=a.id WHERE a.id=$1 AND a.status='active' AND NOT a.must_rotate_credential AND (g.deployment_owner OR (g.identity_directory_id=$2 AND 'organizations.write'=ANY(g.permissions))))").bind(admin).bind(directory.as_uuid()).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?
    } else {
        sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM customer_organization_memberships m JOIN customer_users u ON (u.identity_directory_id,u.id)=(m.identity_directory_id,m.user_id) WHERE m.identity_directory_id=$1 AND m.organization_id=$2 AND m.user_id=$3 AND m.active AND u.status='active' AND (m.role='owner' OR (m.role='admin' AND $4='member')))").bind(directory.as_uuid()).bind(row.organization_id).bind(row.inviter_user_id).bind(&row.role).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?
    };
    if valid { Ok(()) } else { Err(Error::Forbidden) }
}
impl<E: SecretEnvelope> OrganizationInvitations for PgChallengeStore<E> {
    async fn invite_organization_member(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        org: IdentityId,
        recipient: String,
        role: OrganizationRole,
    ) -> Result<OrganizationInvitation, Error> {
        let recipient = normalize_identifier(&recipient).map_err(|_| Error::Invalid)?;
        if recipient.parse::<lettre::Address>().is_err() {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = authorize_org(
            &self.identities,
            &mut tx,
            actor,
            directory,
            Some(org),
            "organizations.write",
            OrganizationAccess::Members,
        )
        .await?;
        invitation_role(&actor, role)?;
        if !organization(&mut tx, directory, org).await?.enabled {
            return Err(Error::Conflict);
        }
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_organization_memberships m JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(m.identity_directory_id,m.user_id) WHERE m.identity_directory_id=$1 AND m.organization_id=$2 AND i.normalized_identifier=$3 AND m.active)").bind(directory.as_uuid()).bind(org.as_uuid()).bind(&recipient).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if exists {
            return Err(Error::Conflict);
        }
        let id = IdentityId::from_uuid(Uuid::new_v4());
        let expires = jiff::Timestamp::now().as_second() + 86400;
        let purpose = DeliveryPurpose::OrganizationInvitation;
        let context = notification_context(
            IdentityScope::Application {
                directory_id: directory,
            },
            id,
            purpose,
            id,
        );
        let protected = self
            .prepare_notification(context, purpose, recipient.clone())
            .await?;
        let (administrator, user) = match actor {
            OrganizationPrincipal::Administrator(actor) => {
                (Some(*actor.actor.id().as_uuid()), None)
            }
            OrganizationPrincipal::Customer(user, _) => (None, Some(user)),
        };
        sqlx::query("UPDATE customer_organization_invitations SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND organization_id=$2 AND recipient=$3 AND NOT consumed AND expires_at_seconds<=floor(extract(epoch FROM clock_timestamp()))::bigint").bind(directory.as_uuid()).bind(org.as_uuid()).bind(&recipient).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_organization_invitations(identity_directory_id,id,organization_id,recipient,role,token_verifier,inviter_administrator_id,inviter_user_id,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)").bind(directory.as_uuid()).bind(id.as_uuid()).bind(org.as_uuid()).bind(&recipient).bind(role.as_str()).bind(protected.verifier.expose_bytes().as_slice()).bind(administrator).bind(user).bind(expires).execute(&mut *tx).await.map_err(|error|if error.as_database_error().is_some_and(|e|e.is_unique_violation()){Error::Conflict}else{Error::Unavailable})?;
        enqueue(&mut tx, context, purpose, protected.payload, expires).await?;
        org_audit(&mut tx, &actor, directory, "organization.invited", id, 1).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(OrganizationInvitation {
            id,
            expires_at_seconds: expires,
            revision: 1,
        })
    }
    async fn resend_organization_invitation(
        &self,
        actor: OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        org: IdentityId,
        id: IdentityId,
        revision: u64,
    ) -> Result<OrganizationInvitation, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = authorize_org(
            &self.identities,
            &mut tx,
            actor,
            directory,
            Some(org),
            "organizations.write",
            OrganizationAccess::Members,
        )
        .await?;
        let row = invitation(&mut tx, directory, id).await?;
        if row.organization_id != *org.as_uuid() {
            return Err(Error::NotFound);
        }
        if row.consumed || row.revision as u64 != revision || revision >= i64::MAX as u64 {
            return Err(Error::Conflict);
        }
        invitation_role(
            &actor,
            OrganizationRole::parse(&row.role).ok_or(Error::Unavailable)?,
        )?;
        if !organization(&mut tx, directory, org).await?.enabled {
            return Err(Error::Conflict);
        }
        let purpose = DeliveryPurpose::OrganizationInvitation;
        let context = notification_context(
            IdentityScope::Application {
                directory_id: directory,
            },
            id,
            purpose,
            id,
        );
        let protected = self
            .prepare_notification(context, purpose, row.recipient)
            .await?;
        let expires = jiff::Timestamp::now().as_second() + 86400;
        let (administrator, user) = match actor {
            OrganizationPrincipal::Administrator(actor) => {
                (Some(*actor.actor.id().as_uuid()), None)
            }
            OrganizationPrincipal::Customer(user, _) => (None, Some(user)),
        };
        sqlx::query("UPDATE customer_organization_invitations SET token_verifier=$3,expires_at_seconds=$4,revision=revision+1,inviter_administrator_id=$5,inviter_user_id=$6 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).bind(protected.verifier.expose_bytes().as_slice()).bind(expires).bind(administrator).bind(user).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_notification_outbox SET encrypted_payload=$2,status='pending',attempts=0,available_at_seconds=$3,expires_at_seconds=$4,lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE id=$1 AND identity_directory_id=$5 AND purpose='organization_invitation'").bind(id.as_uuid()).bind(protected.payload).bind(jiff::Timestamp::now().as_second()).bind(expires).bind(directory.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        org_audit(
            &mut tx,
            &actor,
            directory,
            "organization.invitation_resent",
            id,
            revision + 1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(OrganizationInvitation {
            id,
            expires_at_seconds: expires,
            revision: revision + 1,
        })
    }
    async fn accept_organization_invitation(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        token: &SessionToken,
    ) -> Result<OrganizationMember, Error> {
        let (id, secret) = token
            .expose_secret()
            .split_once('.')
            .ok_or(Error::Unauthenticated)?;
        let id = IdentityId::from_uuid(Uuid::parse_str(id).map_err(|_| Error::Unauthenticated)?);
        let secret = SessionToken::new(secret.into()).map_err(|_| Error::Unauthenticated)?;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let scope = IdentityScope::Application {
            directory_id: directory,
        };
        let actor = self
            .identities
            .actor(&mut tx, scope, session, false)
            .await?;
        let row = invitation(&mut tx, directory, id).await.map_err(|error| {
            if error == Error::NotFound {
                Error::Unauthenticated
            } else {
                error
            }
        })?;
        if row.consumed || row.expires_at_seconds <= jiff::Timestamp::now().as_second() {
            return Err(Error::Unauthenticated);
        }
        let context = notification_context(scope, id, DeliveryPurpose::OrganizationInvitation, id);
        let bytes: [u8; 32] = row
            .token_verifier
            .as_slice()
            .try_into()
            .map_err(|_| Error::Unavailable)?;
        if !self
            .protector
            .verify(context.token, &secret, &TokenVerifier::from_bytes(bytes))
        {
            return Err(Error::Unauthenticated);
        }
        let recipient:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_identifiers WHERE identity_directory_id=$1 AND user_id=$2 AND normalized_identifier=$3 AND verified)").bind(directory.as_uuid()).bind(actor.owner).bind(&row.recipient).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if !recipient {
            return Err(Error::Forbidden);
        }
        let org = IdentityId::from_uuid(row.organization_id);
        if !organization(&mut tx, directory, org).await?.enabled {
            return Err(Error::Conflict);
        }
        current_inviter(&mut tx, directory, &row).await?;
        let changed=sqlx::query("INSERT INTO customer_organization_memberships(identity_directory_id,organization_id,user_id,role) VALUES($1,$2,$3,$4) ON CONFLICT(identity_directory_id,organization_id,user_id) DO UPDATE SET role=EXCLUDED.role,active=true,revision=customer_organization_memberships.revision+1 WHERE NOT customer_organization_memberships.active AND customer_organization_memberships.role<>'owner'").bind(directory.as_uuid()).bind(row.organization_id).bind(actor.owner).bind(&row.role).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
        if changed != 1 {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_organization_invitations SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_notification_outbox SET encrypted_payload=NULL,status='expired',lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE id=$1 AND status IN ('pending','leased')").bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let result = member(&mut tx, directory, org, IdentityId::from_uuid(actor.owner)).await?;
        org_audit(
            &mut tx,
            &OrganizationPrincipal::Customer(actor.owner, None),
            directory,
            "organization.invitation_accepted",
            id,
            row.revision as u64 + 1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
}
