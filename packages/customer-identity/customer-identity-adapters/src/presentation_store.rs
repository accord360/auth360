//! Transactionally current, minimal UI read models.
use crate::identity_store::PgIdentityStore;
use customer_identity_application::{
    administration::AdministrationError as Error,
    presentation::{
        AdministratorView, AuthenticationOptions, CustomerSecurity, PresentationReader,
    },
};
use identity_core_application::session::token::SessionToken;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use uuid::Uuid;
impl PresentationReader for PgIdentityStore {
    async fn administrator_view(&self, token: &SessionToken) -> Result<AdministratorView, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self
            .actor(&mut tx, IdentityScope::Management, token, true)
            .await?;
        let rows: Vec<(Option<Uuid>, bool, Vec<String>)> = if actor.must_rotate {
            vec![]
        } else {
            sqlx::query_as("SELECT identity_directory_id,deployment_owner,permissions FROM customer_administrator_grants WHERE administrator_id=$1 ORDER BY id LIMIT 1000").bind(actor.owner).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?
        };
        let owner = rows.iter().any(|r| r.1);
        let grants = rows
            .into_iter()
            .filter_map(|(id, _, permissions)| {
                id.map(|id| (IdentityDirectoryId::from_uuid(id), permissions))
            })
            .collect();
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(AdministratorView {
            must_rotate: actor.must_rotate,
            owner,
            grants,
        })
    }
    async fn customer_security(
        &self,
        directory: IdentityDirectoryId,
        token: &SessionToken,
    ) -> Result<CustomerSecurity, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let actor = self
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: directory,
                },
                token,
                false,
            )
            .await?;
        let has_password:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2)").bind(directory.as_uuid()).bind(actor.owner).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (passkeys,codes):(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active'),(SELECT count(*) FROM customer_passkey_recovery_codes c JOIN customer_passkey_recovery_kits k ON (k.identity_directory_id,k.id,k.user_id)=(c.identity_directory_id,c.kit_id,c.user_id) WHERE c.identity_directory_id=$1 AND c.user_id=$2 AND k.status='active' AND NOT c.consumed)").bind(directory.as_uuid()).bind(actor.owner).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(CustomerSecurity {
            passkey_count: passkeys as u32,
            remaining_recovery_codes: codes as u32,
            has_password,
            recent_authentication_required: actor.created
                < jiff::Timestamp::now().as_second() - 300,
        })
    }
    async fn authentication_options(
        &self,
        directory: IdentityDirectoryId,
    ) -> Result<AuthenticationOptions, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let (name, signup_policy, allow_organization_creation, passkeys_allowed,passkey_required,passwords_allowed): (String, String, bool,bool,bool,bool) = sqlx::query_as(
            "SELECT name,signup_policy,allow_organization_creation,passkeys_allowed,passkey_required,passwords_allowed FROM identity_directories WHERE id=$1 AND status='active'",
        )
        .bind(directory.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotFound)?;
        let providers:Vec<(Uuid,String,String)>=sqlx::query_as("SELECT id,name,kind FROM customer_identity_providers WHERE identity_directory_id=$1 AND enabled AND NOT retired AND encrypted_secret IS NOT NULL ORDER BY name,id LIMIT 100").bind(directory.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(AuthenticationOptions {
            passwords_allowed: passwords_allowed && !passkey_required,
            passkeys_allowed,
            passkey_required,
            name,
            signup_policy,
            allow_organization_creation,
            providers: providers
                .into_iter()
                .map(|(id, name, kind)| (IdentityId::from_uuid(id), name, kind))
                .collect(),
        })
    }
}

impl customer_identity_application::presentation::OrganizationPresentation for PgIdentityStore {
    async fn own_organization_role(
        &self,
        directory: IdentityDirectoryId,
        organization: IdentityId,
        token: &SessionToken,
    ) -> Result<String, Error> {
        use crate::organization_store::{OrganizationAccess, OrganizationPrincipal, authorize_org};
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let principal = authorize_org(
            self,
            &mut tx,
            customer_identity_application::organization::OrganizationActor::Customer(token),
            directory,
            Some(organization),
            "organizations.read",
            OrganizationAccess::Read,
        )
        .await?;
        let role = match principal {
            OrganizationPrincipal::Customer(_, Some(role)) => match role {
                customer_identity_domain::organization::OrganizationRole::Owner => "owner",
                customer_identity_domain::organization::OrganizationRole::Admin => "admin",
                customer_identity_domain::organization::OrganizationRole::Member => "member",
            },
            _ => return Err(Error::Forbidden),
        };
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(role.into())
    }
    async fn organization_invitations(
        &self,
        actor: customer_identity_application::organization::OrganizationActor<'_>,
        directory: IdentityDirectoryId,
        organization: IdentityId,
        after: Option<IdentityId>,
        limit: u16,
    ) -> Result<Vec<customer_identity_application::presentation::InvitationView>, Error> {
        use crate::organization_store::{OrganizationAccess, authorize_org};
        if limit == 0 || limit > 100 {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_org(
            self,
            &mut tx,
            actor,
            directory,
            Some(organization),
            "organizations.write",
            OrganizationAccess::Members,
        )
        .await?;
        let rows:Vec<(Uuid,String,String,i64,i64,bool)>=sqlx::query_as("SELECT id,recipient,role,revision,expires_at_seconds,consumed FROM customer_organization_invitations WHERE identity_directory_id=$1 AND organization_id=$2 AND ($3::uuid IS NULL OR id>$3) ORDER BY id LIMIT $4").bind(directory.as_uuid()).bind(organization.as_uuid()).bind(after.map(|id|*id.as_uuid())).bind(i64::from(limit)).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(
                |(id, recipient, role, revision, expires_at_seconds, consumed)| {
                    customer_identity_application::presentation::InvitationView {
                        id: IdentityId::from_uuid(id),
                        recipient,
                        role,
                        revision: revision as u64,
                        expires_at_seconds,
                        consumed,
                    }
                },
            )
            .collect())
    }
}
