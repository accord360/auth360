//! Current organization membership checks shared by all online protocol paths.
use customer_identity_application::protocol::ProtocolError as Error;
use identity_core_domain::identity::IdentityDirectoryId;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Resolves current eligible membership without granting any client or OAuth scope authority.
pub(crate) async fn membership(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    organization: Uuid,
    user: Uuid,
) -> Result<(i64, i64), Error> {
    sqlx::query_as("SELECT m.revision,o.revision FROM customer_organization_memberships m JOIN customer_organizations o ON (o.identity_directory_id,o.id)=(m.identity_directory_id,m.organization_id) WHERE m.identity_directory_id=$1 AND m.organization_id=$2 AND m.user_id=$3 AND m.active AND o.enabled").bind(directory.as_uuid()).bind(organization).bind(user).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidGrant)
}
/// Rechecks the immutable organization ceiling and current client requirement.
pub(crate) async fn validate_grant(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    grant: Uuid,
) -> Result<Option<Uuid>, Error> {
    let (organization,user,member_revision,org_revision,required):(Option<Uuid>,Option<Uuid>,Option<i64>,Option<i64>,bool)=sqlx::query_as("SELECT g.organization_id,g.user_id,g.membership_revision,g.organization_revision,c.require_organization FROM customer_oauth_grants g JOIN customer_clients c ON (c.identity_directory_id,c.id)=(g.identity_directory_id,g.client_id) WHERE g.identity_directory_id=$1 AND g.id=$2").bind(directory.as_uuid()).bind(grant).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidGrant)?;
    match (organization, user, member_revision, org_revision) {
        (Some(org), Some(user), Some(member), Some(revision)) => {
            if membership(tx, directory, org, user).await? != (member, revision) {
                return Err(Error::InvalidGrant);
            }
            Ok(Some(org))
        }
        (None, _, None, None) if !required => Ok(None),
        _ => Err(Error::InvalidGrant),
    }
}
