//! Security-serialized permanent retirement with bounded safe dependency projections.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    lifecycle::*,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

async fn preview(
    tx: &mut Transaction<'_, Postgres>,
    actor: AdministratorContext,
    d: Uuid,
    id: Uuid,
    target: Target,
) -> Result<DeletionPreview, Error> {
    let (table, owns, permission) = match target {
        Target::Agent => ("customer_agents", "owns_client", "agents.write"),
        Target::Connector => (
            "customer_connector_registrations",
            "owns_resource",
            "connectors.write",
        ),
    };
    authorize_directory(tx, actor, d, permission).await?;
    let row: Option<(String, i64, bool, bool)> = sqlx::query_as(&format!(
        "SELECT name,revision,retired,{owns} FROM {table} WHERE identity_directory_id=$1 AND id=$2"
    ))
    .bind(d)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    let (name, revision, retired, owns_dependency) = row.ok_or(Error::NotFound)?;
    if owns_dependency {
        authorize_directory(
            tx,
            actor,
            d,
            match target {
                Target::Agent => "clients.write",
                Target::Connector => "resources.write",
            },
        )
        .await?;
    }
    let is_agent = matches!(target, Target::Agent);
    let (agents,connections,grants,pending,unconfirmed,unsupported):(i64,i64,i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM customer_provider_bindings WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connector_id=$2 END) AND enabled),(SELECT count(*) FROM customer_connections WHERE identity_directory_id=$1 AND NOT $3 AND connector_id=$2 AND status<>'disconnected'),(SELECT count(*) FROM customer_provider_authorizations g WHERE identity_directory_id=$1 AND NOT revoked AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2) END)),(SELECT count(*) FROM customer_connections WHERE identity_directory_id=$1 AND NOT $3 AND connector_id=$2 AND upstream_revocation='pending'),(SELECT count(*) FROM customer_connections WHERE identity_directory_id=$1 AND NOT $3 AND connector_id=$2 AND upstream_revocation='unconfirmed'),(SELECT count(*) FROM customer_connections WHERE identity_directory_id=$1 AND NOT $3 AND connector_id=$2 AND upstream_revocation='unsupported')").bind(d).bind(id).bind(is_agent).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    // Include dependency identities and mutable revisions, not just counts, to reject stale confirmation.
    let snapshot:String=sqlx::query_scalar("SELECT md5(concat($4::text, (SELECT string_agg(concat(client_id,connector_id,allowed_scopes,revision,enabled),',' ORDER BY client_id,connector_id) FROM customer_provider_bindings WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connector_id=$2 END)),(SELECT string_agg(concat(id,revision),',' ORDER BY id) FROM customer_connections WHERE identity_directory_id=$1 AND NOT $3 AND connector_id=$2),(SELECT string_agg(concat(id,revoked),',' ORDER BY id) FROM customer_provider_authorizations WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2) END)),(SELECT string_agg(concat(id,revision),',' ORDER BY id) FROM customer_clients WHERE identity_directory_id=$1 AND $3 AND id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2)),(SELECT string_agg(concat(id,revision),',' ORDER BY id) FROM customer_resource_servers WHERE identity_directory_id=$1 AND NOT $3 AND id IN (SELECT resource_server_id FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2))))").bind(d).bind(id).bind(is_agent).bind(revision).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(DeletionPreview {
        name,
        revision: revision as u64,
        snapshot,
        retired,
        owns_dependency,
        agents,
        connections,
        grants,
        cleanup_pending: pending,
        cleanup_unconfirmed: unconfirmed,
        cleanup_unsupported: unsupported,
    })
}
impl Lifecycle for PgIdentityStore {
    async fn disable_configuration(
        &self,
        actor: AdministratorContext,
        d: IdentityDirectoryId,
        id: IdentityId,
        target: Target,
        revision: u64,
    ) -> Result<(), Error> {
        let d = *d.as_uuid();
        let id = *id.as_uuid();
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let is_agent = matches!(target, Target::Agent);
        let (table, permission) = if is_agent {
            ("customer_agents", "agents.write")
        } else {
            ("customer_connector_registrations", "connectors.write")
        };
        authorize_directory(&mut tx, actor, d, permission).await?;
        let changed=sqlx::query(&format!("UPDATE {table} SET enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND revision=$3 AND NOT retired")).bind(d).bind(id).bind(i64::try_from(revision).map_err(|_|Error::Invalid)?).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
        if changed == 0 {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND id IN (SELECT oauth_grant_id FROM customer_provider_authorizations WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2) END) UNION SELECT f.oauth_grant_id FROM customer_provider_oauth_families f JOIN customer_provider_authorizations g ON (g.identity_directory_id,g.id)=(f.identity_directory_id,f.authorization_id) WHERE g.identity_directory_id=$1 AND (CASE WHEN $3 THEN g.client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE g.connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2) END))").bind(d).bind(id).bind(is_agent).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_provider_authorizations SET revoked=true,delivery_ciphertext=NULL WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2) END)").bind(d).bind(id).bind(is_agent).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_oauth_interactions SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connector_id=$2 END)").bind(d).bind(id).bind(is_agent).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            d,
            if is_agent {
                "agent.disabled"
            } else {
                "connector.disabled"
            },
            id,
            (revision + 1) as i64,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }

    async fn deletion_preview(
        &self,
        actor: AdministratorContext,
        d: IdentityDirectoryId,
        id: IdentityId,
        target: Target,
    ) -> Result<DeletionPreview, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let result = preview(&mut tx, actor, *d.as_uuid(), *id.as_uuid(), target).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn delete_configuration(
        &self,
        actor: AdministratorContext,
        d: IdentityDirectoryId,
        id: IdentityId,
        target: Target,
        revision: u64,
        snapshot: String,
    ) -> Result<DeletionPreview, Error> {
        let d = *d.as_uuid();
        let id = *id.as_uuid();
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        let before = preview(&mut tx, actor, d, id, target).await?;
        if before.retired {
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(before);
        }
        if before.revision != revision || before.snapshot != snapshot {
            return Err(Error::Conflict);
        }
        let is_agent = matches!(target, Target::Agent);
        for query in [
            "UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND id IN (SELECT oauth_grant_id FROM customer_provider_authorizations WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2) END) UNION SELECT f.oauth_grant_id FROM customer_provider_oauth_families f JOIN customer_provider_authorizations g ON (g.identity_directory_id,g.id)=(f.identity_directory_id,f.authorization_id) WHERE g.identity_directory_id=$1 AND (CASE WHEN $3 THEN g.client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE g.connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2) END))",
            "UPDATE customer_provider_authorizations SET revoked=true,delivery_ciphertext=NULL WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2) END)",
            "UPDATE customer_provider_bindings SET enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connector_id=$2 END)",
            "UPDATE customer_oauth_interactions SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND (CASE WHEN $3 THEN client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2) ELSE connector_id=$2 END)",
        ] {
            sqlx::query(query)
                .bind(d)
                .bind(id)
                .bind(is_agent)
                .execute(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        }
        if is_agent {
            if before.owns_dependency {
                for query in [
                    "UPDATE customer_clients SET retired=true,enabled=false,secret_verifier=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2)",
                    "UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND client_id IN (SELECT client_id FROM customer_agents WHERE identity_directory_id=$1 AND id=$2)",
                ] {
                    sqlx::query(query)
                        .bind(d)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|_| Error::Unavailable)?;
                }
            }
            sqlx::query("UPDATE customer_agents SET retired=true,enabled=false,revision=revision+1,mapping_revision=mapping_revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(d).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        } else {
            for query in [
                "INSERT INTO customer_connection_revocations(identity_directory_id,connection_id,user_id,generation,credential_ciphertext,purge_after) SELECT k.identity_directory_id,k.connection_id,k.user_id,k.generation,k.refresh_ciphertext,now()+interval '24 hours' FROM customer_connection_credentials k JOIN customer_connections c ON (c.identity_directory_id,c.id)=(k.identity_directory_id,k.connection_id) WHERE c.identity_directory_id=$1 AND c.connector_id=$2 ON CONFLICT DO NOTHING",
                "UPDATE customer_connections SET status='disconnected',upstream_revocation=CASE WHEN EXISTS(SELECT 1 FROM customer_connection_revocations r WHERE r.identity_directory_id=customer_connections.identity_directory_id AND r.connection_id=customer_connections.id) THEN 'pending' ELSE upstream_revocation END,revision=revision+1 WHERE identity_directory_id=$1 AND connector_id=$2",
                "DELETE FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id IN (SELECT id FROM customer_connections WHERE identity_directory_id=$1 AND connector_id=$2)",
                "UPDATE customer_connection_transactions SET consumed=true WHERE identity_directory_id=$1 AND connector_id=$2",
            ] {
                sqlx::query(query)
                    .bind(d)
                    .bind(id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| Error::Unavailable)?;
            }
            if before.owns_dependency {
                for query in [
                    "UPDATE customer_resource_scopes SET retired=true,enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND resource_server_id IN (SELECT resource_server_id FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2)",
                    "UPDATE customer_resource_servers SET retired=true,enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND id IN (SELECT resource_server_id FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2)",
                ] {
                    sqlx::query(query)
                        .bind(d)
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|_| Error::Unavailable)?;
                }
            }
            sqlx::query("UPDATE customer_connector_registrations SET retired=true,enabled=false,secret_ciphertext=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(d).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        directory_audit(
            &mut tx,
            actor,
            d,
            if is_agent {
                "agent.deleted"
            } else {
                "connector.deleted"
            },
            id,
            (revision + 1) as i64,
        )
        .await?;
        let result = preview(&mut tx, actor, d, id, target).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
}
