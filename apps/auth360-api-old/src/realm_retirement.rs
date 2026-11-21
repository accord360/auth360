//! Irreversible retirement of Realm assets, preserving historical references.
use crate::error::KernelError;

pub(crate) async fn retire(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm: &str,
    id: &str,
    client: bool,
) -> Result<(), KernelError> {
    sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
        .bind(realm)
        .execute(&mut **tx)
        .await?;
    let table = if client {
        "oauth_clients"
    } else {
        "realm_users"
    };
    let column = if client { "client_id" } else { "realm_user_id" };
    let found: Option<String> = sqlx::query_scalar(&format!(
        "SELECT id FROM {table} WHERE realm_id=$1 AND id=$2 AND deleted_at IS NULL FOR UPDATE"
    ))
    .bind(realm)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    if found.is_none() {
        return Err(KernelError::not_found(if client {
            "client"
        } else {
            "realm user"
        }));
    }
    let dependencies = if client {
        vec![
            (
                "client_user_mappings",
                "status='active'",
                "user access assignments",
            ),
            (
                "client_group_mappings",
                "status='active'",
                "group access assignments",
            ),
            ("client_scope_mappings", "true", "allowed scopes"),
        ]
    } else {
        vec![
            ("realm_group_user_mappings", "true", "group memberships"),
            (
                "realm_user_role_mappings",
                "revoked_at IS NULL",
                "role grants",
            ),
            (
                "client_user_mappings",
                "status='active'",
                "client access assignments",
            ),
        ]
    };
    let mut blockers = Vec::new();
    for (dependency, predicate, label) in dependencies {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {dependency} WHERE realm_id=$1 AND {column}=$2 AND {predicate}"
        ))
        .bind(realm)
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
        if count > 0 {
            blockers.push(format!("{count} {label}"));
        }
    }
    if !blockers.is_empty() {
        return Err(KernelError::conflict(format!(
            "Remove {} before deleting this asset",
            blockers.join(", ")
        )));
    }
    // Invalidate protocol state before marking the parent immutable.
    for statement in [
        format!(
            "UPDATE refresh_families SET status='revoked',revoked_at=NOW(),revocation_reason='administrative' WHERE realm_id=$1 AND {column}=$2 AND status='active'"
        ),
        format!(
            "UPDATE authorization_interactions SET stage='denied',consumed_at=COALESCE(consumed_at,NOW()),updated_at=NOW() WHERE realm_id=$1 AND {column}=$2 AND consumed_at IS NULL"
        ),
        format!(
            "UPDATE authorization_codes SET consumed_at=COALESCE(consumed_at,NOW()) WHERE realm_id=$1 AND {column}=$2"
        ),
        format!(
            "UPDATE consent_decisions SET revoked_at=COALESCE(revoked_at,NOW()) WHERE realm_id=$1 AND {column}=$2"
        ),
    ] {
        sqlx::query(&statement)
            .bind(realm)
            .bind(id)
            .execute(&mut **tx)
            .await?;
    }
    if client {
        sqlx::query("UPDATE realm_user_sessions SET revoked_at=NOW(),revocation_reason='administrative' WHERE realm_id=$1 AND revoked_at IS NULL AND id IN (SELECT realm_user_session_id FROM authorization_interactions WHERE realm_id=$1 AND client_id=$2 UNION SELECT realm_user_session_id FROM refresh_families WHERE realm_id=$1 AND client_id=$2)")
            .bind(realm).bind(id).execute(&mut **tx).await?;
        sqlx::query("UPDATE client_credentials SET status='disabled',revoked_at=COALESCE(revoked_at,NOW()) WHERE realm_id=$1 AND client_id=$2")
            .bind(realm).bind(id).execute(&mut **tx).await?;
        sqlx::query("UPDATE oauth_clients SET status='disabled',deleted_at=NOW(),config_revision=config_revision+1,updated_at=NOW() WHERE realm_id=$1 AND id=$2")
            .bind(realm).bind(id).execute(&mut **tx).await?;
    } else {
        for statement in [
            "UPDATE realm_user_identifiers SET disabled_at=COALESCE(disabled_at,NOW()),updated_at=NOW() WHERE realm_id=$1 AND realm_user_id=$2",
            "UPDATE realm_user_credentials SET status='revoked',revoked_at=COALESCE(revoked_at,NOW()),updated_at=NOW() WHERE realm_id=$1 AND realm_user_id=$2",
            "UPDATE realm_external_identities SET revoked_at=COALESCE(revoked_at,NOW()) WHERE realm_id=$1 AND realm_user_id=$2",
            "UPDATE realm_credential_recoveries SET consumed_at=COALESCE(consumed_at,NOW()) WHERE realm_id=$1 AND realm_user_id=$2",
            "UPDATE realm_users SET status='disabled',disabled_at=COALESCE(disabled_at,NOW()),deleted_at=NOW(),revision=revision+1,security_revision=security_revision+1,updated_at=NOW() WHERE realm_id=$1 AND id=$2",
        ] {
            sqlx::query(statement)
                .bind(realm)
                .bind(id)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[sqlx::test(migrations = "./migrations")]
    async fn retirement_serializes_with_new_client_configuration(pool: sqlx::PgPool) {
        sqlx::query("INSERT INTO realms(id,slug,name,issuer,security_config) VALUES('rlm_retirement','retirement','Retirement','https://example.test/retirement','{}')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO oauth_clients(id,realm_id,name,client_type,token_endpoint_auth_method,grant_types,application_type) VALUES('cli_retirement','rlm_retirement','Retirement','public','none',ARRAY['authorization_code'],'single_page_web')").execute(&pool).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        retire(&mut tx, "rlm_retirement", "cli_retirement", true)
            .await
            .unwrap();
        let other = pool.clone();
        let mut insertion = tokio::spawn(async move {
            sqlx::query("INSERT INTO client_redirect_uris(id,realm_id,client_id,redirect_uri) VALUES('rdu_race','rlm_retirement','cli_retirement','https://example.test/callback')")
                .execute(&other).await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut insertion)
                .await
                .is_err()
        );
        tx.commit().await.unwrap();
        assert!(insertion.await.unwrap().is_err());
        assert!(
            retire(
                &mut pool.begin().await.unwrap(),
                "rlm_retirement",
                "cli_retirement",
                true
            )
            .await
            .is_err()
        );
    }
}
