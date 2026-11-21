//! Resource-owned scope identity shared by administration and OAuth issuance.

use crate::domain::validate_scope_name;
use crate::error::KernelError;

pub const AUTHORIZATION_MODEL: &str = "resource_scopes_v1";
pub const INTRINSIC_OIDC_SCOPES: &[&str] = &["openid", "profile", "email"];

pub fn validate_resource_slug(slug: &str) -> Result<(), KernelError> {
    let bytes = slug.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || !bytes[0].is_ascii_lowercase()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    {
        return Err(KernelError::field_validation(
            "slug",
            "slug must be 1-63 lowercase letters, digits or hyphens, start with a letter and end with a letter or digit",
        ));
    }
    Ok(())
}

pub fn qualified_scope_name(slug: &str, local_name: &str) -> String {
    format!("{slug}:{local_name}")
}

pub fn parse_qualified_scope(value: &str) -> Result<(&str, &str), KernelError> {
    let (slug, local_name) = value.split_once(':').ok_or_else(|| {
        KernelError::field_validation("scope", "API scopes require a Resource Server slug")
    })?;
    validate_resource_slug(slug)?;
    validate_scope_name(local_name)?;
    Ok((slug, local_name))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct ResourceScopeSummary {
    pub id: String,
    pub resource_server_id: String,
    pub resource_server_slug: String,
    pub name: String,
    pub qualified_name: String,
    pub description: String,
    pub resource_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScopeBinding {
    pub scope_id: String,
    pub qualified_name: String,
    pub audience: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_slug_boundaries_and_invalid_names() {
        for slug in ["a", "billing", "billing-v2", &"a".repeat(63)] {
            assert!(validate_resource_slug(slug).is_ok());
        }
        for slug in [
            "",
            "Billing",
            "-api",
            "api-",
            "2api",
            "api:read",
            "api_name",
            &"a".repeat(64),
        ] {
            assert!(validate_resource_slug(slug).is_err(), "{slug}");
        }
    }

    #[test]
    fn qualification_preserves_ownership_colons_and_case() {
        let name = qualified_scope_name("billing", "invoices:Read");
        assert_eq!(
            parse_qualified_scope(&name).unwrap(),
            ("billing", "invoices:Read")
        );
        assert_ne!(name, qualified_scope_name("reports", "invoices:Read"));
        assert_ne!(name, qualified_scope_name("billing", "invoices:read"));
        for intrinsic in INTRINSIC_OIDC_SCOPES {
            assert!(parse_qualified_scope(intrinsic).is_err());
        }
        assert!(parse_qualified_scope("billing:").is_err());
        assert!(parse_qualified_scope("billing:read write").is_err());
        assert!(parse_qualified_scope(&qualified_scope_name("a", &"r".repeat(128))).is_ok());
    }

    #[sqlx::test(migrations = false)]
    async fn scope_upgrade_preserves_assignments_and_enforces_resource_boundaries(
        pool: sqlx::PgPool,
    ) {
        let migrator = sqlx::migrate!("./migrations");
        for migration in migrator
            .iter()
            .filter(|migration| migration.version < 20261021000001)
        {
            sqlx::raw_sql(&migration.sql).execute(&pool).await.unwrap();
        }
        sqlx::raw_sql(
            "INSERT INTO users(id,display_name,status) VALUES('usr_scope_owner','Owner','active');
             INSERT INTO realms(id,slug,name,issuer,security_config) VALUES
                ('rlm_scope_a','scope-a','A','https://example.test/a','{}'),
                ('rlm_scope_b','scope-b','B','https://example.test/b','{}');
             INSERT INTO realm_users(id,realm_id,display_name,status) VALUES('rusr_scope','rlm_scope_a','User','active');
             INSERT INTO realm_permissions(realm_id,code) VALUES('rlm_scope_a','invoices:read');
             INSERT INTO realm_roles(id,realm_id,code,name,created_by_user_id)
                VALUES('rrol_scope','rlm_scope_a','reader','Reader','usr_scope_owner');
             INSERT INTO realm_role_permission_mappings(id,realm_id,realm_role_id,permission_code)
                VALUES('rrpm_scope','rlm_scope_a','rrol_scope','invoices:read');
             INSERT INTO realm_user_role_mappings(id,realm_id,realm_user_id,realm_role_id,created_by_user_id)
                VALUES('rurm_scope','rlm_scope_a','rusr_scope','rrol_scope','usr_scope_owner');
             INSERT INTO resource_servers(id,realm_id,name,audience) VALUES
                ('res_scope_a','rlm_scope_a','A','https://example.test/api/a'),
                ('res_scope_b','rlm_scope_b','B','https://example.test/api/b');
             INSERT INTO scopes(id,realm_id,resource_server_id,name,description) VALUES
                ('scp_scope_a','rlm_scope_a','res_scope_a','read','Read'),
                ('scp_scope_b','rlm_scope_b','res_scope_b','read','Read');"
        ).execute(&pool).await.unwrap();
        sqlx::raw_sql(include_str!(
            "../../migrations/20261021000001_prepare_scope_entitlements.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!(
            "../../migrations/20261021000002_correct_scope_authority_serialization.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let original: (String, String) = sqlx::query_as("SELECT realm_user_id,realm_role_id FROM realm_user_role_mappings WHERE id='rurm_scope'")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(original, ("rusr_scope".into(), "rrol_scope".into()));
        let state: String = sqlx::query_scalar(
            "SELECT scope_authorization_model FROM realms WHERE id='rlm_scope_a'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state, "pending");
        sqlx::query("INSERT INTO realms(id,slug,name,issuer,security_config) VALUES('rlm_scope_new','scope-new','New','https://example.test/new','{}')")
            .execute(&pool).await.unwrap();
        let state: String = sqlx::query_scalar(
            "SELECT scope_authorization_model FROM realms WHERE id='rlm_scope_new'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state, "active");
        sqlx::query("INSERT INTO realm_role_scope_mappings(realm_id,realm_role_id,scope_id) VALUES('rlm_scope_a','rrol_scope','scp_scope_a')")
            .execute(&pool).await.unwrap();
        assert!(sqlx::query("INSERT INTO realm_role_scope_mappings(realm_id,realm_role_id,scope_id) VALUES('rlm_scope_a','rrol_scope','scp_scope_b')")
            .execute(&pool).await.is_err());
        assert!(
            sqlx::query("DELETE FROM scopes WHERE id='scp_scope_a'")
                .execute(&pool)
                .await
                .is_err()
        );
        sqlx::query("UPDATE resource_servers SET slug='billing' WHERE id='res_scope_a'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            sqlx::query("UPDATE resource_servers SET slug='reports' WHERE id='res_scope_a'")
                .execute(&pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("UPDATE scopes SET name='write' WHERE id='scp_scope_a'")
                .execute(&pool)
                .await
                .is_err()
        );
    }
}
