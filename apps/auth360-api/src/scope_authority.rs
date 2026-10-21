//! One exact resource-owned vocabulary for Client grants and User entitlements.

use crate::{
    contracts::scopes::{INTRINSIC_OIDC_SCOPES, ScopeBinding, parse_qualified_scope},
    error::KernelError,
};

pub(crate) async fn lock_realm(
    db: &mut sqlx::PgConnection,
    realm: &str,
) -> Result<bool, KernelError> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT scope_authorization_model='active' AND status='active' FROM realms WHERE id=$1 FOR NO KEY UPDATE",
    ).bind(realm).fetch_optional(db).await?.unwrap_or(false))
}

pub(crate) async fn client_scopes(
    db: &mut sqlx::PgConnection,
    realm: &str,
    client: &str,
    requested: &[String],
    allow_oidc: bool,
) -> Result<Option<Vec<ScopeBinding>>, KernelError> {
    let mut seen = std::collections::BTreeSet::new();
    for scope in requested {
        if !seen.insert(scope)
            || !(allow_oidc && INTRINSIC_OIDC_SCOPES.contains(&scope.as_str()))
                && parse_qualified_scope(scope).is_err()
        {
            return Ok(None);
        }
    }
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT s.id,r.slug || ':' || s.name AS qualified_name,r.audience
         FROM client_scope_mappings m
         JOIN oauth_clients c ON c.realm_id=m.realm_id AND c.id=m.client_id
         JOIN scopes s ON s.realm_id=m.realm_id AND s.id=m.scope_id
         JOIN resource_servers r ON r.realm_id=s.realm_id AND r.id=s.resource_server_id
         WHERE m.realm_id=$1 AND m.client_id=$2 AND c.status='active'
           AND r.status='active' AND r.slug IS NOT NULL AND (r.slug || ':' || s.name)=ANY($3)
         ORDER BY qualified_name,s.id",
    )
    .bind(realm)
    .bind(client)
    .bind(requested)
    .fetch_all(db)
    .await?;
    let api_count = requested
        .iter()
        .filter(|s| !(allow_oidc && INTRINSIC_OIDC_SCOPES.contains(&s.as_str())))
        .count();
    if rows.len() != api_count {
        return Ok(None);
    }
    Ok(Some(
        rows.into_iter()
            .map(|(scope_id, qualified_name, audience)| ScopeBinding {
                scope_id,
                qualified_name,
                audience,
            })
            .collect(),
    ))
}

pub(crate) async fn delegated_scopes(
    db: &mut sqlx::PgConnection,
    realm: &str,
    client: &str,
    user: &str,
    requested: &[String],
    original: &[ScopeBinding],
) -> Result<bool, KernelError> {
    if !lock_realm(db, realm).await? {
        return Ok(false);
    }
    let Some(current) = client_scopes(db, realm, client, requested, true).await? else {
        return Ok(false);
    };
    if current.iter().any(|binding| !original.contains(binding)) {
        return Ok(false);
    }
    let access = crate::client_access::resolve(db, realm, client, user).await?;
    if !access.has_access {
        return Ok(false);
    }
    let authority = crate::realm_roles::resolve(db, realm, user).await?;
    Ok(current.iter().all(|binding| {
        authority
            .scopes
            .iter()
            .any(|scope| scope.id == binding.scope_id)
    }))
}
