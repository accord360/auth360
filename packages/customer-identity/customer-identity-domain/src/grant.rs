//! Immutable grant ceilings prevent later permissions or reused names expanding a grant.
use crate::authority::{AuthorityDenied, EffectiveAuthority, ScopeEntitlement};
use identity_core_domain::identity::IdentityId;
use std::collections::HashSet;
/// Stable approved identities and their exact issuance-time resource metadata.
#[derive(Clone, Debug)]
pub struct GrantCeiling {
    /// Approved API scopes; stable IDs and audiences must still match current authority.
    pub scopes: Vec<ScopeEntitlement>,
    /// Approved intrinsic OIDC scopes, distinct from product permissions.
    pub oidc_scopes: Vec<String>,
}
impl GrantCeiling {
    /// Rechecks current access and restricts an optional explicitly narrowed refresh request.
    /// Changed audiences or scope identities invalidate the request instead of being substituted.
    pub fn reauthorize(
        &self,
        current: &EffectiveAuthority,
        requested: Option<&[IdentityId]>,
        oidc: Option<&[String]>,
    ) -> Result<Self, AuthorityDenied> {
        let original: Vec<_> = self.scopes.iter().map(|s| s.id).collect();
        let ids = requested.unwrap_or(&original);
        let scopes = current.authorize_requested(ids)?;
        for scope in &scopes {
            if !self.scopes.iter().any(|old| old == scope) {
                return Err(AuthorityDenied);
            }
        }
        let oidc = oidc.unwrap_or(&self.oidc_scopes);
        if oidc.len() > 3
            || oidc.iter().collect::<HashSet<_>>().len() != oidc.len()
            || oidc.iter().any(|s| !self.oidc_scopes.contains(s))
        {
            return Err(AuthorityDenied);
        }
        Ok(Self {
            scopes,
            oidc_scopes: oidc.to_vec(),
        })
    }
}

/// Tests security changes that must never expand a refresh grant.
#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    /// Stable fixture identity.
    fn id(n: u128) -> IdentityId {
        IdentityId::from_uuid(Uuid::from_u128(n))
    }
    /// Approved permission metadata.
    fn scope(n: u128) -> ScopeEntitlement {
        ScopeEntitlement {
            id: id(n),
            resource: id(20),
            audience: "https://api.example.test".into(),
            name: format!("api:scope{n}"),
        }
    }
    /// New permissions, reused names, audience changes and removed access fail closed.
    #[test]
    fn ceiling_checks_identity_metadata_and_access() {
        let ceiling = GrantCeiling {
            scopes: vec![scope(1)],
            oidc_scopes: vec!["openid".into()],
        };
        let current = EffectiveAuthority::resolve(
            true,
            true,
            vec![],
            vec![scope(1), scope(2)],
            &[id(1), id(2)],
        );
        assert_eq!(
            ceiling.reauthorize(&current, None, None).unwrap().scopes,
            vec![scope(1)]
        );
        assert!(ceiling.reauthorize(&current, Some(&[id(2)]), None).is_err());
        assert!(
            ceiling
                .reauthorize(&current, None, Some(&["email".into()]))
                .is_err()
        );
        assert!(
            ceiling
                .reauthorize(&current, Some(&[]), Some(&[]))
                .unwrap()
                .scopes
                .is_empty()
        );
        let mut changed = scope(1);
        changed.audience = "https://changed.example.test".into();
        let changed = EffectiveAuthority::resolve(true, true, vec![], vec![changed], &[id(1)]);
        assert!(ceiling.reauthorize(&changed, None, None).is_err());
        let mut reused = scope(2);
        reused.name = scope(1).name;
        let reused = EffectiveAuthority::resolve(true, true, vec![], vec![reused], &[id(2)]);
        assert!(ceiling.reauthorize(&reused, None, None).is_err());
        let unassigned = EffectiveAuthority::resolve(true, false, vec![], vec![scope(1)], &[id(1)]);
        assert!(ceiling.reauthorize(&unassigned, Some(&[]), None).is_err());
    }
}
