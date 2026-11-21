//! Separate application-access and scope-entitlement gates shared by preview and issuance.
use identity_core_domain::identity::IdentityId;
use std::collections::HashSet;
/// A scope whose current role, resource and scope lifecycle have been checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeEntitlement {
    /// Stable scope identity; reusable names never identify a grant.
    pub id: IdentityId,
    /// Stable resource identity.
    pub resource: IdentityId,
    /// Exact current audience.
    pub audience: String,
    /// Resource-qualified scope value.
    pub name: String,
}
/// Resolved current authority, distinct from any previously issued grant ceiling.
pub struct EffectiveAuthority {
    /// Directory, customer and client are all currently eligible.
    pub eligible: bool,
    /// Direct or active group assignment exists independently of roles.
    pub assigned: bool,
    /// Deduplicated effective role identities.
    pub roles: Vec<IdentityId>,
    /// Current user entitlement, including scopes the client may not request.
    pub entitled: Vec<ScopeEntitlement>,
    /// Intersection of user entitlement and client allowance, gated by access.
    pub permitted: Vec<ScopeEntitlement>,
}
/// Rejected request cannot silently narrow or gain missing authority through consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityDenied;
impl EffectiveAuthority {
    /// Deduplicates current trusted snapshots and keeps assignment separate from entitlement.
    pub fn resolve(
        eligible: bool,
        assigned: bool,
        mut roles: Vec<IdentityId>,
        mut entitled: Vec<ScopeEntitlement>,
        allowed: &[IdentityId],
    ) -> Self {
        roles.sort_by_key(|id| *id.as_uuid());
        roles.dedup();
        entitled.sort_by_key(|s| *s.id.as_uuid());
        entitled.dedup_by_key(|s| s.id);
        if !eligible {
            roles.clear();
            entitled.clear();
        }
        let allowed: HashSet<_> = allowed.iter().copied().collect();
        let permitted = if eligible && assigned {
            entitled
                .iter()
                .filter(|s| allowed.contains(&s.id))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        Self {
            eligible,
            assigned,
            roles,
            entitled,
            permitted,
        }
    }
    /// All explicitly requested API scopes must pass; intrinsic OIDC checks are separate.
    pub fn authorize_requested(
        &self,
        requested: &[IdentityId],
    ) -> Result<Vec<ScopeEntitlement>, AuthorityDenied> {
        if !self.eligible
            || !self.assigned
            || requested.len() > 100
            || requested.iter().collect::<HashSet<_>>().len() != requested.len()
        {
            return Err(AuthorityDenied);
        }
        requested
            .iter()
            .map(|id| {
                self.permitted
                    .iter()
                    .find(|s| s.id == *id)
                    .cloned()
                    .ok_or(AuthorityDenied)
            })
            .collect()
    }
}
