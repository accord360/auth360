//! Provider-defined OAuth permissions. These values never create local action scopes.
use std::collections::BTreeSet;

/// A bounded, case-sensitive set of exact upstream OAuth scope tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderScopes(BTreeSet<String>);

/// Malformed or excessive provider permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidProviderScopes;

impl ProviderScopes {
    /// Validates OAuth scope-token syntax without interpreting or renaming provider scopes.
    pub fn new(scopes: Vec<String>) -> Result<Self, InvalidProviderScopes> {
        if scopes.is_empty()
            || scopes.len() > 20
            || scopes.iter().any(|scope| {
                scope.is_empty()
                    || scope.len() > 256
                    || !scope.bytes().all(|b| {
                        b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b)
                    })
            })
        {
            return Err(InvalidProviderScopes);
        }
        Ok(Self(scopes.into_iter().collect()))
    }

    /// Returns exact provider strings in deterministic order for frozen consent.
    pub fn values(&self) -> Vec<String> {
        self.0.iter().cloned().collect()
    }

    /// Tests real permission containment, without aliases or case folding.
    pub fn is_subset_of(&self, ceiling: &Self) -> bool {
        self.0.is_subset(&ceiling.0)
    }

    /// Checks both required permissions and the actual token's entire permission ceiling.
    /// Truncating a token response's scope metadata is never a downscoping operation.
    pub fn permits_delivery(
        &self,
        application_allowance: &Self,
        customer_approval: &Self,
        actual_token_scopes: &Self,
    ) -> bool {
        self.is_subset_of(actual_token_scopes)
            && actual_token_scopes.is_subset_of(application_allowance)
            && actual_token_scopes.is_subset_of(customer_approval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scopes(values: &[&str]) -> ProviderScopes {
        ProviderScopes::new(values.iter().map(|s| (*s).to_owned()).collect()).unwrap()
    }

    #[test]
    fn provider_permissions_are_exact_and_never_action_aliases() {
        let read = scopes(&["https://www.googleapis.com/auth/gmail.readonly"]);
        assert_eq!(
            read.values(),
            vec!["https://www.googleapis.com/auth/gmail.readonly"]
        );
        assert!(!read.is_subset_of(&scopes(&["gmail:read"])));
        assert!(!scopes(&["Read"]).is_subset_of(&scopes(&["read"])));
        for bad in ["", "read write", "read\nwrite", "read\"", "read\\", "réad"] {
            assert!(ProviderScopes::new(vec![bad.into()]).is_err());
        }
    }

    #[test]
    fn broader_upstream_token_requires_real_approval_not_metadata_filtering() {
        let read = scopes(&["read"]);
        let both = scopes(&["read", "send"]);
        assert!(read.permits_delivery(&read, &read, &read));
        assert!(!read.permits_delivery(&both, &read, &both));
        assert!(!read.permits_delivery(&read, &both, &both));
        assert!(!both.permits_delivery(&both, &both, &read));
        assert!(both.permits_delivery(&both, &both, &both));
    }
}
