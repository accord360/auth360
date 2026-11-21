//! Deployment-local passkey ceremony binding and expiry invariants.

use crate::identity::IdentityRef;
use jiff::Timestamp;
use uuid::Uuid;

/// Registration and assertion purposes cannot be substituted for one another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyPurpose {
    /// First credential for a verified pending identity.
    Signup,
    /// First credential or backup for an existing owner.
    Enrollment,
    /// A full authentication assertion.
    Authentication,
    /// A fresh assertion authorizing one bound credential-management action.
    Management,
    /// Replacement registration under restricted recovery authority.
    Recovery,
}

/// Trusted context captured at begin and compared again at atomic commit.
/// None of these identifiers are bearer authority; callers resolve them server-side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CeremonyBinding {
    /// Installation identity; prevents reuse in another deployment.
    pub deployment: Uuid,
    /// Consumer namespace; distinct products retain distinct credential ownership.
    pub product: Uuid,
    /// Directory/plane-local owner, including pending signup subjects.
    pub owner: IdentityRef,
    /// The operation this proof may complete.
    pub purpose: CeremonyPurpose,
    /// Derived verifier of the initiating browser secret, never the secret itself.
    pub browser_verifier: [u8; 32],
    /// Action/interaction target resolved by the product, not response JSON.
    pub target: Uuid,
    /// Current subject security generation at begin.
    pub security_revision: u64,
    /// Product authentication-policy generation at begin.
    pub policy_revision: u64,
    /// RP/origin configuration generation at begin.
    pub configuration_revision: u64,
}

/// Non-secret ceremony metadata; verification state is held separately server-side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceremony {
    /// Unpredictable lookup selector, not sufficient to complete a ceremony.
    pub id: Uuid,
    /// Immutable trusted context.
    pub binding: CeremonyBinding,
    /// Inclusive creation boundary.
    pub created_at: Timestamp,
    /// Exclusive expiry boundary, no later than five minutes after creation.
    pub expires_at: Timestamp,
}

impl Ceremony {
    /// Rejects invalid lifetime, backdated/expired requests or any changed binding.
    /// Persistence must repeat this check under the mutation transaction lock.
    pub fn permits(&self, current: CeremonyBinding, now: Timestamp) -> bool {
        self.binding == current
            && !self.id.is_nil()
            && !current.deployment.is_nil()
            && !current.product.is_nil()
            && !current.owner.id().as_uuid().is_nil()
            && current.security_revision > 0
            && current.policy_revision > 0
            && current.configuration_revision > 0
            && self.expires_at > self.created_at
            && self
                .created_at
                .checked_add(jiff::SignedDuration::from_secs(300))
                .is_ok_and(|maximum| self.expires_at <= maximum)
            && self.created_at <= now
            && now < self.expires_at
    }
}

#[cfg(test)]
mod tests {
    //! Boundary tests independent of clocks, storage and products.
    use super::*;
    use crate::identity::{IdentityDirectoryId, IdentityId, IdentityScope};

    /// Fixed trusted owner and generations.
    fn binding() -> CeremonyBinding {
        CeremonyBinding {
            deployment: Uuid::from_u128(1),
            product: Uuid::from_u128(2),
            owner: IdentityRef::new(
                IdentityId::from_uuid(Uuid::from_u128(3)),
                IdentityScope::Application {
                    directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(4)),
                },
            ),
            purpose: CeremonyPurpose::Authentication,
            browser_verifier: [5; 32],
            target: Uuid::from_u128(6),
            security_revision: 1,
            policy_revision: 1,
            configuration_revision: 1,
        }
    }

    /// Tests inclusive creation, exclusive expiry and maximum lifetime.
    #[test]
    fn lifetime_boundaries() {
        let created_at = Timestamp::from_second(1000).unwrap();
        let mut ceremony = Ceremony {
            id: Uuid::from_u128(7),
            binding: binding(),
            created_at,
            expires_at: Timestamp::from_second(1300).unwrap(),
        };
        assert!(ceremony.permits(binding(), created_at));
        assert!(!ceremony.permits(binding(), Timestamp::from_second(999).unwrap()));
        assert!(!ceremony.permits(binding(), ceremony.expires_at));
        ceremony.expires_at = Timestamp::from_second(1301).unwrap();
        assert!(!ceremony.permits(binding(), created_at));
    }

    /// Every authority dimension participates in binding equality.
    #[test]
    fn scope_purpose_browser_and_revisions_are_bound() {
        let now = Timestamp::from_second(1000).unwrap();
        let ceremony = Ceremony {
            id: Uuid::from_u128(7),
            binding: binding(),
            created_at: now,
            expires_at: Timestamp::from_second(1200).unwrap(),
        };
        let mut alternatives = [binding(); 9];
        alternatives[0].deployment = Uuid::nil();
        alternatives[1].product = Uuid::nil();
        alternatives[2].owner = IdentityRef::new(
            IdentityId::from_uuid(Uuid::nil()),
            IdentityScope::Management,
        );
        alternatives[3].purpose = CeremonyPurpose::Recovery;
        alternatives[4].browser_verifier = [0; 32];
        alternatives[5].target = Uuid::nil();
        alternatives[6].security_revision += 1;
        alternatives[7].policy_revision += 1;
        alternatives[8].configuration_revision += 1;
        for changed in alternatives {
            assert!(!ceremony.permits(changed, now));
        }
    }
}
