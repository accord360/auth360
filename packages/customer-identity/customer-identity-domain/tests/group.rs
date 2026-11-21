//! Group membership eligibility is the intersection of independent current states.
use customer_identity_domain::group::GroupStatus;

/// Disabled/retired groups and inactive users/memberships cannot contribute authority.
#[test]
fn eligibility_and_terminal_retirement() {
    assert!(GroupStatus::Active.membership_eligible(true, true));
    assert!(!GroupStatus::Active.membership_eligible(false, true));
    assert!(!GroupStatus::Active.membership_eligible(true, false));
    assert!(!GroupStatus::Disabled.membership_eligible(true, true));
    assert!(!GroupStatus::Retired.membership_eligible(true, true));
    assert!(!GroupStatus::Retired.may_transition(GroupStatus::Active));
    assert!(GroupStatus::Active.may_transition(GroupStatus::Disabled));
    assert_eq!(GroupStatus::parse("unexpected"), None);
}
