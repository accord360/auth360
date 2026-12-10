//! Product entitlement decisions shared by synchronous admission and delayed work.
/// Reviewed Free allowance, counting retained resources across sponsored workspaces.
pub const FREE_LIMIT: i64 = 1;
/// Return a finite supported allowance, never infer Paid from browser claims.
pub fn limit(plan: &str, paid_limit: Option<i32>) -> Option<i64> {
    match plan {
        "free" => Some(FREE_LIMIT),
        "paid" => paid_limit
            .filter(|n| (2..=1_000_000).contains(n))
            .map(i64::from),
        _ => None,
    }
}
/// A summary is a snapshot; admission must evaluate again while holding the account lock.
pub fn remaining(limit: i64, used: i64) -> i64 {
    (limit - used).max(0)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paid_needs_explicit_bounded_configuration_and_retained_usage_never_goes_negative() {
        assert_eq!(limit("free", None), Some(1));
        for invalid in [None, Some(0), Some(1), Some(1_000_001)] {
            assert_eq!(limit("paid", invalid), None);
        }
        assert_eq!(limit("paid", Some(3)), Some(3));
        assert_eq!(limit("workforce", Some(3)), None);
        assert_eq!(remaining(1, 3), 0);
    }
}
