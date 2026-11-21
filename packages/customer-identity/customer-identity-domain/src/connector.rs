//! Connected-app registration invariants, independent of storage, HTTP and cryptography.
/// Invalid registration input; deliberately carries no submitted values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidConnector;
/// Validates bounded names and credentials before persistence or encryption.
/// Absence of a replacement secret preserves existing custody; it is not an empty secret.
pub fn validate_registration(
    name: &str,
    client_id: &str,
    secret: Option<&str>,
) -> Result<(), InvalidConnector> {
    if name.trim().is_empty()
        || name.len() > 120
        || name.chars().any(char::is_control)
        || client_id.is_empty()
        || client_id.len() > 512
        || client_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || secret.is_some_and(|s| s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control))
    {
        return Err(InvalidConnector);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replacement_is_optional_but_empty_or_control_bearing_credentials_are_rejected() {
        assert!(validate_registration("Calendar", "web-client", None).is_ok());
        assert!(validate_registration("Calendar", "web-client", Some("secret")).is_ok());
        for secret in ["", "secret\n", "\0"] {
            assert_eq!(
                validate_registration("Calendar", "web-client", Some(secret)),
                Err(InvalidConnector)
            );
        }
        assert!(validate_registration(" ", "web-client", None).is_err());
        assert!(validate_registration("Calendar", "web client", None).is_err());
        assert!(validate_registration("Calendar", "web-client", Some(&"s".repeat(4097))).is_err());
    }
}
