//! Credential-bearing input values with redacted diagnostics.

use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
#[derive(utoipa::ToSchema)]
pub struct SecretInput(pub String);

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretInput([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secret_input_serializes_for_transport_and_redacts_diagnostics() {
        let secret = SecretInput("sentinel-password".into());
        assert_eq!(
            serde_json::to_string(&secret).unwrap(),
            r#""sentinel-password""#
        );
        assert_eq!(format!("{secret:?}"), "SecretInput([REDACTED])");
        assert_eq!(
            serde_json::from_str::<SecretInput>(&serde_json::to_string(&secret).unwrap()).unwrap(),
            secret
        );
    }
}
