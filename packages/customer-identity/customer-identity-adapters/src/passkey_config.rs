//! Explicit operator RP configuration; request headers never select trusted origins.

use crate::config::ConfigError;
use identity_core_adapters::passkey::WebauthnPasskeys;
use std::sync::Arc;

/// Validated installation-wide application-plane WebAuthn identity.
/// Settings contain no bearer material; the verifier is not serialized/debugged.
pub struct PasskeyConfig {
    /// Stable RP DNS identity; changing it invalidates existing authenticators.
    pub rp_id: String,
    /// Exact canonical origins, sorted for deterministic persisted comparison.
    pub origins: Vec<String>,
    /// Independently constructed maintained verifier with exact-origin validation.
    pub verifier: Arc<WebauthnPasskeys>,
}

impl PasskeyConfig {
    /// Pins the RP identity before business traffic and rejects absent/drifted
    /// settings on restart. No live credentials or policy are modified here.
    pub async fn pin(
        pool: &sqlx::PgPool,
        configured: Option<&Self>,
        proof_key_binding: Option<[u8; 32]>,
    ) -> Result<Option<u64>, ConfigError> {
        let error = || {
            ConfigError(
                "CUSTOMER_PASSKEY_RP_ID/CUSTOMER_PASSKEY_ALLOWED_ORIGINS/CUSTOMER_CHALLENGE_KEY persisted passkey identity",
            )
        };
        let mut tx = pool.begin().await.map_err(|_| error())?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(crate::identity_store::SECURITY_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|_| error())?;
        if let Some(settings) = configured {
            let binding = proof_key_binding
                .ok_or(ConfigError("CUSTOMER_CHALLENGE_KEY passkey proof custody"))?;
            sqlx::query("INSERT INTO customer_passkey_rp(singleton,rp_id,allowed_origins,proof_key_binding) VALUES(true,$1,$2,$3) ON CONFLICT(singleton) DO NOTHING").bind(&settings.rp_id).bind(serde_json::json!(settings.origins)).bind(binding.as_slice()).execute(&mut *tx).await.map_err(|_|error())?;
        }
        let stored: Option<(String, serde_json::Value, i64,Vec<u8>)> = sqlx::query_as(
            "SELECT rp_id,allowed_origins,revision,proof_key_binding FROM customer_passkey_rp WHERE singleton",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| error())?;
        let revision = match (configured, stored) {
            (None, None) => None,
            (Some(settings), Some((rp, origins, revision, binding)))
                if rp == settings.rp_id
                    && origins == serde_json::json!(settings.origins)
                    && revision > 0
                    && proof_key_binding
                        .as_ref()
                        .is_some_and(|expected| binding.as_slice() == expected) =>
            {
                Some(revision as u64)
            }
            _ => return Err(error()),
        };
        tx.commit().await.map_err(|_| error())?;
        Ok(revision)
    }

    /// Absent pairs leave passkeys unconfigured. Partial/invalid settings fail
    /// startup rather than adopting a request Host, issuer or redirect URI.
    pub fn parse(get: &impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        let setting = "CUSTOMER_PASSKEY_RP_ID/CUSTOMER_PASSKEY_ALLOWED_ORIGINS";
        let (rp_id, raw) = match (
            get("CUSTOMER_PASSKEY_RP_ID"),
            get("CUSTOMER_PASSKEY_ALLOWED_ORIGINS"),
        ) {
            (None, None) => return Ok(None),
            (Some(rp), Some(origins)) => (rp, origins),
            _ => return Err(ConfigError(setting)),
        };
        let local = get("CUSTOMER_ENVIRONMENT").as_deref() == Some("local");
        WebauthnPasskeys::validate_rp_id(&rp_id, local)
            .map_err(|_| ConfigError("CUSTOMER_PASSKEY_RP_ID"))?;
        if raw.len() > 16_384 {
            return Err(ConfigError("CUSTOMER_PASSKEY_ALLOWED_ORIGINS"));
        }
        let mut origins: Vec<String> = raw
            .split(',')
            .map(|value| value.trim().to_owned())
            .collect();
        origins.sort();
        let verifier =
            WebauthnPasskeys::new(&rp_id, &origins, local).map_err(|_| ConfigError(setting))?;
        let ui = get("CUSTOMER_AUTH_UI_ORIGIN").ok_or(ConfigError("CUSTOMER_AUTH_UI_ORIGIN"))?;
        let ui = url::Url::parse(&ui).map_err(|_| ConfigError("CUSTOMER_AUTH_UI_ORIGIN"))?;
        if !ui.username().is_empty()
            || ui.password().is_some()
            || ui.query().is_some()
            || ui.fragment().is_some()
            || !(ui.path() == "/" || crate::signing_config::valid_ui_base_path(ui.path()))
            || !origins.contains(&ui.origin().ascii_serialization())
        {
            return Err(ConfigError("CUSTOMER_AUTH_UI_ORIGIN"));
        }
        Ok(Some(Self {
            rp_id,
            origins,
            verifier: Arc::new(verifier),
        }))
    }
}

#[cfg(test)]
mod tests {
    //! Fail-closed operator configuration cases; no environment mutation.
    use super::*;
    /// Parses a configuration tuple while retaining fixed trusted UI settings.
    fn parse(
        rp: Option<&str>,
        origins: Option<&str>,
        local: bool,
    ) -> Result<Option<PasskeyConfig>, ConfigError> {
        PasskeyConfig::parse(&|key| match key {
            "CUSTOMER_PASSKEY_RP_ID" => rp.map(str::to_owned),
            "CUSTOMER_PASSKEY_ALLOWED_ORIGINS" => origins.map(str::to_owned),
            "CUSTOMER_AUTH_UI_ORIGIN" => Some(
                if local {
                    "http://localhost:3012"
                } else {
                    "https://id.example.test"
                }
                .into(),
            ),
            "CUSTOMER_ENVIRONMENT" if local => Some("local".into()),
            _ => None,
        })
    }
    /// Never invents missing RP settings or tolerates mismatched UI origins.
    #[test]
    fn pairs_and_exact_origins() {
        assert!(parse(None, None, false).unwrap().is_none());
        assert!(parse(Some("id.example.test"), None, false).is_err());
        assert!(parse(None, Some("https://id.example.test"), false).is_err());
        assert!(
            parse(
                Some("id.example.test"),
                Some("https://id.example.test"),
                false
            )
            .is_ok()
        );
        assert!(
            parse(
                Some("id.example.test"),
                Some("https://other.example.test"),
                false
            )
            .is_err()
        );
        assert!(
            parse(
                Some("id.example.test"),
                Some("https://id.example.test,https://id.example.test"),
                false
            )
            .is_err()
        );
    }
    /// Rejects public suffixes, IPs, noncanonical values and insecure production.
    #[test]
    fn rp_and_secure_context() {
        for rp in [
            "com",
            "co.uk",
            "github.io",
            "127.0.0.1",
            "ID.EXAMPLE.TEST",
            "id.example.test.",
            "*.example.test",
            "https://id.example.test",
            "id.example.test:443",
        ] {
            assert!(
                parse(Some(rp), Some("https://id.example.test"), false).is_err(),
                "{rp}"
            );
        }
        assert!(parse(Some("localhost"), Some("http://localhost:3012"), true).is_ok());
        assert!(parse(Some("localhost"), Some("http://localhost:3012"), false).is_err());
        assert!(
            parse(
                Some("id.example.test"),
                Some("http://id.example.test"),
                false
            )
            .is_err()
        );
    }
}
