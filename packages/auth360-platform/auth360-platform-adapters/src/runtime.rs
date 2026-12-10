//! Trusted installation selection. HTTP callers cannot select infrastructure.
use crate::deployments::Error;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

/// Bounded installation presentation; contains no custody or connection configuration.
#[derive(Debug, PartialEq, Serialize, utoipa::ToSchema)]
pub struct ProvisioningContext {
    /// Supported backend, selected by the installation rather than the browser.
    pub backend: String,
    /// managed or local_developer.
    pub presentation: String,
}
impl ProvisioningContext {
    fn from_backend(backend: String) -> Result<Self, Error> {
        let presentation = match backend.as_str() {
            "compose" => "local_developer",
            "kubernetes" => "managed",
            _ => return Err(Error::Unavailable),
        };
        Ok(Self {
            backend,
            presentation: presentation.into(),
        })
    }
}
/// Resolve trusted presentation only for a current workspace member.
pub async fn presentation(
    pool: &PgPool,
    workspace: Uuid,
    actor: Uuid,
) -> Result<ProvisioningContext, Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    crate::deployments::authorize(
        &mut tx,
        workspace,
        actor,
        auth360_platform_domain::Action::ReadStatus,
    )
    .await?;
    let backend: String =
        sqlx::query_scalar("SELECT backend FROM platform_runtime WHERE singleton")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    ProvisioningContext::from_backend(backend)
}

/// Non-secret admission configuration; worker credentials are never stored here.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    /// compose or kubernetes.
    pub backend: String,
    /// Canonical platform browser origin.
    pub ui_origin: String,
    /// DNS suffix for deterministic managed API hosts.
    pub api_domain: String,
    /// Operator-prepared independent profiles. Reservations are never recycled.
    pub profiles: Vec<Uuid>,
}
impl Runtime {
    /// Validate complete public deployment identity before persisting it.
    pub fn validate(&self) -> Result<(), Error> {
        if self.backend == "compose" {
            return if self.ui_origin == "http://localhost:3000"
                && self.api_domain == "localhost"
                && self.profiles.is_empty()
            {
                Ok(())
            } else {
                Err(Error::Invalid)
            };
        }
        let origin = url::Url::parse(&self.ui_origin).map_err(|_| Error::Invalid)?;
        if self.backend != "kubernetes"
            || origin.scheme() != "https"
            || origin.origin().ascii_serialization() != self.ui_origin
            || origin.host_str().is_none_or(|h| {
                h.len() > 216
                    || !h.contains('.')
                    || h.ends_with(".localhost")
                    || h.parse::<std::net::IpAddr>().is_ok()
            })
            || origin
                .host_str()
                .is_some_and(|host| self.api_domain == format!("customer.{host}"))
            || self.api_domain.ends_with(".localhost")
            || self.api_domain.len() > 180
            || !self.api_domain.contains('.')
            || self.api_domain.split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || s.starts_with('-')
                    || s.ends_with('-')
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            || self.profiles.len() > 100
            || self.profiles.iter().any(Uuid::is_nil)
            || self
                .profiles
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != self.profiles.len()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
/// Serialize initial selection and reject adopted backend/origin changes.
pub async fn initialize(pool: &PgPool, config: &Runtime) -> Result<(), Error> {
    config.validate()?;
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    sqlx::query("SELECT pg_advisory_xact_lock(36032000)")
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    let prior: (String, String, String) = sqlx::query_as(
        "SELECT backend,ui_origin,api_domain FROM platform_runtime WHERE singleton FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if prior
        != (
            config.backend.clone(),
            config.ui_origin.clone(),
            config.api_domain.clone(),
        )
    {
        let adopted: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM platform_deployments)")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        if adopted {
            return Err(Error::Conflict);
        }
        sqlx::query(
            "UPDATE platform_runtime SET backend=$1,ui_origin=$2,api_domain=$3 WHERE singleton",
        )
        .bind(&config.backend)
        .bind(&config.ui_origin)
        .bind(&config.api_domain)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    }
    let registered: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM platform_custody_profiles")
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
    if registered.iter().any(|id| !config.profiles.contains(id)) {
        return Err(Error::Conflict);
    }
    for id in &config.profiles {
        sqlx::query("INSERT INTO platform_custody_profiles(id) VALUES($1) ON CONFLICT DO NOTHING")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    }
    tx.commit().await.map_err(|_| Error::Unavailable)
}

/// Derive a separate customer browser origin from trusted installation identity.
/// Only new admissions use the customer namespace; persisted origins are not rewritten.
/// The UUID-based hostname also becomes the exact per-deployment passkey RP.
pub fn customer_ui_origin(platform: &str, deployment: Uuid) -> Result<String, Error> {
    let mut origin = url::Url::parse(platform).map_err(|_| Error::Invalid)?;
    let host = origin.host_str().ok_or(Error::Invalid)?;
    if origin.scheme() != "https"
        || origin.origin().ascii_serialization() != platform
        || host.len() > 207
        || deployment.is_nil()
        || host.parse::<std::net::IpAddr>().is_ok()
        || !host.contains('.')
    {
        return Err(Error::Invalid);
    }
    let host = format!("{deployment}.customer.{host}");
    origin.set_host(Some(&host)).map_err(|_| Error::Invalid)?;
    Ok(origin.origin().ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn customer_origins_are_distinct_from_platform_and_each_other() {
        let platform = "https://auth360cloud.com";
        let first = customer_ui_origin(platform, Uuid::from_u128(1)).unwrap();
        let second = customer_ui_origin(platform, Uuid::from_u128(2)).unwrap();
        assert_ne!(first, platform);
        assert_ne!(first, second);
        assert_eq!(
            first,
            "https://00000000-0000-0000-0000-000000000001.customer.auth360cloud.com"
        );
        for invalid in [
            "http://auth360.example.test",
            "https://user:password@example.test",
            "https://example.test/path",
            "https://127.0.0.1",
            "https://example.test?query",
        ] {
            assert!(customer_ui_origin(invalid, Uuid::from_u128(1)).is_err());
        }
        assert!(customer_ui_origin(platform, Uuid::nil()).is_err());
        let collision = Runtime {
            backend: "kubernetes".into(),
            ui_origin: platform.into(),
            api_domain: "customer.auth360cloud.com".into(),
            profiles: vec![Uuid::from_u128(1)],
        };
        assert_eq!(collision.validate(), Err(Error::Invalid));
    }
}
