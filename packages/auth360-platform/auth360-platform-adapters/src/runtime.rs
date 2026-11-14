//! Trusted installation selection. HTTP callers cannot select infrastructure.
use crate::deployments::Error;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;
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
                !h.contains('.')
                    || h.ends_with(".localhost")
                    || h.parse::<std::net::IpAddr>().is_ok()
            })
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
