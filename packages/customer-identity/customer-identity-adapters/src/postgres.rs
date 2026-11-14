//! Customer-owned initialization, compatibility checks and bounded readiness.
use crate::{config::Config, telemetry::Measurements};
use customer_identity_application::{ReadinessProbe, Unavailable};
use sqlx::{Connection, PgPool, postgres::PgPoolOptions};
use std::time::{Duration, Instant};
use tracing::Instrument;

/// Embedded forward-only customer migration history.
static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
/// Serializes ownership checks and migrations across customer starters.
const INITIALIZATION_LOCK: i64 = 0x435553544F4D4552;

/// PostgreSQL implementation of the narrow readiness port.
#[derive(Clone)]
pub struct PostgresProbe {
    /// Customer-owned pool.
    pool: PgPool,
    /// Deadline including acquisition and query.
    timeout: Duration,
    /// Bounded operational instruments.
    measurements: Measurements,
}

/// Database setup and accessors for composition roots.
impl PostgresProbe {
    /// Connects and migrates before any HTTP listener is opened.
    pub async fn initialize(
        config: &Config,
        measurements: Measurements,
    ) -> Result<Self, Unavailable> {
        let pool = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .acquire_timeout(config.database_timeout)
            .connect_with(config.database.clone())
            .await
            .map_err(|_| Unavailable)?;
        let result: Result<(), Unavailable> = tokio::time::timeout(
            Duration::from_secs(60),
            async {
                // A dedicated connection is dropped (not returned to the pool) on cancellation,
                // releasing the session advisory lock even after a migration failure.
                let mut connection = sqlx::PgConnection::connect_with(&config.database.clone())
                    .await
                    .map_err(|_| Unavailable)?;
                sqlx::query("SELECT pg_advisory_lock($1)")
                    .bind(INITIALIZATION_LOCK)
                    .execute(&mut connection)
                    .await
                    .map_err(|_| Unavailable)?;
                preflight(&mut connection).await?;
                MIGRATIONS
                    .run(&mut connection)
                    .await
                    .map_err(|_| Unavailable)?;
                connection.close().await.map_err(|_| Unavailable)?;
                Ok(())
            }
            .instrument(tracing::info_span!("customer.migrations")),
        )
        .await
        .map_err(|_| Unavailable)?;
        if result.is_err() {
            pool.close().await;
            return Err(Unavailable);
        }
        let probe = Self {
            pool,
            timeout: config.database_timeout,
            measurements,
        };
        probe.check().await?;
        if let Some(bootstrap) = &config.bootstrap {
            let passwords =
                identity_core_adapters::password::Argon2PasswordVerifier::new(Default::default())
                    .await
                    .map_err(|_| Unavailable)?;
            customer_identity_application::bootstrap::BootstrapAdministrator::new(
                crate::bootstrap::PostgresAdministratorBootstrap {
                    pool: &probe.pool,
                    config: bootstrap,
                    passwords: &passwords,
                },
            )
            .execute()
            .await?;
        }

        Ok(probe)
    }
    /// Shares the independently owned pool with customer adapters at composition.
    pub fn pool(&self) -> PgPool {
        self.pool.clone()
    }
    /// Closes the pool when the executable has stopped serving.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// Reads compatible installation metadata without mutation.
impl ReadinessProbe for PostgresProbe {
    /// Maps unavailable, timed-out or incompatible persistence to a single safe error.
    async fn check(&self) -> Result<(), Unavailable> {
        let started = Instant::now();
        let result: Result<(), Unavailable> = tokio::time::timeout(self.timeout, async {
            let valid: bool = sqlx::query_scalar("SELECT count(*) = 1 AND bool_and(singleton AND product = 'customer' AND schema_version = 41) FROM customer_installation")
                .fetch_one(&self.pool).await.map_err(|_| Unavailable)?;
            if valid { Ok(()) } else { Err(Unavailable) }
        }.instrument(tracing::info_span!("customer.database.readiness"))).await.unwrap_or(Err(Unavailable));
        self.measurements
            .readiness(started.elapsed(), result.is_ok());
        result
    }
}

/// Checks exact known schema/history before allowing a forward upgrade.
async fn preflight(connection: &mut sqlx::PgConnection) -> Result<(), Unavailable> {
    let relations: Vec<String> = sqlx::query_scalar("SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')")
        .fetch_all(&mut *connection).await.map_err(|_| Unavailable)?;
    if relations.is_empty() {
        return Ok(());
    }
    if !relations.iter().any(|r| r == "customer_installation")
        || !relations.iter().any(|r| r == "_sqlx_migrations")
    {
        return Err(Unavailable);
    }
    let versions: Vec<i32> = sqlx::query_scalar(
        "SELECT schema_version FROM customer_installation WHERE singleton AND product = 'customer'",
    )
    .fetch_all(&mut *connection)
    .await
    .map_err(|_| Unavailable)?;
    let version = match versions.as_slice() {
        [version @ (1..=41)] => *version,
        _ => return Err(Unavailable),
    };
    let mut expected = vec!["customer_installation", "_sqlx_migrations"];
    if version >= 41 {
        expected.push("customer_remote_runtime_identity");
    }
    if version >= 38 {
        expected.extend([
            "customer_passkey_rp",
            "customer_passkey_users",
            "customer_passkeys",
            "customer_passkey_flows",
            "customer_passkey_ceremonies",
            "customer_passkey_recovery_kits",
            "customer_passkey_recovery_codes",
        ]);
    }
    if version >= 37 {
        expected.push("customer_connected_apps");
    }
    if version >= 33 {
        expected.extend([
            "customer_provider_bindings",
            "customer_provider_authorizations",
            "customer_provider_oauth_families",
        ]);
    }
    if version >= 29 {
        expected.push("customer_agent_bindings");
    }
    if version >= 26 {
        expected.push("customer_agent_oauth_families");
    }
    if version >= 25 {
        expected.extend([
            "customer_connector_registrations",
            "customer_connections",
            "customer_connection_credentials",
            "customer_connection_transactions",
            "customer_agents",
            "customer_agent_grants",
            "customer_agent_executions",
            "customer_connection_revocations",
        ]);
    }
    if version >= 2 {
        expected.extend([
            "customer_deployment",
            "identity_directories",
            "customer_administrators",
            "customer_administrator_grants",
            "customer_administration_audit",
        ]);
    }
    if version >= 3 {
        expected.extend(["customer_administrator_credentials", "customer_bootstrap"]);
    }
    if version >= 4 {
        expected.extend([
            "customer_users",
            "customer_user_identifiers",
            "customer_user_credentials",
            "customer_user_sessions",
            "customer_administrator_sessions",
            "customer_identity_audit",
            "customer_authentication_attempts",
        ]);
    }
    if version >= 6 {
        expected.extend(["customer_user_challenges", "customer_delivery_outbox"]);
    }
    if version >= 7 {
        expected.extend(["customer_groups", "customer_group_memberships"]);
    }
    if version >= 8 {
        expected.extend(["customer_resource_servers", "customer_resource_scopes"]);
    }
    if version >= 9 {
        expected.extend(["customer_clients", "customer_client_scopes"]);
    }
    if version >= 10 {
        expected.extend([
            "customer_roles",
            "customer_role_scopes",
            "customer_role_mappings",
        ]);
    }
    if version >= 11 {
        expected.push("customer_client_assignments");
    }
    if version >= 22 {
        expected.push("customer_federation_audit");
    }
    if version >= 21 {
        expected.extend([
            "customer_identity_providers",
            "customer_external_links",
            "customer_external_transactions",
        ]);
    }
    if version >= 19 {
        expected.extend([
            "customer_organization_invitations",
            "customer_administrator_challenges",
            "customer_notification_outbox",
            "customer_notification_delivery",
        ]);
    }
    if version >= 18 {
        expected.extend([
            "customer_organizations",
            "customer_organization_memberships",
        ]);
    }
    if version >= 14 {
        expected.push("customer_protocol_audit");
    }
    if version >= 13 {
        expected.extend([
            "customer_oauth_interactions",
            "customer_oauth_consents",
            "customer_oauth_grants",
            "customer_oauth_grant_scopes",
            "customer_oauth_codes",
            "customer_oauth_refresh_tokens",
            "customer_oauth_access_tokens",
            "customer_dpop_replays",
        ]);
    }
    if version >= 12 {
        expected.push("customer_signing_keys");
    }
    if relations.len() != expected.len()
        || relations.iter().any(|r| !expected.contains(&r.as_str()))
    {
        return Err(Unavailable);
    }
    let applied: Vec<(i64, bool)> =
        sqlx::query_as("SELECT version, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&mut *connection)
            .await
            .map_err(|_| Unavailable)?;
    let known: Vec<i64> = MIGRATIONS
        .iter()
        .take(version as usize)
        .map(|m| m.version)
        .collect();
    if applied.len() != known.len()
        || applied
            .iter()
            .zip(known)
            .any(|((actual, success), expected)| !success || *actual != expected)
    {
        return Err(Unavailable);
    }
    // SQLx subsequently validates checksums for this exact applied prefix.
    Ok(())
}
