//! Independently owned platform persistence with fail-closed installation checks.
use sqlx::{ConnectOptions, Connection, PgConnection, PgPool, postgres::PgConnectOptions};
use std::{str::FromStr, time::Duration};
use uuid::Uuid;

static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
/// Latest platform schema required for serving business requests.
pub const SCHEMA_VERSION: i32 = 8;
const INITIALIZATION_LOCK: i64 = 0x504C4154464F524D;

/// Safe initialization failure; database URLs and driver details are not exposed.
#[derive(Debug)]
pub struct Unavailable;

/// Validate database ownership before running any migration. The caller supplies
/// an installation UUID from persistent configuration, never a fresh startup UUID.
pub async fn initialize(url: &str, installation: Uuid) -> Result<PgPool, Unavailable> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Unavailable)?
        .disable_statement_logging();
    tokio::time::timeout(Duration::from_secs(60), async {
        // A dedicated connection ensures cancellation releases the advisory lock.
        let mut connection = PgConnection::connect_with(&options).await.map_err(|_| Unavailable)?;
        sqlx::query("SELECT pg_advisory_lock($1)").bind(INITIALIZATION_LOCK)
            .execute(&mut connection).await.map_err(|_| Unavailable)?;
        let tables: Vec<String> = sqlx::query_scalar("SELECT tablename FROM pg_tables WHERE schemaname = current_schema()")
            .fetch_all(&mut connection).await.map_err(|_| Unavailable)?;
        if !tables.is_empty() {
            if !tables.iter().any(|name| name == "platform_installation") {
                return Err(Unavailable);
            }
            let compatible: bool = sqlx::query_scalar("SELECT count(*) = 1 AND coalesce(bool_and(singleton AND product = 'auth360-platform' AND installation_id = $1 AND schema_version IN (1,2,3,4,5,6,7,8)), false) FROM platform_installation")
                .bind(installation).fetch_one(&mut connection).await.map_err(|_| Unavailable)?;
            if !compatible || tables.iter().any(|name| !name.starts_with("platform_") && name != "_sqlx_migrations") {
                return Err(Unavailable);
            }
        }
        // Both migration and ownership marker commit atomically, including a
        // crash during first initialization. Migrator supports an outer transaction.
        let mut tx = connection.begin().await.map_err(|_| Unavailable)?;
        MIGRATIONS.run(&mut *tx).await.map_err(|_| Unavailable)?;
        sqlx::query("INSERT INTO platform_installation(singleton, product, installation_id, schema_version) VALUES (true, 'auth360-platform', $1, 8) ON CONFLICT (singleton) DO NOTHING")
            .bind(installation).execute(&mut *tx).await.map_err(|_| Unavailable)?;
        tx.commit().await.map_err(|_| Unavailable)?;
        connection.close().await.map_err(|_| Unavailable)?;
        sqlx::postgres::PgPoolOptions::new().max_connections(10)
            .acquire_timeout(Duration::from_secs(5)).connect_with(options).await.map_err(|_| Unavailable)
    }).await.map_err(|_| Unavailable)?
}
