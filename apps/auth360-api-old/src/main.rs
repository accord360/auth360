use std::net::SocketAddr;

use auth360_api::{AppState, app, config::SecurityConfig};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    if cfg!(debug_assertions) {
        let _ = dotenvy::dotenv()
            .map(|_| ())
            .or_else(|_| dotenvy::from_path(concat!(env!("CARGO_MANIFEST_DIR"), "/.env")));
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "auth360_api=info,tower_http=info".into()),
        )
        .init();

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let security = SecurityConfig::from_env().expect("invalid auth security configuration");
    if security.environment.is_local() {
        tracing::info!(
            "local verification links will be printed to this console after a signup or resend request"
        );
    }
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await
        .expect("failed to connect to PostgreSQL");
    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .expect("failed to run database migrations");
    auth360_api::initialize_bootstrap(&db, &security)
        .await
        .expect("failed to initialize bootstrap administrator");

    let (cleanup_shutdown, cleanup_signal) = tokio::sync::watch::channel(false);
    let cleanup_worker = tokio::spawn(auth360_api::lifecycle::worker(
        db.clone(),
        security.identity_cleanup.clone(),
        cleanup_signal,
    ));

    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".into());
    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3001);
    let address: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("invalid HOST or PORT");
    let listener = TcpListener::bind(address)
        .await
        .expect("failed to bind API listener");

    let mut state = AppState::from_config(db, security);
    state
        .initialize_custody()
        .await
        .expect("configured key custody is unavailable");

    let url = format!("http://{address}");
    tracing::info!(%address, %url, "server started on {url}");
    axum::serve(
        listener,
        app(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("API server failed");
    let _ = cleanup_shutdown.send(true);
    let _ = cleanup_worker.await;
}

async fn shutdown_signal() {
    let interrupt = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = interrupt => {}, _ = terminate => {} }
}
