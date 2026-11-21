//! Auth360 platform composition root.
use auth360_platform_adapters::{config::Config, postgres, router};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    auth360_platform_adapters::telemetry::initialize("auth360-platform-api")?;
    let config = Config::from_env()?;
    let pool = postgres::initialize(&config.database_url, config.installation_id)
        .await
        .map_err(|_| "platform database initialization failed")?;
    config.provisioning(&pool).await?;
    let cleanup = config.authentication(pool.clone())?;
    let cleanup_task = tokio::spawn(async move {
        if let Some(state) = cleanup {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if state.authentication.cleanup().await.is_err() {
                    eprintln!("platform authentication cleanup deferred");
                }
            }
        }
    });
    let router = match config.authentication(pool.clone())? {
        Some(state) => auth360_platform_adapters::http::router(state)?,
        None => router(),
    };
    let listener = tokio::net::TcpListener::bind(config.bind_address).await?;
    let result = axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("signal handler");
            tokio::select! {_=tokio::signal::ctrl_c()=>{},_=terminate.recv()=>{}}
        })
        .await;
    cleanup_task.abort();
    let _ = cleanup_task.await;
    pool.close().await;
    result?;
    Ok(())
}
