//! Offline operator command; uses the same installation and key-ring inputs.
use auth360_platform_adapters::{config::Config, postgres, rotation};
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("AUTH360_PLATFORM_ROTATION_CONFIRM").as_deref() != Ok("writers-stopped") {
        return Err("stop platform API, UI and workers, then set AUTH360_PLATFORM_ROTATION_CONFIRM=writers-stopped".into());
    }
    let config = Config::from_env()?;
    let pool = postgres::initialize(&config.database_url, config.installation_id)
        .await
        .map_err(|_| "platform database unavailable")?;
    let state = config
        .authentication(pool.clone())?
        .ok_or("platform configuration required")?;
    let count = rotation::rewrap(&pool, config.installation_id, &state.envelope).await?;
    pool.close().await;
    println!("Platform envelopes rewrapped: {count}");
    Ok(())
}
