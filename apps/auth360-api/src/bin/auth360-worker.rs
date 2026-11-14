//! Trusted local deployment-worker composition root; no HTTP listener.
use auth360_platform_adapters::{config::Config, postgres, provisioner};
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    auth360_platform_adapters::telemetry::initialize("auth360-platform-worker")?;
    let config = Config::from_env()?;
    let pool = postgres::initialize(&config.database_url, config.installation_id)
        .await
        .map_err(|_| "platform database unavailable")?;
    config.provisioning(&pool).await?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        if args.len() != 2 || args[0] != "upgrade-vault" {
            return Err("usage: auth360-worker [upgrade-vault DEPLOYMENT_UUID]".into());
        }
        provisioner::upgrade_vault(pool.clone(), config.worker()?, args[1].parse()?).await?;
        pool.close().await;
        println!("Managed vault custody reconciled; verify Connected apps before resuming workers");
        return Ok(());
    }
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result=provisioner::run(pool.clone(),config.worker()?)=>{result.map_err(|_|"platform worker unavailable")?;},
        _=tokio::signal::ctrl_c()=>{},
        _=terminate.recv()=>{},
    }
    pool.close().await;
    Ok(())
}
