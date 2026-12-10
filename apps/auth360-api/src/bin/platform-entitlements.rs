//! Offline trusted operator tool. It exposes no browser/HTTP plan mutation.
use auth360_platform_adapters::{config::Config, entitlements, postgres};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = Config::from_env()?;
    if args.as_slice() == ["inventory"] {
        println!(
            "{}",
            entitlements::inventory_existing(&config.database_url, config.installation_id)
                .await
                .map_err(|_| "inventory unavailable; migrate with admission paused first")?
        );
        return Ok(());
    }
    if std::env::var("AUTH360_PLATFORM_ENTITLEMENT_CONFIRM").as_deref()
        != Ok("reviewed-policy-aware-workers")
    {
        return Err("drain old workers and review mappings; set AUTH360_PLATFORM_ENTITLEMENT_CONFIRM=reviewed-policy-aware-workers for writes".into());
    }
    let pool = postgres::initialize(&config.database_url, config.installation_id)
        .await
        .map_err(|_| "platform database unavailable")?;
    let operator = std::env::var("AUTH360_PLATFORM_OPERATOR_REFERENCE")
        .map_err(|_| "operator audit reference required")?;
    let result = match args.first().map(String::as_str) {
        Some("configure") if args.len() == 2 => {
            let value = std::fs::read_to_string(&args[1])?;
            if value.len() > 8192 { return Err("policy file too large".into()); }
            let policy = serde_json::from_str(&value).map_err(|_| "invalid policy")?;
            entitlements::configure(&pool, policy, &operator).await
        }
        Some("assign") if args.len() == 3 => entitlements::assign(&pool, args[1].parse()?, &args[2], &operator).await,
        Some("map") if args.len() == 3 => entitlements::map_workspace(&pool, args[1].parse()?, args[2].parse()?, &operator).await,
        Some("release-no-effect") if args.len() == 3 => entitlements::release_no_effect(&pool, args[1].parse()?, args[2].parse()?, &operator).await,
        _ => return Err("usage: platform-entitlements inventory | configure FILE | assign ACCOUNT_UUID free|paid | map WORKSPACE_UUID ACCOUNT_UUID | release-no-effect WORKSPACE_UUID DEPLOYMENT_UUID".into()),
    };
    result.map_err(
        |_| "entitlement operation rejected; review policy, mapping and retained effects",
    )?;
    pool.close().await;
    println!("Reviewed entitlement operation recorded");
    Ok(())
}
