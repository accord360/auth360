//! Operator-only, no HTTP cleanup endpoint. Default operation never deletes authentication data.
use auth360_api::lifecycle::{CleanupConfig, cleanup_once, preflight};
use sqlx::postgres::PgPoolOptions;
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help") {
        println!(
            "Usage: lifecycle-maintenance preflight | cleanup [--apply]\nDATABASE_URL is required. Cleanup defaults to dry-run; --apply deletes only bounded expired candidates. Back up first."
        );
        return Ok(());
    }
    if args[0] != "preflight" && args[0] != "cleanup"
        || args.iter().skip(1).any(|a| a != "--apply")
        || args[0] == "preflight" && args.len() != 1
        || args.len() > 2
    {
        return Err("Invalid maintenance arguments".into());
    }
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&std::env::var("DATABASE_URL")?)
        .await?;
    if args[0] == "preflight" {
        let findings = preflight(&pool).await?;
        let invalid = findings.iter().any(|f| f.invalid_rows > 0);
        println!("{}", serde_json::to_string_pretty(&findings)?);
        if invalid {
            return Err("Lifecycle preflight failed; follow docs/runbooks/identity-lifecycle.md; no ownership was rewritten".into());
        }
    } else {
        let config = CleanupConfig::from_env()?;
        let report = cleanup_once(
            &pool,
            &config,
            chrono::Utc::now(),
            args.iter().any(|a| a == "--apply"),
        )
        .await?;
        println!("{}", serde_json::to_string_pretty(&report)?)
    }
    Ok(())
}
