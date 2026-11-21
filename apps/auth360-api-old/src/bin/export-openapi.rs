use std::{env, fs, path::PathBuf};

use auth360_api::{config::DeploymentMode, openapi};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("packages/api-client/openapi"));
    fs::create_dir_all(&directory)?;
    for mode in [DeploymentMode::Managed, DeploymentMode::Standalone] {
        let mode_name = match mode {
            DeploymentMode::Managed => "managed",
            DeploymentMode::Standalone => "standalone",
        };
        let path = directory.join(format!("openapi-{mode_name}.json"));
        fs::write(
            &path,
            format!("{}\n", openapi::document(mode).to_pretty_json()?),
        )?;
        println!("Exported {}", path.display());
    }
    Ok(())
}
