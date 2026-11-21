//! Trusted local deployment-worker composition root; no HTTP listener.
use auth360_platform_adapters::{config::Config, postgres, provisioner};
use std::{io::Read, path::Path, time::SystemTime};

fn healthy_heartbeat(path: &Path, now: SystemTime) -> bool {
    let check = || -> Option<bool> {
        if !std::fs::symlink_metadata(path).ok()?.file_type().is_file() {
            return Some(false);
        }
        let file = std::fs::File::open(path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() {
            return Some(false);
        }
        let age = now.duration_since(metadata.modified().ok()?).ok()?;
        let mut content = Vec::with_capacity(6);
        file.take(6).read_to_end(&mut content).ok()?;
        Some(age < std::time::Duration::from_secs(30) && content == b"ready")
    };
    check() == Some(true)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.as_slice() == ["--healthcheck"] {
        return if healthy_heartbeat(Path::new("/tmp/auth360-worker-health"), SystemTime::now()) {
            Ok(())
        } else {
            Err("platform worker heartbeat unavailable".into())
        };
    }
    if args.is_empty() {
        // A retained /tmp volume must not advertise the previous process as ready.
        std::fs::write("/tmp/auth360-worker-health", "starting")
            .map_err(|_| "platform worker heartbeat initialization unavailable")?;
    }
    auth360_platform_adapters::telemetry::initialize("auth360-platform-worker")?;
    let config = Config::from_env()?;
    let pool = postgres::initialize(&config.database_url, config.installation_id)
        .await
        .map_err(|_| "platform database unavailable")?;
    config.provisioning(&pool).await?;
    if !args.is_empty() {
        if auth360_platform_adapters::config::kubernetes()?.is_some() {
            return Err("Compose maintenance is unavailable on the Kubernetes backend".into());
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn heartbeat_requires_exact_fresh_regular_file() {
        let now = SystemTime::now();
        let path = std::env::temp_dir().join(format!(
            "auth360-heartbeat-{}-{}",
            std::process::id(),
            now.duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(!healthy_heartbeat(&path, now));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        for (content, age, expected) in [
            ("ready", 0, true),
            ("ready", 29, true),
            ("ready", 30, false),
            ("ready", 31, false),
            ("ready\n", 0, false),
            ("ready-extra", 0, false),
            ("unavailable", 0, false),
            ("", 0, false),
        ] {
            use std::io::{Seek, Write};
            file.set_len(0).unwrap();
            file.rewind().unwrap();
            file.write_all(content.as_bytes()).unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(now - Duration::from_secs(age)))
                .unwrap();
            assert_eq!(healthy_heartbeat(&path, now), expected, "{content} / {age}");
        }
        file.set_times(std::fs::FileTimes::new().set_modified(now + Duration::from_secs(1)))
            .unwrap();
        assert!(!healthy_heartbeat(&path, now));
        drop(file);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(!healthy_heartbeat(&path, now));
        std::fs::remove_dir(&path).unwrap();
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        assert!(!healthy_heartbeat(&path, now));
        std::fs::remove_file(&path).unwrap();
    }
}
