//! Explicit operator upgrade, using the worker's existing encrypted material store.
use super::*;

const MAINTENANCE_LOCK: i64 = 36032002;

pub(super) async fn worker_guard(pool: &PgPool) -> Result<sqlx::PgConnection, Error> {
    let mut guard = pool
        .acquire()
        .await
        .map_err(|_| Error::Unavailable)?
        .detach();
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock_shared($1)")
        .bind(MAINTENANCE_LOCK)
        .fetch_one(&mut guard)
        .await
        .map_err(|_| Error::Unavailable)?;
    if !locked {
        return Err(Error::Conflict);
    }
    Ok(guard)
}

/// Upgrade exactly one non-retired deployment; never change image pins or lifecycle intent.
pub async fn upgrade_vault(
    pool: PgPool,
    config: Config,
    deployment: Uuid,
) -> Result<(), &'static str> {
    let mut guard = pool
        .acquire()
        .await
        .map_err(|_| "database unavailable")?
        .detach();
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(MAINTENANCE_LOCK)
        .fetch_one(&mut guard)
        .await
        .map_err(|_| "maintenance lock unavailable")?;
    if !locked {
        return Err("stop regular workers before upgrading vault custody");
    }
    // Block new lifecycle intent while reading status and reconciling external effects.
    let mut tx = pool.begin().await.map_err(|_| "database unavailable")?;
    let row: Option<(Uuid, String, String, i32, i32)> = sqlx::query_as(
        "SELECT workspace_id,administrator_identifier,status,api_port,ui_port FROM platform_deployments WHERE id=$1 FOR UPDATE NOWAIT")
        .bind(deployment).fetch_optional(&mut *tx).await.map_err(|_| "deployment is busy")?;
    let (workspace, identifier, status, api_port, ui_port) = row.ok_or("deployment not found")?;
    if !matches!(status.as_str(), "ready" | "stopped" | "failed") {
        return Err(
            "deployment must be ready, stopped or failed; retired deployments cannot be upgraded",
        );
    }
    let pending: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM platform_jobs WHERE deployment_id=$1 AND status IN ('queued','leased'))")
        .bind(deployment).fetch_one(&mut *tx).await.map_err(|_| "job lookup unavailable")?;
    if pending {
        return Err("finish or recover pending deployment jobs before upgrading");
    }
    let encrypted: Vec<u8> = sqlx::query_scalar("SELECT protected_config FROM platform_deployment_secrets WHERE workspace_id=$1 AND deployment_id=$2")
        .bind(workspace).bind(deployment).fetch_one(&mut *tx).await.map_err(|_| "existing protected configuration required")?;
    let worker = Worker {
        kubernetes: None,
        smtp: crate::notification::MailDelivery::from_env(false)
            .map_err(|_| "invalid mail configuration")?,
        envelope: LocalSecretEnvelope::with_keys(&config.encryption_keys)
            .map_err(|_| "custody unavailable")?,
        random: HmacTokenProtector::new(config.encryption_keys.first().ok_or("key required")?),
        passwords: Argon2PasswordVerifier::new(Default::default())
            .await
            .map_err(|_| "password service unavailable")?,
        images: serde_json::from_slice(
            &std::fs::read("/platform-config/image-manifest.json")
                .map_err(|_| "image pins required")?,
        )
        .map_err(|_| "invalid image pins")?,
        pool: pool.clone(),
        config,
    };
    let lease = Lease {
        id: Uuid::nil(),
        workspace_id: workspace,
        deployment_id: deployment,
        actor_id: Uuid::nil(),
        command: "upgrade_vault".into(),
        fence: 0,
        attempts: 0,
    };
    let payload = json!({"installation": worker.config.installation, "project": worker.config.project, "deployment": deployment, "workspace": workspace, "status": status, "images": worker.images});
    let names: Vec<String> = ["db", "api", "mail", "ui"]
        .iter()
        .map(|role| format!("customer-{deployment}-{role}"))
        .collect();
    worker
        .inspect_owned(&lease, &names)
        .await
        .map_err(|_| "resource ownership or pinned images conflict")?;
    preflight(&worker, &payload).await?;
    let backup = Path::new("/platform-config/vault-upgrade").join(deployment.to_string());
    std::fs::create_dir_all(&backup).map_err(|_| "backup directory unavailable")?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "backup permissions unavailable")?;
    let file = backup.join("protected-config.encrypted");
    if !file.exists() {
        save_snapshot(&file, &encrypted)?;
    }
    // material() uses the same pool and deployment lock. Release the row lock only
    // after preflight; the maintenance lock excludes worker execution throughout.
    tx.commit()
        .await
        .map_err(|_| "preflight transaction unavailable")?;
    worker.material(&lease, &identifier).await.map_err(
        |_| "vault material conflicts or is unavailable; retain backup and recover before retry",
    )?;
    // A concurrent API lifecycle request is harmless while workers are quiesced;
    // do not claim success if it changed the target's intent during preparation.
    let mut tx = pool.begin().await.map_err(|_| "database unavailable")?;
    let current: String =
        sqlx::query_scalar("SELECT status FROM platform_deployments WHERE id=$1 FOR UPDATE NOWAIT")
            .bind(deployment)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| "deployment is busy")?;
    if current != status {
        return Err("deployment intent changed; resume upgrade after lifecycle request completes");
    }
    worker
        .manifest(&lease, api_port, ui_port, false)
        .await
        .map_err(|_| "manifest reconciliation failed; rerun upgrade with retained key")?;
    reconcile_runtime(&worker, &payload).await?;
    tx.commit()
        .await
        .map_err(|_| "upgrade completion unavailable")?;
    guard
        .close()
        .await
        .map_err(|_| "maintenance connection unavailable")?;
    Ok(())
}

fn backup_root(deployment: Uuid) -> PathBuf {
    Path::new("/platform-config/vault-upgrade").join(deployment.to_string())
}

fn validate_inventory(
    data: &serde_json::Value,
    document: &serde_json::Value,
) -> Result<(), &'static str> {
    let metadata = &document["x-auth360-managed"];
    if metadata["owner"] != "auth360-platform-managed-v1"
        || metadata["installation"] != data["installation"]
        || metadata["images"] != data["images"]
    {
        return Err("installation or pinned-image ownership mismatch");
    }
    let record = metadata["records"]
        .as_array()
        .ok_or("managed records required")?
        .iter()
        .find(|record| record["id"] == data["deployment"])
        .ok_or("deployment missing from managed inventory")?;
    if record["retired"] != false || record["workspace"] != data["workspace"] {
        return Err("active owned deployment required");
    }
    let service = format!(
        "customer-{}-api",
        data["deployment"].as_str().ok_or("invalid deployment")?
    );
    let env = document["services"][service]["environment"]
        .as_object()
        .ok_or("API environment required")?;
    let vault: serde_json::Map<String, serde_json::Value> = env
        .iter()
        .filter(|(key, _)| key.starts_with("CUSTOMER_VAULT_"))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if !vault.is_empty()
        && serde_json::Value::Object(vault)
            != json!({
                "CUSTOMER_VAULT_BACKEND":"local_dev",
                "CUSTOMER_VAULT_ENCRYPTION_KEY_FILE":"/run/customer/vault-key"
            })
    {
        return Err("custom vault custody requires operator recovery");
    }
    Ok(())
}

fn save_snapshot(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|_| "snapshot unavailable")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "snapshot durability unavailable")?;
    std::fs::hard_link(&temporary, path).map_err(|_| "snapshot publication unavailable")?;
    std::fs::remove_file(temporary).map_err(|_| "snapshot cleanup unavailable")?;
    std::fs::File::open(path.parent().ok_or("snapshot directory required")?)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "snapshot durability unavailable")?;
    Ok(())
}

async fn preflight(worker: &Worker, data: &serde_json::Value) -> Result<(), &'static str> {
    let active = output(tokio::process::Command::new("docker").args([
        "ps",
        "-q",
        "--filter",
        &format!("label=com.docker.compose.project={}", worker.config.project),
        "--filter",
        "label=com.docker.compose.service=platform-worker",
        "--filter",
        "label=com.docker.compose.oneoff=False",
    ]))
    .await
    .map_err(|_| "worker inventory unavailable")?;
    if !active.is_empty() {
        return Err("stop regular platform workers before upgrading");
    }
    let document: serde_json::Value = serde_json::from_slice(
        &std::fs::read(worker.config.root.join("docker-compose.override.yml"))
            .map_err(|_| "managed inventory unavailable")?,
    )
    .map_err(|_| "invalid managed inventory")?;
    validate_inventory(data, &document)?;
    output(tokio::process::Command::new("docker").args([
        "run", "--rm", "--network", "none", "--entrypoint", "/bin/sh", worker.images.get("api").ok_or("API pin required")?, "-ec",
        "grep -aq CUSTOMER_VAULT_BACKEND /usr/local/bin/customer-identity-api && grep -aq CUSTOMER_VAULT_ENCRYPTION_KEY /usr/local/bin/customer-identity-api"
    ])).await.map_err(|_| "pinned customer API lacks vault support; review image compatibility before upgrading")?;
    let deployment = data["deployment"].as_str().ok_or("deployment required")?;
    let mut running = Vec::new();
    for role in ["db", "api", "mail", "ui"] {
        let service = format!("customer-{deployment}-{role}");
        let ids = output(tokio::process::Command::new("docker").args([
            "ps",
            "-aq",
            "--filter",
            &format!("label=com.docker.compose.project={}", worker.config.project),
            "--filter",
            &format!("label=com.docker.compose.service={service}"),
        ]))
        .await
        .map_err(|_| "runtime inventory unavailable")?;
        let text = String::from_utf8(ids).map_err(|_| "invalid runtime inventory")?;
        let ids: Vec<&str> = text.lines().collect();
        if ids.len() > 1 {
            return Err("ambiguous runtime ownership");
        }
        for id in ids {
            let state = output(tokio::process::Command::new("docker").args([
                "inspect",
                "--format",
                "{{.State.Running}}",
                id,
            ]))
            .await
            .map_err(|_| "runtime status unavailable")?;
            if state.starts_with(b"true") {
                running.push(service.clone());
            }
        }
    }
    if data["status"] == "stopped" && !running.is_empty() {
        return Err("stopped deployment has running resources; recover drift first");
    }
    let root = backup_root(Uuid::parse_str(deployment).map_err(|_| "invalid deployment")?);
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(&root).map_err(|_| "backup directory unavailable")?;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "backup permissions unavailable")?;
    let snapshot = root.join("runtime.json");
    if snapshot.exists() {
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(snapshot).map_err(|_| "snapshot unavailable")?)
                .map_err(|_| "invalid snapshot")?;
        for key in ["installation", "project", "deployment", "workspace"] {
            if saved[key] != data[key] {
                return Err("backup ownership mismatch");
            }
        }
    } else {
        let mut snapshot = data.clone();
        snapshot["running"] = json!(running);
        snapshot["manifest"] = document;
        save_snapshot(
            &root.join("runtime.json"),
            &serde_json::to_vec(&snapshot).map_err(|_| "invalid snapshot")?,
        )?;
    }
    Ok(())
}

async fn reconcile_runtime(worker: &Worker, data: &serde_json::Value) -> Result<(), &'static str> {
    let deployment = data["deployment"].as_str().ok_or("deployment required")?;
    let path = backup_root(Uuid::parse_str(deployment).map_err(|_| "invalid deployment")?)
        .join("runtime.json");
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).map_err(|_| "snapshot unavailable")?)
            .map_err(|_| "invalid snapshot")?;
    for key in ["installation", "project", "deployment", "workspace"] {
        if saved[key] != data[key] {
            return Err("snapshot ownership mismatch");
        }
    }
    let mut services = Vec::new();
    for value in saved["running"]
        .as_array()
        .ok_or("runtime snapshot required")?
    {
        let service = value.as_str().ok_or("invalid service snapshot")?;
        if service == format!("customer-{deployment}-db") {
            continue;
        }
        if !["api", "mail", "ui"]
            .iter()
            .any(|role| service == format!("customer-{deployment}-{role}"))
        {
            return Err("foreign service in snapshot");
        }
        services.push(service.to_owned());
    }
    if data["status"] == "stopped" || services.is_empty() {
        return Ok(());
    }
    output(
        worker
            .compose()
            .args(["rm", "--stop", "--force"])
            .args(&services),
    )
    .await
    .map_err(|_| "runtime stop failed; retain keys and rerun")?;
    output(
        worker
            .compose()
            .args(["up", "-d", "--no-build", "--no-deps"])
            .args(&services),
    )
    .await
    .map_err(|_| "runtime recreation failed; retain keys and rerun")?;
    for _ in 0..60 {
        let bytes = output(
            worker
                .compose()
                .args(["ps", "--format", "json"])
                .args(&services),
        )
        .await
        .map_err(|_| "runtime health unavailable")?;
        let text = String::from_utf8(bytes).map_err(|_| "invalid runtime health")?;
        let rows: Vec<serde_json::Value> = text
            .lines()
            .filter(|line| !line.is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()
            .map_err(|_| "invalid runtime health")?;
        if rows.len() == services.len()
            && rows
                .iter()
                .all(|row| row["State"] == "running" && row["Health"] == "healthy")
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err("runtime did not become healthy; retain keys and rerun")
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    #[test]
    fn independent_vault_key_is_canonical_and_purpose_separated() {
        let key = URL_SAFE_NO_PAD.encode([19; 32]);
        let mut material = BTreeMap::from([
            ("vault-key".into(), key.clone()),
            ("signing-key".into(), URL_SAFE_NO_PAD.encode([20; 32])),
        ]);
        assert!(validate_vault(&material).is_ok());
        material.insert("signing-key".into(), key);
        assert!(validate_vault(&material).is_err());
        for bad in [
            "",
            "malformed",
            &URL_SAFE_NO_PAD.encode([1; 31]),
            &URL_SAFE_NO_PAD.encode([1; 33]),
        ] {
            material.insert("vault-key".into(), bad.into());
            assert!(validate_vault(&material).is_err());
        }
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    fn inventory() -> (serde_json::Value, serde_json::Value) {
        let data = json!({"installation":"installation","deployment":"deployment","workspace":"workspace","images":{"api":"pin"}});
        let document = json!({"x-auth360-managed":{"owner":"auth360-platform-managed-v1","installation":"installation","images":{"api":"pin"},"records":[{"id":"deployment","workspace":"workspace","retired":false}]},"services":{"customer-deployment-api":{"environment":{}}}});
        (data, document)
    }

    #[test]
    fn inventory_requires_owned_target_and_preserves_custom_custody() {
        let (data, document) = inventory();
        assert!(validate_inventory(&data, &document).is_ok());
        for (field, value) in [
            ("installation", "foreign"),
            ("workspace", "foreign"),
            ("deployment", "missing"),
        ] {
            let mut wrong = data.clone();
            wrong[field] = json!(value);
            assert!(validate_inventory(&wrong, &document).is_err());
        }
        let mut custom = document.clone();
        custom["services"]["customer-deployment-api"]["environment"]["CUSTOMER_VAULT_BACKEND"] =
            json!("aws_kms");
        assert!(validate_inventory(&data, &custom).is_err());
        custom["services"]["customer-deployment-api"]["environment"] = json!({"CUSTOMER_VAULT_BACKEND":"local_dev","CUSTOMER_VAULT_ENCRYPTION_KEY_FILE":"/run/customer/vault-key"});
        assert!(validate_inventory(&data, &custom).is_ok());
    }

    #[test]
    fn recovery_snapshot_is_private_durable_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("vault-snapshot-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("encrypted");
        save_snapshot(&path, b"original encrypted bytes").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(save_snapshot(&path, b"replacement").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"original encrypted bytes");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
    async fn encrypted_material_reconciles_legacy_and_concurrent_calls() {
        use sqlx::{Connection, Executor, PgConnection};
        let url = std::env::var("PLATFORM_TEST_DATABASE_URL").expect("test database URL");
        let mut admin = PgConnection::connect(&url).await.unwrap();
        let name = format!("platform_vault_{}", Uuid::new_v4().simple());
        admin
            .execute(format!("CREATE DATABASE {name}").as_str())
            .await
            .unwrap();
        let (base, _) = url.rsplit_once('/').unwrap();
        let installation = Uuid::new_v4();
        let pool = crate::postgres::initialize(&format!("{base}/{name}"), installation)
            .await
            .unwrap();
        let root = std::env::temp_dir().join(format!("platform-vault-{}", Uuid::new_v4()));
        let config = Config {
            root: root.clone(),
            material: root.clone(),
            installation,
            project: "fixture".into(),
            encryption_keys: vec![[31; 32]],
        };
        let worker = Worker {
            kubernetes: None,
            smtp: crate::notification::MailDelivery::from_env(false).unwrap(),
            pool: pool.clone(),
            envelope: LocalSecretEnvelope::with_keys(&config.encryption_keys).unwrap(),
            random: HmacTokenProtector::new(&[31; 32]),
            passwords: Argon2PasswordVerifier::new(Default::default())
                .await
                .unwrap(),
            images: BTreeMap::new(),
            config,
        };
        let workspace = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team','Vault fixture')",
        )
        .bind(workspace)
        .execute(&pool)
        .await
        .unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        for (id, port) in [(first, 32000), (second, 32001)] {
            sqlx::query("INSERT INTO platform_deployments(workspace_id,id,name,product,administrator_identifier,status,desired_state,desired_version,api_port,ui_port) VALUES($1,$2,'Vault fixture','customer_identity','fixture@example.test','ready','running','local-v1',$3,$4)").bind(workspace).bind(id).bind(port).bind(port+1000).execute(&pool).await.unwrap();
        }
        let lease = Lease {
            id: Uuid::nil(),
            workspace_id: workspace,
            deployment_id: first,
            actor_id: Uuid::nil(),
            command: "create".into(),
            fence: 0,
            attempts: 0,
        };
        let initial = worker
            .protected_material(&lease, "fixture@example.test")
            .await
            .unwrap();
        let (a, b) = tokio::join!(
            worker.protected_material(&lease, "fixture@example.test"),
            worker.protected_material(&lease, "fixture@example.test")
        );
        assert_eq!(initial, a.unwrap());
        assert_eq!(initial, b.unwrap());
        let mut legacy = initial.clone();
        legacy.remove("vault-key");
        let protected = worker
            .envelope
            .seal(
                context(workspace, first, TokenPurpose::ProviderSecret),
                &serde_json::to_vec(&legacy).unwrap(),
            )
            .await
            .unwrap();
        sqlx::query(
            "UPDATE platform_deployment_secrets SET protected_config=$1 WHERE deployment_id=$2",
        )
        .bind(protected)
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();
        let upgraded = worker
            .protected_material(&lease, "fixture@example.test")
            .await
            .unwrap();
        for (key, value) in &legacy {
            assert_eq!(upgraded.get(key), Some(value));
        }
        assert!(validate_vault(&upgraded).is_ok());
        let another = Lease {
            deployment_id: second,
            command: lease.command.clone(),
            ..lease
        };
        let other = worker
            .protected_material(&another, "fixture@example.test")
            .await
            .unwrap();
        assert_ne!(other["vault-key"], upgraded["vault-key"]);
        // Simulate interruption after encrypted commit but before file publication.
        assert_eq!(
            upgraded,
            worker
                .protected_material(&lease, "fixture@example.test")
                .await
                .unwrap()
        );
        // A file-only key cannot be adopted or replaced during a legacy backfill.
        let mut legacy = upgraded.clone();
        legacy.remove("vault-key");
        let protected = worker
            .envelope
            .seal(
                context(workspace, first, TokenPurpose::ProviderSecret),
                &serde_json::to_vec(&legacy).unwrap(),
            )
            .await
            .unwrap();
        sqlx::query(
            "UPDATE platform_deployment_secrets SET protected_config=$1 WHERE deployment_id=$2",
        )
        .bind(&protected)
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();
        std::fs::create_dir_all(root.join(first.to_string())).unwrap();
        std::fs::write(root.join(first.to_string()).join("vault-key"), "untracked").unwrap();
        assert!(
            worker
                .protected_material(&lease, "fixture@example.test")
                .await
                .is_err()
        );
        let retained: Vec<u8> = sqlx::query_scalar(
            "SELECT protected_config FROM platform_deployment_secrets WHERE deployment_id=$1",
        )
        .bind(first)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(retained, protected);
        pool.close().await;
        admin
            .execute(format!("DROP DATABASE {name}").as_str())
            .await
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
