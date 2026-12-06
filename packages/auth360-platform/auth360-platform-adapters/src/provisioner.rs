//! Trusted local Docker worker. The API/UI never receive Docker access.
use crate::{
    deployments::Error,
    jobs::{self, Lease},
};
use identity_core_adapters::{
    envelope::LocalSecretEnvelope, opaque_token::HmacTokenProtector,
    password::Argon2PasswordVerifier,
};
use identity_core_application::{
    authentication::input::Password,
    ports::{
        authentication::PasswordEnrollment,
        envelope::{EnvelopeContext, SecretEnvelope},
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
    },
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use serde_json::json;
use sqlx::{Connection, PgPool};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

/// The worker's explicit, installation-bound runtime configuration.
pub struct Config {
    pub root: PathBuf,
    pub material: PathBuf,
    pub installation: Uuid,
    pub project: String,
    pub encryption_keys: Vec<[u8; 32]>,
}
struct Worker {
    pool: PgPool,
    config: Config,
    envelope: LocalSecretEnvelope,
    random: HmacTokenProtector,
    passwords: Argon2PasswordVerifier,
    images: BTreeMap<String, String>,
    kubernetes: Option<crate::kubernetes::Backend>,
    smtp: crate::notification::MailDelivery,
}
async fn output(command: &mut tokio::process::Command) -> Result<Vec<u8>, Error> {
    use tokio::io::AsyncReadExt;
    // Bound allocation while reading, not after an unbounded process output.
    let mut child = command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Error::Unavailable)?;
    let stdout = child.stdout.take().ok_or(Error::Unavailable)?;
    tokio::time::timeout(Duration::from_secs(90), async {
        let mut bytes = Vec::new();
        stdout
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| Error::Unavailable)?;
        if bytes.len() > 1024 * 1024 {
            let _ = child.kill().await;
            return Err(Error::Unavailable);
        }
        if !child
            .wait()
            .await
            .map_err(|_| Error::Unavailable)?
            .success()
        {
            return Err(Error::Unavailable);
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| Error::Unavailable)?
}

fn context(workspace: Uuid, deployment: Uuid, purpose: TokenPurpose) -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Management,
            subject: IdentityId::from_uuid(workspace),
            purpose,
        },
        record: IdentityId::from_uuid(deployment),
    }
}
fn validate_vault(material: &BTreeMap<String, String>) -> Result<(), Error> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let key = material.get("vault-key").ok_or(Error::Invalid)?;
    let decoded = URL_SAFE_NO_PAD.decode(key).map_err(|_| Error::Invalid)?;
    if decoded.len() != 32
        || URL_SAFE_NO_PAD.encode(&decoded) != *key
        || material
            .iter()
            .any(|(name, value)| name != "vault-key" && value == key)
    {
        return Err(Error::Conflict);
    }
    Ok(())
}
impl Worker {
    fn compose(&self) -> tokio::process::Command {
        let mut command = tokio::process::Command::new("docker");
        command
            .current_dir(&self.config.root)
            .env("COMPOSE_PROJECT_NAME", &self.config.project)
            .args(["compose"]);
        command
    }
    fn random(&self) -> Result<String, Error> {
        Ok(self
            .random
            .generate()
            .map_err(|_| Error::Unavailable)?
            .expose_secret()
            .to_owned())
    }
    async fn protected_material(
        &self,
        lease: &Lease,
        identifier: &str,
    ) -> Result<BTreeMap<String, String>, Error> {
        let mut tx = self.pool.begin().await.map_err(|_| Error::Unavailable)?;
        sqlx::query(
            "SELECT id FROM platform_deployments WHERE workspace_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(lease.workspace_id)
        .bind(lease.deployment_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        let encrypted:Option<Vec<u8>>=sqlx::query_scalar("SELECT protected_config FROM platform_deployment_secrets WHERE workspace_id=$1 AND deployment_id=$2").bind(lease.workspace_id).bind(lease.deployment_id).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut material: BTreeMap<String, String> = if let Some(encrypted) = encrypted {
            serde_json::from_slice(
                &self
                    .envelope
                    .open(
                        context(
                            lease.workspace_id,
                            lease.deployment_id,
                            TokenPurpose::ProviderSecret,
                        ),
                        &encrypted,
                    )
                    .await
                    .map_err(|_| Error::Unavailable)?,
            )
            .map_err(|_| Error::Unavailable)?
        } else {
            let mut values = BTreeMap::new();
            for name in [
                "database-password",
                "admin-session-key",
                "user-session-key",
                "challenge-key",
                "delivery-key",
                "signing-key",
                "ui-session-key",
            ] {
                values.insert(name.to_owned(), self.random()?);
            }
            let password = self.random()?;
            let hash = self
                .passwords
                .hash(&Password::new(password.clone()).map_err(|_| Error::Unavailable)?)
                .await
                .map_err(|_| Error::Unavailable)?;
            values.insert("bootstrap-verifier".into(), hash.expose_secret().into());
            values.insert("administrator-identifier".into(), identifier.into());
            let encrypted = self
                .envelope
                .seal(
                    context(
                        lease.workspace_id,
                        lease.deployment_id,
                        TokenPurpose::ProviderSecret,
                    ),
                    &serde_json::to_vec(&values).map_err(|_| Error::Unavailable)?,
                )
                .await
                .map_err(|_| Error::Unavailable)?;
            let handoff = self
                .envelope
                .seal(
                    context(
                        lease.workspace_id,
                        lease.deployment_id,
                        TokenPurpose::ClientSecret,
                    ),
                    password.as_bytes(),
                )
                .await
                .map_err(|_| Error::Unavailable)?;
            sqlx::query("INSERT INTO platform_deployment_secrets(workspace_id,deployment_id,protected_config,protected_handoff) VALUES($1,$2,$3,$4)").bind(lease.workspace_id).bind(lease.deployment_id).bind(encrypted).bind(handoff).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            values
        };
        let directory = self.config.material.join(lease.deployment_id.to_string());
        // A file without its encrypted record may already protect provider credentials.
        // Never replace or silently adopt it with a freshly generated key.
        if !material.contains_key("vault-key") && directory.join("vault-key").exists() {
            return Err(Error::Conflict);
        }
        if !material.contains_key("vault-key") {
            material.insert("vault-key".into(), self.random()?);
            validate_vault(&material)?;
            let encrypted = self
                .envelope
                .seal(
                    context(
                        lease.workspace_id,
                        lease.deployment_id,
                        TokenPurpose::ProviderSecret,
                    ),
                    &serde_json::to_vec(&material).map_err(|_| Error::Unavailable)?,
                )
                .await
                .map_err(|_| Error::Unavailable)?;
            sqlx::query("UPDATE platform_deployment_secrets SET protected_config=$3 WHERE workspace_id=$1 AND deployment_id=$2")
                .bind(lease.workspace_id).bind(lease.deployment_id).bind(encrypted)
                .execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        }
        validate_vault(&material)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(material)
    }
    async fn material(&self, lease: &Lease, identifier: &str) -> Result<(), Error> {
        let mut material = self.protected_material(lease, identifier).await?;
        if std::env::var("AUTH360_PLATFORM_MAIL_TRANSPORT").as_deref() == Ok("relay360") {
            let key = crate::config::setting_with(
                &|name| std::env::var(name).ok(),
                "AUTH360_PLATFORM_RELAY360_SERVICE_KEY",
            )
            .map_err(|_| Error::Invalid)?
            .ok_or(Error::Invalid)?;
            material.insert("relay360-service-key".into(), key);
        }
        let directory = self.config.material.join(lease.deployment_id.to_string());
        std::fs::create_dir_all(&directory).map_err(|_| Error::Unavailable)?;
        for (name, value) in material {
            if ![
                "database-password",
                "admin-session-key",
                "user-session-key",
                "challenge-key",
                "delivery-key",
                "signing-key",
                "ui-session-key",
                "bootstrap-verifier",
                "administrator-identifier",
                "vault-key",
                "relay360-service-key",
            ]
            .contains(&name.as_str())
            {
                return Err(Error::Unavailable);
            }
            let file = directory.join(&name);
            if file.exists() {
                if std::fs::read_to_string(&file).map_err(|_| Error::Unavailable)? != value {
                    return Err(Error::Conflict);
                }
                continue;
            }
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let temporary = directory.join(format!(".material-{}", Uuid::new_v4()));
            let mut output = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o400)
                .open(&temporary)
                .map_err(|_| Error::Unavailable)?;
            output
                .write_all(value.as_bytes())
                .map_err(|_| Error::Unavailable)?;
            output.sync_all().map_err(|_| Error::Unavailable)?;
            std::os::unix::fs::chown(
                &temporary,
                Some(if name == "ui-session-key" {
                    1000
                } else {
                    65532
                }),
                Some(65532),
            )
            .map_err(|_| Error::Unavailable)?;
            std::fs::hard_link(&temporary, &file).map_err(|_| Error::Unavailable)?;
            std::fs::remove_file(&temporary).map_err(|_| Error::Unavailable)?;
            std::fs::File::open(&directory)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| Error::Unavailable)?;
        }
        Ok(())
    }
    async fn manifest(
        &self,
        lease: &Lease,
        api_port: i32,
        ui_port: i32,
        retired: bool,
    ) -> Result<(), Error> {
        let data=serde_json::to_vec(&json!({"installation":self.config.installation,"images":self.images,"record":{"id":lease.deployment_id,"workspace":lease.workspace_id,"api_port":api_port,"ui_port":ui_port,"retired":retired,"vault":true}})).map_err(|_|Error::Unavailable)?;
        let mut child = tokio::process::Command::new("python3")
            .arg("/opt/auth360/compose_manifest.py")
            .env("AUTH360_COMPOSE_ROOT", &self.config.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| Error::Unavailable)?;
        child
            .stdin
            .take()
            .ok_or(Error::Unavailable)?
            .write_all(&data)
            .await
            .map_err(|_| Error::Unavailable)?;
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .map_err(|_| Error::Unavailable)?
            .map_err(|_| Error::Unavailable)?;
        if !status.success() {
            return Err(Error::Unavailable);
        }
        output(self.compose().args(["config", "--quiet"])).await?;
        Ok(())
    }
    async fn inspect_owned(&self, lease: &Lease, names: &[String]) -> Result<(), Error> {
        for name in names {
            let ids = output(tokio::process::Command::new("docker").args([
                "ps",
                "-aq",
                "--filter",
                &format!("label=com.docker.compose.project={}", self.config.project),
                "--filter",
                &format!("label=com.docker.compose.service={name}"),
            ]))
            .await?;
            for id in String::from_utf8(ids)
                .map_err(|_| Error::Unavailable)?
                .lines()
            {
                let labels = output(tokio::process::Command::new("docker").args([
                    "inspect",
                    "--format",
                    "{{json .Config.Labels}}",
                    id,
                ]))
                .await?;
                self.check_labels(lease, &labels)?;
                let role = name.rsplit('-').next().ok_or(Error::Invalid)?;
                let key = match role {
                    "db" => "database",
                    other => other,
                };
                let actual = output(tokio::process::Command::new("docker").args([
                    "inspect",
                    "--format",
                    "{{.Image}}",
                    id,
                ]))
                .await?;
                if String::from_utf8(actual)
                    .map_err(|_| Error::Unavailable)?
                    .trim()
                    != self.images.get(key).ok_or(Error::Invalid)?
                {
                    return Err(Error::Conflict);
                }
            }
        }
        for suffix in ["", "-edge"] {
            let name = format!(
                "{}_customer-{}{suffix}",
                self.config.project, lease.deployment_id
            );
            let ids = output(tokio::process::Command::new("docker").args([
                "network",
                "ls",
                "-q",
                "--filter",
                &format!("name=^{name}$"),
            ]))
            .await?;
            for id in String::from_utf8(ids)
                .map_err(|_| Error::Unavailable)?
                .lines()
            {
                let labels = output(tokio::process::Command::new("docker").args([
                    "network",
                    "inspect",
                    "--format",
                    "{{json .Labels}}",
                    id,
                ]))
                .await?;
                self.check_labels(lease, &labels)?;
            }
        }
        let volume = format!(
            "{}_customer-{}-data",
            self.config.project, lease.deployment_id
        );
        let existing = output(tokio::process::Command::new("docker").args([
            "volume",
            "ls",
            "--filter",
            &format!("name=^{volume}$"),
            "--format",
            "{{.Name}}",
        ]))
        .await?;
        if !existing.is_empty() {
            let labels = output(tokio::process::Command::new("docker").args([
                "volume",
                "inspect",
                "--format",
                "{{json .Labels}}",
                &volume,
            ]))
            .await?;
            self.check_labels(lease, &labels)?;
        }
        Ok(())
    }
    fn check_labels(&self, lease: &Lease, bytes: &[u8]) -> Result<(), Error> {
        let labels: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| Error::Unavailable)?;
        if labels["auth360.installation"] != self.config.installation.to_string()
            || labels["auth360.workspace"] != lease.workspace_id.to_string()
            || labels["auth360.deployment"] != lease.deployment_id.to_string()
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    async fn endpoints_ready(&self, api_port: i32, ui_port: i32) -> bool {
        let Ok(client) = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
        else {
            return false;
        };
        for port in [api_port, ui_port] {
            let response = client
                .get(format!("http://host.docker.internal:{port}/health/ready"))
                .header(reqwest::header::HOST, format!("localhost:{port}"))
                .send()
                .await;
            if !matches!(response, Ok(response) if response.status()==reqwest::StatusCode::OK) {
                return false;
            }
        }
        true
    }
    async fn observe_one(&self) -> Result<(), Error> {
        if let Some(kubernetes) = &self.kubernetes {
            return kubernetes
                .observe(&self.pool, self.config.installation)
                .await;
        }
        let candidate:Option<(Uuid,String,i64,i32,i32)>=sqlx::query_as("SELECT d.id,d.status,d.revision,d.api_port,d.ui_port FROM platform_deployments d WHERE d.status IN ('ready','stopped') AND (d.observed_at IS NULL OR d.observed_at<now()-interval '30 seconds') ORDER BY d.observed_at NULLS FIRST,d.id LIMIT 1").fetch_optional(&self.pool).await.map_err(|_|Error::Unavailable)?;
        let Some((id, status, revision, api_port, ui_port)) = candidate else {
            return Ok(());
        };
        let lease:Lease=sqlx::query_as("SELECT id,workspace_id,deployment_id,actor_id,command,fence,attempts FROM platform_jobs WHERE deployment_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1").bind(id).fetch_one(&self.pool).await.map_err(|_|Error::Unavailable)?;
        let names: Vec<String> = ["db", "api", "mail", "ui"]
            .into_iter()
            .map(|role| format!("customer-{id}-{role}"))
            .collect();
        self.inspect_owned(&lease, &names).await?;
        let bytes = output(
            self.compose()
                .args(["ps", "--all", "--format", "json"])
                .args(&names),
        )
        .await?;
        let text = String::from_utf8(bytes).map_err(|_| Error::Unavailable)?;
        let rows: Vec<serde_json::Value> = text
            .lines()
            .filter(|line| !line.is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Unavailable)?;
        let matches = rows.len() == 4
            && rows.iter().all(|row| {
                if status == "ready" {
                    row["State"] == "running" && row["Health"] == "healthy"
                } else {
                    row["State"] == "exited"
                }
            });
        let matches =
            matches && (status == "stopped" || self.endpoints_ready(api_port, ui_port).await);
        sqlx::query("UPDATE platform_deployments SET observed_at=now(),status=CASE WHEN $4 THEN status ELSE 'failed' END,stage=CASE WHEN $4 THEN stage ELSE 'runtime_drift' END,safe_error=CASE WHEN $4 THEN NULL ELSE 'runtime_drift' END,revision=revision+CASE WHEN $4 THEN 0 ELSE 1 END,updated_at=now() WHERE id=$1 AND revision=$2 AND status=$3").bind(id).bind(revision).bind(status).bind(matches).execute(&self.pool).await.map_err(|_|Error::Unavailable)?;
        Ok(())
    }
    async fn execute(&self, lease: &Lease) -> Result<(), Error> {
        let (identifier,api_port,ui_port):(String,i32,i32)=sqlx::query_as("SELECT administrator_identifier,api_port,ui_port FROM platform_deployments WHERE workspace_id=$1 AND id=$2").bind(lease.workspace_id).bind(lease.deployment_id).fetch_one(&self.pool).await.map_err(|_|Error::Unavailable)?;
        jobs::renew(&self.pool, lease).await?;
        jobs::admit(&self.pool, lease).await?;
        jobs::stage(&self.pool, lease, "preparing_secrets").await?;
        if let Some(kubernetes) = &self.kubernetes {
            let material = self.protected_material(lease, &identifier).await?;
            return kubernetes
                .execute(&self.pool, lease, self.config.installation, material)
                .await;
        }
        self.material(lease, &identifier).await?;
        jobs::stage(&self.pool, lease, "registering_compose").await?;
        self.manifest(lease, api_port, ui_port, false).await?;
        let names: Vec<String> = ["db", "api", "mail", "ui"]
            .into_iter()
            .map(|role| format!("customer-{}-{role}", lease.deployment_id))
            .collect();
        self.inspect_owned(lease, &names).await?;
        jobs::renew(&self.pool, lease).await?;
        match lease.command.as_str() {
            "stop" => {
                jobs::stage(&self.pool, lease, "stopping_containers").await?;
                output(self.compose().arg("stop").args(&names)).await?;
            }
            "retire" => {
                jobs::stage(&self.pool, lease, "retiring_runtime").await?;
                output(
                    self.compose()
                        .args(["rm", "--stop", "--force"])
                        .args(&names),
                )
                .await?;
                self.manifest(lease, api_port, ui_port, true).await?;
            }
            "create" | "retry" | "start" => {
                jobs::stage(&self.pool, lease, "starting_containers").await?;
                let mut start = self.compose();
                start.args(["up", "-d", "--no-build"]);
                // A failed Docker port bind can leave only some network endpoints attached.
                // Retry and Start establish fresh runtime endpoints; named data and secret volumes remain.
                if matches!(lease.command.as_str(), "retry" | "start") || lease.attempts > 1 {
                    start.arg("--force-recreate");
                }
                output(start.args(&names)).await?;
                jobs::renew(&self.pool, lease).await?;
                jobs::stage(&self.pool, lease, "waiting_for_health").await?;
                let mut ready = false;
                for _ in 0..30 {
                    let bytes =
                        output(self.compose().args(["ps", "--format", "json"]).args(&names))
                            .await?;
                    let text = String::from_utf8(bytes).map_err(|_| Error::Unavailable)?;
                    let rows: Result<Vec<serde_json::Value>, _> = text
                        .lines()
                        .filter(|line| !line.is_empty())
                        .map(serde_json::from_str)
                        .collect();
                    let rows = rows.map_err(|_| Error::Unavailable)?;
                    if rows.len() == 4
                        && rows
                            .iter()
                            .all(|row| row["State"] == "running" && row["Health"] == "healthy")
                    {
                        ready = self.endpoints_ready(api_port, ui_port).await;
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                if !ready {
                    return Err(Error::Unavailable);
                }
                self.inspect_owned(lease, &names).await?;
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
}
async fn images(path: &Path) -> Result<BTreeMap<String, String>, Error> {
    if path.exists() {
        return serde_json::from_slice(&std::fs::read(path).map_err(|_| Error::Unavailable)?)
            .map_err(|_| Error::Unavailable);
    }
    let mut images = BTreeMap::new();
    for (name, reference) in [
        ("api", "auth360-customer-api:local"),
        ("ui", "auth360-customer-ui:local"),
        ("mail", "axllent/mailpit:v1.27.8"),
        ("database", "postgres:17-alpine"),
    ] {
        let bytes = output(
            tokio::process::Command::new("docker")
                .args(["image", "inspect", "--format", "{{.Id}}", reference]),
        )
        .await?;
        images.insert(
            name.to_owned(),
            String::from_utf8(bytes)
                .map_err(|_| Error::Unavailable)?
                .trim()
                .to_owned(),
        );
    }
    use std::io::Write;
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|_| Error::Unavailable)?;
    file.write_all(&serde_json::to_vec(&images).map_err(|_| Error::Unavailable)?)
        .map_err(|_| Error::Unavailable)?;
    file.sync_all().map_err(|_| Error::Unavailable)?;
    match std::fs::hard_link(&temporary, path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(&temporary).map_err(|_| Error::Unavailable)?;
            return serde_json::from_slice(&std::fs::read(path).map_err(|_| Error::Unavailable)?)
                .map_err(|_| Error::Unavailable);
        }
        Err(_) => {
            let _ = std::fs::remove_file(&temporary);
            return Err(Error::Unavailable);
        }
    }
    std::fs::remove_file(&temporary).map_err(|_| Error::Unavailable)?;
    std::fs::File::open(path.parent().ok_or(Error::Unavailable)?)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| Error::Unavailable)?;
    Ok(images)
}
/// Run two bounded execution lanes plus independent readiness observation.
/// Shared database admission caps all worker processes at two leases.
pub async fn run(pool: PgPool, config: Config) -> Result<(), Error> {
    if !config
        .project
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        || config.project.is_empty()
    {
        return Err(Error::Invalid);
    }
    let _maintenance = vault_upgrade::worker_guard(&pool).await?;
    let kubernetes = crate::config::kubernetes()
        .map_err(|_| Error::Invalid)?
        .map(crate::kubernetes::Backend::new)
        .transpose()?;
    let backend: String =
        sqlx::query_scalar("SELECT backend FROM platform_runtime WHERE singleton")
            .fetch_one(&pool)
            .await
            .map_err(|_| Error::Unavailable)?;
    if (backend == "kubernetes") != kubernetes.is_some() {
        return Err(Error::Conflict);
    }
    if let Some(kubernetes) = &kubernetes {
        let profiles: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM platform_custody_profiles")
            .fetch_all(&pool)
            .await
            .map_err(|_| Error::Unavailable)?;
        if profiles.len() != kubernetes.config.profiles.len()
            || profiles
                .iter()
                .any(|id| !kubernetes.config.profiles.contains_key(id))
        {
            return Err(Error::Conflict);
        }
    }
    let images = if kubernetes.is_some() {
        BTreeMap::new()
    } else {
        images(Path::new("/platform-config/image-manifest.json")).await?
    };
    let worker = Worker {
        envelope: LocalSecretEnvelope::with_keys(&config.encryption_keys)
            .map_err(|_| Error::Unavailable)?,
        random: HmacTokenProtector::new(config.encryption_keys.first().ok_or(Error::Invalid)?),
        passwords: Argon2PasswordVerifier::new(Default::default())
            .await
            .map_err(|_| Error::Unavailable)?,
        images,
        smtp: crate::notification::MailDelivery::from_env(kubernetes.is_some())?,
        kubernetes,
        pool,
        config,
    };
    tokio::try_join!(lane(&worker), lane(&worker), health(&worker))?;
    Ok(())
}
async fn health(worker: &Worker) -> Result<(), Error> {
    loop {
        let database = sqlx::query("SELECT 1").execute(&worker.pool).await.is_ok();
        let docker = if let Some(kubernetes) = &worker.kubernetes {
            kubernetes.healthy().await
        } else {
            output(tokio::process::Command::new("docker").args(["info", "--format", "{{.ID}}"]))
                .await
                .is_ok()
        };
        let _ = std::fs::write(
            "/tmp/auth360-worker-health",
            if database && docker {
                "ready"
            } else {
                "unavailable"
            },
        );
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}
async fn lane(worker: &Worker) -> Result<(), Error> {
    let id = Uuid::new_v4();
    loop {
        if worker.observe_one().await.is_err() {
            eprintln!("platform_observation unavailable");
        }
        if crate::notification::deliver(&worker.pool, &worker.envelope, &worker.smtp)
            .await
            .is_err()
        {
            eprintln!("platform_notification retry_pending");
        }
        match jobs::claim(&worker.pool, id).await {
            Ok(Some(lease)) => {
                let mut guard = worker
                    .pool
                    .acquire()
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .detach();
                let locked: bool =
                    sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1,360))")
                        .bind(lease.deployment_id.to_string())
                        .fetch_one(&mut guard)
                        .await
                        .map_err(|_| Error::Unavailable)?;
                if !locked {
                    drop(guard);
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
                let started = std::time::Instant::now();
                let succeeded = worker.execute(&lease).await.is_ok();
                crate::telemetry::record("platform.job", lease.id, succeeded, started.elapsed());
                let _ = sqlx::query("SELECT pg_advisory_unlock(hashtextextended($1,360))")
                    .bind(lease.deployment_id.to_string())
                    .execute(&mut guard)
                    .await;
                // Close rather than pool a session if unlock failed.
                let _ = guard.close().await;
                let committed = jobs::finish(&worker.pool, &lease, succeeded).await.is_ok();
                eprintln!(
                    "platform_job job_id={} deployment_id={} attempt={} result={} committed={committed}",
                    lease.id,
                    lease.deployment_id,
                    lease.attempts,
                    if succeeded { "succeeded" } else { "failed" }
                );
            }
            Ok(None) => tokio::time::sleep(Duration::from_secs(2)).await,
            Err(_) => {
                eprintln!("platform_worker unavailable");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

mod vault_upgrade;
pub use vault_upgrade::upgrade_vault;
