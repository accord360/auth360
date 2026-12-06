//! Dedicated managed namespace backend; static platform ownership remains with Argo.
mod client;
mod manifests;
use crate::{
    deployments::Error,
    jobs::{self, Lease},
};
use client::{Kubernetes, dns_label};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::collections::BTreeMap;
use uuid::Uuid;
/// Operator-supplied profile, secret-bearing and deliberately not Debug/Serialize.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub endpoint: String,
    pub domain: Uuid,
    pub signing_key: Uuid,
    pub wrapping_key: Uuid,
    pub vault_key: Uuid,
    pub certificate_file: String,
    pub private_key_file: String,
    pub backup_secret: String,
    pub backup_destination: String,
}
/// Independently provisioned private sending service; key is read only from a file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    pub endpoint: String,
    pub sender_id: String,
    pub service_key_file: String,
    /// Exact private API IPv4 address permitted by the generated network policy.
    pub egress_cidr: String,
}
impl RelayConfig {
    fn validate(&self) -> Result<(), Error> {
        let endpoint = url::Url::parse(&self.endpoint).map_err(|_| Error::Invalid)?;
        if endpoint.port_or_known_default() != Some(443)
            || !self.egress_cidr.ends_with("/32")
            || self
                .egress_cidr
                .trim_end_matches("/32")
                .parse::<std::net::Ipv4Addr>()
                .is_err()
        {
            return Err(Error::Invalid);
        }
        let key = client::read(std::path::Path::new(&self.service_key_file))?;
        let service_key = String::from_utf8(key)
            .map_err(|_| Error::Invalid)?
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        identity_core_adapters::relay_mail::RelayClient::new(
            identity_core_adapters::relay_mail::RelaySettings {
                endpoint: self.endpoint.clone(),
                sender_id: self.sender_id.clone(),
                service_key,
                local: false,
            },
        )
        .map_err(|_| Error::Invalid)?;
        Ok(())
    }
}
/// Fixed worker templates and scoped custody files; never accepted from HTTP.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub namespace: String,
    pub ingress_class: String,
    pub cluster_issuer: String,
    pub storage_class: String,
    pub api_image: String,
    pub ui_image: String,
    pub postgres_image: String,
    pub registry_secret: String,
    pub profiles: BTreeMap<Uuid, Profile>,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default)]
    pub smtp_port: u16,
    #[serde(default)]
    pub smtp_security: String,
    #[serde(default)]
    pub smtp_from: String,
    #[serde(default)]
    pub smtp_username_file: String,
    #[serde(default)]
    pub smtp_password_file: String,
    #[serde(default)]
    pub relay360: Option<RelayConfig>,
    pub backup_endpoint: String,
    pub sales_genie_deployment: Option<Uuid>,
}
impl Config {
    /// Fail startup before leases if templates, profiles or credentials are incomplete.
    pub fn validate(&self) -> Result<(), Error> {
        for value in [
            &self.namespace,
            &self.ingress_class,
            &self.cluster_issuer,
            &self.storage_class,
            &self.registry_secret,
        ] {
            if !dns_label(value) {
                return Err(Error::Invalid);
            }
        }
        for image in [&self.api_image, &self.ui_image, &self.postgres_image] {
            if !immutable_image(image) {
                return Err(Error::Invalid);
            }
        }
        if self.profiles.len() > 100
            || !postgres_image(&self.postgres_image)
            || !self.backup_endpoint.starts_with("https://")
        {
            return Err(Error::Invalid);
        }
        let mut keys = std::collections::HashSet::new();
        let mut backups = std::collections::HashSet::new();
        let mut buckets = std::collections::HashSet::new();
        for (id, p) in &self.profiles {
            let bucket = backup_bucket(&p.backup_destination).ok_or(Error::Invalid)?;
            if !buckets.insert(bucket)
                || !backups.insert(&p.backup_secret)
                || !dns_label(&p.backup_secret)
                || id.is_nil()
                || p.domain.is_nil()
                || identity_core_adapters::ovh_kms::OvhHttp::endpoint(&p.endpoint).is_err()
            {
                return Err(Error::Invalid);
            }
            for key in [p.signing_key, p.wrapping_key, p.vault_key] {
                if key.is_nil() || !keys.insert((p.domain, key)) {
                    return Err(Error::Invalid);
                }
            }
            for file in [&p.certificate_file, &p.private_key_file] {
                let _ = client::read(std::path::Path::new(file))?;
            }
        }
        if let Some(relay) = &self.relay360 {
            if !self.smtp_host.is_empty()
                || !self.smtp_security.is_empty()
                || self.smtp_port != 0
                || !self.smtp_from.is_empty()
                || !self.smtp_username_file.is_empty()
                || !self.smtp_password_file.is_empty()
            {
                return Err(Error::Invalid);
            }
            relay.validate()?;
        } else {
            if !matches!(self.smtp_security.as_str(), "tls" | "starttls")
                || self.smtp_port == 0
                || self.smtp_host.is_empty()
                || !self.smtp_from.contains('@')
            {
                return Err(Error::Invalid);
            }
            for file in [&self.smtp_username_file, &self.smtp_password_file] {
                let _ = client::read(std::path::Path::new(file))?;
            }
        }
        Ok(())
    }
}
/// A canonical bucket identity; prefixes never make a shared bucket independent.
fn backup_bucket(value: &str) -> Option<String> {
    let rest = value.strip_prefix("s3://")?;
    if rest
        .split('/')
        .skip(1)
        .any(|part| matches!(part, "." | "..") || part.contains('%'))
    {
        return None;
    }
    let parsed = url::Url::parse(value).ok()?;
    let bucket = parsed.host_str()?;
    if !(3..=63).contains(&bucket.len())
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || bucket.parse::<std::net::Ipv4Addr>().is_ok()
        || bucket.contains("..")
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        || !bucket.as_bytes().first()?.is_ascii_alphanumeric()
        || !bucket.as_bytes().last()?.is_ascii_alphanumeric()
        || rest.split('/').next()? != bucket
    {
        return None;
    }
    Some(bucket.to_owned())
}

/// CNPG needs a numeric PostgreSQL version tag even when a digest pins content.
fn postgres_image(value: &str) -> bool {
    immutable_image(value)
        && value.split_once("@sha256:").is_some_and(|(name, _)| {
            name.rsplit('/')
                .next()
                .and_then(|part| part.rsplit_once(':'))
                .is_some_and(|(_, tag)| {
                    let version = tag.split('-').next().unwrap_or_default();
                    let parts: Vec<_> = version.split('.').collect();
                    !parts.is_empty()
                        && parts.len() <= 2
                        && parts
                            .iter()
                            .all(|part| !part.is_empty() && part.parse::<u32>().is_ok())
                })
        })
}

fn custody_identity(config: &Config, custody: &Profile) -> Value {
    json!({"namespace":config.namespace,"storage_class":config.storage_class,"domain":custody.domain,"endpoint":custody.endpoint,"wrapping_key":custody.wrapping_key,"signing_key":custody.signing_key,"vault_key":custody.vault_key,"backup_secret":custody.backup_secret,"backup_destination":custody.backup_destination,"backup_endpoint":config.backup_endpoint})
}

/// Require OCI content digests, never local image IDs or mutable tags.
pub fn immutable_image(value: &str) -> bool {
    value.split_once("@sha256:").is_some_and(|(name, digest)| {
        name.contains('/')
            && !name.contains(char::is_whitespace)
            && digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
pub(super) struct Backend {
    pub config: Config,
    pub client: Kubernetes,
}
impl Backend {
    pub fn new(config: Config) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            client: Kubernetes::connect(&config.namespace)?,
            config,
        })
    }
    fn owned(
        &self,
        value: &Value,
        installation: Uuid,
        lease: &Lease,
        fence: i64,
    ) -> Result<(), Error> {
        let labels = &value["metadata"]["labels"];
        let old = value["metadata"]["annotations"]["auth360.io/fence"]
            .as_str()
            .and_then(|v| v.parse::<i64>().ok())
            .ok_or(Error::Conflict)?;
        if labels["auth360.io/installation"] != installation.to_string()
            || labels["auth360.io/workspace"] != lease.workspace_id.to_string()
            || labels["auth360.io/deployment"] != lease.deployment_id.to_string()
            || old > fence
            || value["metadata"]["namespace"] != self.config.namespace
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    async fn apply(
        &self,
        pool: &PgPool,
        lease: &Lease,
        installation: Uuid,
        fence: i64,
        mut desired: Value,
    ) -> Result<(), Error> {
        let kind = desired["kind"].as_str().ok_or(Error::Invalid)?.to_owned();
        let name = desired["metadata"]["name"]
            .as_str()
            .ok_or(Error::Invalid)?
            .to_owned();
        jobs::renew(pool, lease).await?;
        let prior = self
            .client
            .request(Method::GET, &kind, Some(&name), None)
            .await?;
        if let Some(prior) = prior {
            self.owned(&prior, installation, lease, fence)?;
            if kind == "Secret" {
                // Immutable credentials cannot be silently replaced, including on retry.
                if prior["data"] != desired["data"] || prior["type"] != desired["type"] {
                    return Err(Error::Conflict);
                }
                return Ok(());
            }
            let desired_labels = desired["metadata"]["labels"].clone();
            let desired_annotations = desired["metadata"]["annotations"].clone();
            desired["metadata"] = prior["metadata"].clone();
            for (name, value) in desired_labels.as_object().ok_or(Error::Invalid)? {
                desired["metadata"]["labels"][name] = value.clone();
            }
            for (name, value) in desired_annotations.as_object().ok_or(Error::Invalid)? {
                desired["metadata"]["annotations"][name] = value.clone();
            }
            if kind == "Service" {
                for key in ["clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy"] {
                    if let Some(v) = prior["spec"].get(key) {
                        desired["spec"][key] = v.clone();
                    }
                }
            }
            jobs::renew(pool, lease).await?;
            self.client
                .request(Method::PUT, &kind, Some(&name), Some(&desired))
                .await?
                .ok_or(Error::Unavailable)?;
        } else {
            jobs::renew(pool, lease).await?;
            self.client
                .request(Method::POST, &kind, None, Some(&desired))
                .await?
                .ok_or(Error::Unavailable)?;
        }
        Ok(())
    }
    pub async fn execute(
        &self,
        pool: &PgPool,
        lease: &Lease,
        installation: Uuid,
        material: BTreeMap<String, String>,
    ) -> Result<(), Error> {
        let (profile,api_origin,ui_origin,base):(Uuid,String,String,String)=sqlx::query_as("SELECT custody_profile,api_origin,ui_origin,ui_base_path FROM platform_deployments WHERE workspace_id=$1 AND id=$2 AND backend='kubernetes'").bind(lease.workspace_id).bind(lease.deployment_id).fetch_one(pool).await.map_err(|_|Error::Conflict)?;
        let fence:i64=sqlx::query_scalar("SELECT effect_fence*10+fence FROM platform_jobs WHERE id=$1 AND fence=$2 AND status='leased' AND lease_until>now()").bind(lease.id).bind(lease.fence).fetch_one(pool).await.map_err(|_|Error::Conflict)?;
        let custody = self.config.profiles.get(&profile).ok_or(Error::Conflict)?;
        let identity = custody_identity(&self.config, custody);
        sqlx::query("UPDATE platform_deployments SET custody_identity=$3 WHERE workspace_id=$1 AND id=$2 AND custody_identity IS NULL AND EXISTS(SELECT 1 FROM platform_jobs WHERE id=$4 AND fence=$5 AND status='leased' AND lease_until>now())").bind(lease.workspace_id).bind(lease.deployment_id).bind(&identity).bind(lease.id).bind(lease.fence).execute(pool).await.map_err(|_|Error::Unavailable)?;
        let stored: Option<Value> = sqlx::query_scalar(
            "SELECT custody_identity FROM platform_deployments WHERE workspace_id=$1 AND id=$2",
        )
        .bind(lease.workspace_id)
        .bind(lease.deployment_id)
        .fetch_one(pool)
        .await
        .map_err(|_| Error::Unavailable)?;
        if stored.as_ref() != Some(&identity) {
            return Err(Error::Conflict);
        }
        let resources = manifests::render(
            &self.config,
            installation,
            lease,
            fence,
            profile,
            &api_origin,
            &ui_origin,
            &base,
            &material,
        )?;
        for desired in resources {
            let kind = desired["kind"].as_str().unwrap();
            if lease.command == "retire" && matches!(kind, "Ingress" | "Service" | "Deployment") {
                let name = desired["metadata"]["name"].as_str().unwrap();
                jobs::renew(pool, lease).await?;
                if let Some(prior) = self
                    .client
                    .request(Method::GET, kind, Some(name), None)
                    .await?
                {
                    self.owned(&prior, installation, lease, fence)?;
                    jobs::renew(pool, lease).await?;
                    let precondition = json!({"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":prior["metadata"]["uid"],"resourceVersion":prior["metadata"]["resourceVersion"]}});
                    self.client
                        .request(Method::DELETE, kind, Some(name), Some(&precondition))
                        .await?;
                }
            } else {
                self.apply(pool, lease, installation, fence, desired)
                    .await?;
            }
        }
        for _ in 0..30 {
            jobs::renew(pool, lease).await?;
            if self.ready(pool, lease, installation, fence).await? {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        Err(Error::Unavailable)
    }
    pub async fn ready(
        &self,
        pool: &PgPool,
        lease: &Lease,
        installation: Uuid,
        fence: i64,
    ) -> Result<bool, Error> {
        let prefix = format!("ci-{}", lease.deployment_id);
        let running = !matches!(lease.command.as_str(), "stop" | "retire");
        let db = self
            .client
            .request(Method::GET, "Cluster", Some(&format!("{prefix}-db")), None)
            .await?
            .ok_or(Error::Unavailable)?;
        self.owned(&db, installation, lease, fence)?;
        let Some(conditions) = db["status"]["conditions"].as_array() else {
            return Ok(false);
        };
        let dbready = conditions.iter().any(|c| {
            c["type"]
                == if running {
                    "Ready"
                } else {
                    "cnpg.io/hibernation"
                }
                && c["status"] == "True"
        });
        if !dbready {
            return Ok(false);
        }
        for role in ["api", "ui"] {
            let deployment = self
                .client
                .request(
                    Method::GET,
                    "Deployment",
                    Some(&format!("{prefix}-{role}")),
                    None,
                )
                .await?;
            if lease.command == "retire" {
                if deployment.is_some() {
                    return Ok(false);
                }
                continue;
            }
            let deployment = deployment.ok_or(Error::Unavailable)?;
            self.owned(&deployment, installation, lease, fence)?;
            if deployment["status"]["observedGeneration"]
                .as_i64()
                .unwrap_or(0)
                < deployment["metadata"]["generation"].as_i64().unwrap_or(1)
            {
                return Ok(false);
            }
            if running {
                if deployment["status"]["readyReplicas"] != 1
                    || deployment["status"]["updatedReplicas"] != 1
                {
                    return Ok(false);
                }
            } else if deployment["status"]["replicas"].as_i64().unwrap_or(0) != 0 {
                return Ok(false);
            }
        }
        for (kind, suffixes) in [
            (
                "NetworkPolicy",
                vec!["api-isolation", "ui-isolation", "db-isolation"],
            ),
            ("CiliumNetworkPolicy", vec!["db-control"]),
            ("Secret", vec!["material", "database"]),
            ("ScheduledBackup", vec!["backup"]),
        ] {
            for suffix in suffixes {
                let value = self
                    .client
                    .request(Method::GET, kind, Some(&format!("{prefix}-{suffix}")), None)
                    .await?
                    .ok_or(Error::Unavailable)?;
                self.owned(&value, installation, lease, fence)?;
            }
        }
        if lease.command != "retire" {
            for kind in ["Service", "Ingress"] {
                for role in ["api", "ui"] {
                    let value = self
                        .client
                        .request(Method::GET, kind, Some(&format!("{prefix}-{role}")), None)
                        .await?
                        .ok_or(Error::Unavailable)?;
                    self.owned(&value, installation, lease, fence)?;
                }
            }
        }
        if running {
            #[cfg(test)]
            if self.client.is_fixture() {
                return Ok(true);
            }
            let (api,ui,base):(String,String,String)=sqlx::query_as("SELECT api_origin,ui_origin,ui_base_path FROM platform_deployments WHERE workspace_id=$1 AND id=$2").bind(lease.workspace_id).bind(lease.deployment_id).fetch_one(pool).await.map_err(|_|Error::Unavailable)?;
            let client = reqwest::Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(3))
                .build()
                .map_err(|_| Error::Unavailable)?;
            for url in [
                format!("{api}/health/ready"),
                format!("{ui}{base}/health/ready"),
            ] {
                if !client
                    .get(url)
                    .send()
                    .await
                    .is_ok_and(|response| response.status() == reqwest::StatusCode::OK)
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    pub async fn healthy(&self) -> bool {
        self.client
            .request(
                Method::GET,
                "Secret",
                Some("auth360-worker-readiness"),
                None,
            )
            .await
            .is_ok()
    }
}

impl Backend {
    pub async fn observe(&self, pool: &PgPool, installation: Uuid) -> Result<(), Error> {
        let candidate:Option<(Uuid,String,i64)>=sqlx::query_as("SELECT id,status,revision FROM platform_deployments WHERE backend='kubernetes' AND status IN ('ready','stopped') AND (observed_at IS NULL OR observed_at<now()-interval '30 seconds') ORDER BY observed_at NULLS FIRST,id LIMIT 1").fetch_optional(pool).await.map_err(|_|Error::Unavailable)?;
        let Some((id, status, revision)) = candidate else {
            return Ok(());
        };
        let lease:Lease=sqlx::query_as("SELECT id,workspace_id,deployment_id,actor_id,command,fence,attempts FROM platform_jobs WHERE deployment_id=$1 ORDER BY effect_fence DESC LIMIT 1").bind(id).fetch_one(pool).await.map_err(|_|Error::Unavailable)?;
        let fence: i64 =
            sqlx::query_scalar("SELECT effect_fence*10+fence FROM platform_jobs WHERE id=$1")
                .bind(lease.id)
                .fetch_one(pool)
                .await
                .map_err(|_| Error::Unavailable)?;
        let ready = self
            .ready(pool, &lease, installation, fence)
            .await
            .unwrap_or(false);
        sqlx::query("UPDATE platform_deployments SET observed_at=now(),status=CASE WHEN $4 THEN status ELSE 'failed' END,stage=CASE WHEN $4 THEN stage ELSE 'runtime_drift' END,safe_error=CASE WHEN $4 THEN NULL ELSE 'runtime_drift' END,revision=revision+CASE WHEN $4 THEN 0 ELSE 1 END,updated_at=now() WHERE id=$1 AND revision=$2 AND status=$3").bind(id).bind(revision).bind(status).bind(ready).execute(pool).await.map_err(|_|Error::Unavailable)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
