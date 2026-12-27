//! Controlled API fixtures. They do not claim live Cilium/CNPG acceptance.
use super::*;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
struct Fixture {
    origin: String,
    objects: Arc<Mutex<HashMap<String, Value>>>,
    requests: Arc<Mutex<Vec<(String, String, Value)>>>,
    task: tokio::task::JoinHandle<()>,
    directory: std::path::PathBuf,
    fail_at: Arc<std::sync::atomic::AtomicUsize>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
impl Fixture {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let objects = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let requests = Arc::new(Mutex::new(vec![]));
        let fail_at = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
        let (store, log, faults) = (objects.clone(), requests.clone(), fail_at.clone());
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let (store, log, faults) = (store.clone(), log.clone(), faults.clone());
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    let header_end = loop {
                        let mut chunk = [0; 4096];
                        let n = socket.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&chunk[..n]);
                        if let Some(i) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                            break i + 4;
                        }
                        assert!(bytes.len() < 65536);
                    };
                    let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
                    assert!(
                        headers
                            .to_lowercase()
                            .contains("authorization: bearer fixture-token")
                    );
                    let first = headers
                        .lines()
                        .next()
                        .unwrap()
                        .split_whitespace()
                        .collect::<Vec<_>>();
                    let method = first[0].to_owned();
                    let path = first[1].to_owned();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    while bytes.len() < header_end + length {
                        let mut chunk = [0; 4096];
                        let n = socket.read(&mut chunk).await.unwrap();
                        assert!(n > 0);
                        bytes.extend_from_slice(&chunk[..n]);
                    }
                    let mut body = if length > 0 {
                        serde_json::from_slice::<Value>(&bytes[header_end..header_end + length])
                            .unwrap()
                    } else {
                        Value::Null
                    };
                    if path.ends_with("/timeout") {
                        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    }
                    let (status, result) = {
                        let mut store = store.lock().unwrap();
                        log.lock()
                            .unwrap()
                            .push((method.clone(), path.clone(), body.clone()));
                        if log.lock().unwrap().len()
                            == faults.load(std::sync::atomic::Ordering::Relaxed)
                        {
                            (500, json!({"message":"redacted-provider-canary"}))
                        } else {
                            match method.as_str() {
                                "GET" => match store.get(&path) {
                                    Some(v) => {
                                        let mut v = v.clone();
                                        if v["kind"] == "Cluster" {
                                            let stopped = v["metadata"]["annotations"]["cnpg.io/hibernation"]
                                                == "on";
                                            v["status"] = json!({"conditions":[{"type":if stopped {"cnpg.io/hibernation"} else {"Ready"},"status":"True"}]});
                                        }
                                        if v["kind"] == "Deployment" {
                                            let replicas = v["spec"]["replicas"].as_i64().unwrap();
                                            v["status"] = json!({"observedGeneration":v["metadata"]["generation"],"readyReplicas":replicas,"updatedReplicas":replicas,"replicas":replicas});
                                        }
                                        (200, v)
                                    }
                                    None => (404, json!({})),
                                },
                                "POST" => {
                                    let target = format!(
                                        "{path}/{}",
                                        body["metadata"]["name"].as_str().unwrap()
                                    );
                                    if let std::collections::hash_map::Entry::Vacant(entry) =
                                        store.entry(target)
                                    {
                                        body["metadata"]["resourceVersion"] = json!("1");
                                        body["metadata"]["uid"] = json!(Uuid::new_v4());
                                        body["metadata"]["generation"] = json!(1);
                                        entry.insert(body.clone());
                                        (201, body)
                                    } else {
                                        (409, json!({}))
                                    }
                                }
                                "PUT" => {
                                    if store.get(&path).is_none_or(|v| {
                                        v["metadata"]["resourceVersion"]
                                            != body["metadata"]["resourceVersion"]
                                    }) {
                                        (409, json!({}))
                                    } else {
                                        let version = body["metadata"]["resourceVersion"]
                                            .as_str()
                                            .unwrap()
                                            .parse::<u32>()
                                            .unwrap()
                                            + 1;
                                        body["metadata"]["resourceVersion"] =
                                            json!(version.to_string());
                                        store.insert(path.clone(), body.clone());
                                        (200, body)
                                    }
                                }
                                "DELETE" => {
                                    if store.get(&path).is_some_and(|v| {
                                        v["metadata"]["uid"] == body["preconditions"]["uid"]
                                            && v["metadata"]["resourceVersion"]
                                                == body["preconditions"]["resourceVersion"]
                                    }) {
                                        store.remove(&path);
                                        (200, json!({}))
                                    } else {
                                        (409, json!({}))
                                    }
                                }
                                _ => panic!("unsupported fixture method"),
                            }
                        }
                    };
                    let body = serde_json::to_vec(&result).unwrap();
                    let header = format!(
                        "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(header.as_bytes()).await.unwrap();
                    socket.write_all(&body).await.unwrap();
                });
            }
        });
        let directory = std::env::temp_dir().join(format!("auth360-kube-{}", Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        for name in ["cert", "key", "username", "password"] {
            std::fs::write(directory.join(name), format!("fixture-{name}")).unwrap();
        }
        Self {
            origin,
            objects,
            requests,
            task,
            directory,
            fail_at,
        }
    }
    fn config(&self) -> Config {
        let profile = Uuid::from_u128(1);
        let path = |s| self.directory.join(s).to_str().unwrap().to_owned();
        let image = format!("ghcr.io/fixture/app@sha256:{}", "1".repeat(64));
        Config {
            namespace: "auth360-managed".into(),
            ingress_class: "nginx".into(),
            cluster_issuer: "letsencrypt-prod".into(),
            storage_class: "retain".into(),
            registry_secret: "ghcr-pull-secret".into(),
            api_image: image.clone(),
            ui_image: image.clone(),
            postgres_image: format!("ghcr.io/fixture/postgresql:16.4@sha256:{}", "a".repeat(64)),
            profiles: BTreeMap::from([(
                profile,
                Profile {
                    endpoint: "https://ap-south-mum.okms.ovh.net".into(),
                    domain: Uuid::from_u128(2),
                    signing_key: Uuid::from_u128(3),
                    wrapping_key: Uuid::from_u128(4),
                    vault_key: Uuid::from_u128(5),
                    certificate_file: path("cert"),
                    private_key_file: path("key"),
                    backup_secret: "profile-backup".into(),
                    backup_destination: "s3://fixture-profile".into(),
                },
            )]),
            relay360: None,
            smtp_host: "mail.example.test".into(),
            smtp_port: 465,
            smtp_security: "tls".into(),
            smtp_from: "identity@example.test".into(),
            smtp_username_file: path("username"),
            smtp_password_file: path("password"),
            backup_endpoint: "https://s3.example.test".into(),
            sales_genie_deployment: None,
        }
    }
}
fn lease() -> Lease {
    Lease {
        id: Uuid::new_v4(),
        workspace_id: Uuid::new_v4(),
        deployment_id: Uuid::new_v4(),
        actor_id: Uuid::new_v4(),
        command: "create".into(),
        fence: 1,
        attempts: 1,
    }
}
#[tokio::test]
async fn render_retains_isolation_identity_and_least_privilege() {
    let fixture = Fixture::new().await;
    let config = fixture.config();
    config.validate().unwrap();
    let lease = lease();
    let installation = Uuid::new_v4();
    let mut material: std::collections::BTreeMap<_, _> = [
        "database-password",
        "admin-session-key",
        "user-session-key",
        "challenge-key",
        "delivery-key",
        "ui-session-key",
        "bootstrap-verifier",
        "administrator-identifier",
    ]
    .map(|s| (s.to_owned(), format!("fixture-{s}")))
    .into_iter()
    .collect();
    material.insert("database-password".into(), "a-_/+:@ ?#%".into());
    let resources = manifests::render(
        &config,
        installation,
        &lease,
        11,
        Uuid::from_u128(1),
        "https://ci.example.test",
        &format!("https://{}.customer.demo.example.test", lease.deployment_id),
        &format!("/customer-identity/{}", lease.deployment_id),
        &material,
    )
    .unwrap();
    assert!(matches!(
        resources[0]["kind"].as_str(),
        Some("NetworkPolicy" | "CiliumNetworkPolicy")
    ));
    for value in &resources {
        assert!(value["metadata"].get("ownerReferences").is_none());
        assert_eq!(
            value["metadata"]["labels"]["auth360.io/installation"],
            installation.to_string()
        );
        if value["kind"] == "Cluster" {
            assert_eq!(
                value["spec"]["backup"]["barmanObjectStore"]["destinationPath"],
                format!("s3://fixture-profile/{}/", Uuid::from_u128(1))
            );
        }
        if value["kind"] == "Deployment" {
            let spec = &value["spec"]["template"]["spec"];
            assert_eq!(spec["automountServiceAccountToken"], false);
            assert_eq!(
                spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"],
                true
            );
            if value["metadata"]["name"].as_str().unwrap().ends_with("-ui") {
                assert_eq!(
                    spec["volumes"][0]["secret"]["items"]
                        .as_array()
                        .unwrap()
                        .len(),
                    1
                );
            }
        }
    }
    let expected_ui_host = format!("{}.customer.demo.example.test", lease.deployment_id);
    let ui_deployment = resources
        .iter()
        .find(|resource| {
            resource["kind"] == "Deployment"
                && resource["metadata"]["name"]
                    .as_str()
                    .unwrap()
                    .ends_with("-ui")
        })
        .unwrap();
    let ui_environment = ui_deployment["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array()
        .unwrap();
    assert!(
        ui_environment
            .iter()
            .any(|entry| entry["name"] == "CUSTOMER_UI_PUBLIC_ORIGIN"
                && entry["value"] == format!("https://{expected_ui_host}"))
    );
    let api_deployment = resources
        .iter()
        .find(|resource| {
            resource["kind"] == "Deployment"
                && resource["metadata"]["name"]
                    .as_str()
                    .unwrap()
                    .ends_with("-api")
        })
        .unwrap();
    let api_environment = api_deployment["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array()
        .unwrap();
    use base64::{Engine, engine::general_purpose::STANDARD};
    let connection = api_environment
        .iter()
        .find(|e| e["name"] == "CUSTOMER_DATABASE_URL")
        .unwrap();
    let reference = &connection["valueFrom"]["secretKeyRef"];
    let app_secret = resources
        .iter()
        .find(|r| r["kind"] == "Secret" && r["metadata"]["name"] == reference["name"])
        .unwrap();
    assert_eq!(app_secret["immutable"], true);
    let encoded = app_secret["data"][reference["key"].as_str().unwrap()]
        .as_str()
        .unwrap();
    assert_eq!(STANDARD.decode(encoded).unwrap(), format!("postgresql://customer:a-_%2F%2B%3A%40%20%3F%23%25@ci-{}-db-rw:5432/customer?sslmode=require",lease.deployment_id).as_bytes());
    assert!(!resources.iter().any(|r| r.to_string().contains("a-_/+:@")));
    assert!(!ui_deployment.to_string().contains("-db-app"));
    assert!(api_environment.iter().any(
        |entry| entry["name"] == "CUSTOMER_PASSKEY_RP_ID" && entry["value"] == expected_ui_host
    ));
    assert!(
        manifests::render(
            &config,
            installation,
            &lease,
            11,
            Uuid::from_u128(1),
            "https://ci.example.test",
            "https://demo.example.test",
            &format!("/customer-identity/{}", lease.deployment_id),
            &material
        )
        .is_err()
    );
    let rendered = serde_json::to_string(&resources).unwrap();
    assert!(!rendered.contains("localhost"));
    assert!(!rendered.contains("docker.sock"));
    assert!(!rendered.contains("sales-genie"));
    for invalid in ["latest", "sha256:local", "ghcr.io/app:latest"] {
        assert!(!immutable_image(invalid));
    }
}
#[tokio::test]
async fn client_is_namespaced_and_rejects_foreign_or_newer_fence() {
    let fixture = Fixture::new().await;
    let client = Kubernetes::fixture(fixture.origin.clone());
    let backend = Backend {
        client,
        config: fixture.config(),
    };
    let lease = lease();
    let installation = Uuid::new_v4();
    assert!(
        backend
            .client
            .request(Method::GET, "Namespace", Some("auth360-managed"), None)
            .await
            .is_err()
    );
    assert!(
        backend
            .client
            .request(Method::GET, "Secret", Some("../../escape"), None)
            .await
            .is_err()
    );
    assert!(
        backend
            .client
            .request(Method::GET, "Secret", Some("absent"), None)
            .await
            .unwrap()
            .is_none()
    );
    let value = json!({"metadata":{"namespace":"auth360-managed","labels":{"auth360.io/installation":installation,"auth360.io/workspace":lease.workspace_id,"auth360.io/deployment":lease.deployment_id},"annotations":{"auth360.io/fence":"10"}}});
    backend.owned(&value, installation, &lease, 11).unwrap();
    assert_eq!(
        backend.owned(&value, installation, &lease, 9),
        Err(Error::Conflict)
    );
    assert_eq!(
        backend.owned(&value, Uuid::new_v4(), &lease, 11),
        Err(Error::Conflict)
    );
    assert_eq!(fixture.requests.lock().unwrap().len(), 1);
    assert!(fixture.objects.lock().unwrap().is_empty());
    fixture.objects.lock().unwrap().insert(
        "/api/v1/namespaces/auth360-managed/secrets/oversized".into(),
        json!({"payload":"x".repeat(1024*1024+1)}),
    );
    assert_eq!(
        backend
            .client
            .request(Method::GET, "Secret", Some("oversized"), None)
            .await
            .err(),
        Some(Error::Unavailable)
    );
    assert_eq!(
        backend
            .client
            .request(Method::GET, "Secret", Some("timeout"), None)
            .await
            .err(),
        Some(Error::Unavailable)
    );
}

#[tokio::test]
#[ignore = "requires PLATFORM_TEST_DATABASE_URL and CREATEDB"]
async fn partial_create_retry_stop_start_retire_and_expired_lease() {
    use crate::{deployments, postgres, runtime};
    use auth360_platform_domain::deployment::Command;
    use sqlx::{Connection, Executor, PgConnection};
    let url = std::env::var("PLATFORM_TEST_DATABASE_URL").unwrap();
    let mut admin = PgConnection::connect(&url).await.unwrap();
    let name = format!("platform_reconcile_fixture_{}", Uuid::new_v4().simple());
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let (base, _) = url.rsplit_once('/').unwrap();
    let installation = Uuid::new_v4();
    let pool = postgres::initialize(&format!("{base}/{name}"), installation)
        .await
        .unwrap();
    runtime::initialize(
        &pool,
        &runtime::Runtime {
            backend: "kubernetes".into(),
            ui_origin: "https://demo.example.test".into(),
            api_domain: "ci.example.test".into(),
            profiles: vec![Uuid::from_u128(1)],
        },
    )
    .await
    .unwrap();
    let actor = Uuid::new_v4();
    let workspace = Uuid::new_v4();
    sqlx::query("INSERT INTO platform_principals(id,issuer,subject) VALUES($1,'https://issuer.test','subject')").bind(actor).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO platform_workspaces(id,kind,name) VALUES($1,'team','Fixture')")
        .bind(workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO platform_memberships(workspace_id,principal_id,role) VALUES($1,$2,'owner')",
    )
    .bind(workspace)
    .bind(actor)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO platform_entitlement_accounts(principal_id) VALUES($1)")
        .bind(actor)
        .execute(&pool)
        .await
        .unwrap();
    crate::entitlements::map_workspace(&pool, workspace, actor, "fixture")
        .await
        .unwrap();
    crate::entitlements::configure(
        &pool,
        crate::entitlements::Policy {
            revision: 1,
            enabled: true,
            paid_limit: None,
            upgrade_url: None,
        },
        "fixture",
    )
    .await
    .unwrap();
    let id = deployments::create(
        &pool,
        workspace,
        actor,
        deployments::CreateDeployment {
            product: "customer-identity".into(),
            name: "Fixture".into(),
            administrator_identifier: "owner@example.test".into(),
            idempotency_key: "reconcile-fixture".into(),
        },
    )
    .await
    .unwrap();
    let fixture = Fixture::new().await;
    let backend = Backend {
        client: Kubernetes::fixture(fixture.origin.clone()),
        config: fixture.config(),
    };
    let material: BTreeMap<String, String> = [
        "database-password",
        "admin-session-key",
        "user-session-key",
        "challenge-key",
        "delivery-key",
        "ui-session-key",
        "bootstrap-verifier",
        "administrator-identifier",
    ]
    .map(|s| (s.to_owned(), format!("fixture-{s}")))
    .into_iter()
    .collect();
    let mut lease = jobs::claim(&pool, Uuid::new_v4()).await.unwrap().unwrap();
    jobs::admit(&pool, &lease).await.unwrap();
    assert_eq!(lease.deployment_id, id);
    fixture
        .fail_at
        .store(12, std::sync::atomic::Ordering::Relaxed);
    assert!(
        backend
            .execute(&pool, &lease, installation, material.clone())
            .await
            .is_err()
    );
    assert!(!fixture.objects.lock().unwrap().is_empty());
    let requests_before = fixture.requests.lock().unwrap().len();
    sqlx::query("UPDATE platform_jobs SET lease_until=now()-interval '1 second' WHERE id=$1")
        .bind(lease.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        backend
            .execute(&pool, &lease, installation, material.clone())
            .await
            .is_err()
    );
    assert_eq!(fixture.requests.lock().unwrap().len(), requests_before);
    lease = jobs::claim(&pool, Uuid::new_v4()).await.unwrap().unwrap();
    assert_eq!(lease.fence, 2);

    backend
        .execute(&pool, &lease, installation, material.clone())
        .await
        .unwrap();
    jobs::finish(&pool, &lease, true).await.unwrap();
    let secrets: HashMap<_, _> = fixture
        .objects
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, v)| v["kind"] == "Secret")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(secrets.len(), 3);
    for command in [Command::Stop, Command::Start, Command::Retire] {
        let revision = deployments::list(&pool, workspace, actor, None)
            .await
            .unwrap()[0]
            .revision;
        deployments::command(&pool, workspace, actor, id, revision, command)
            .await
            .unwrap();
        let lease = jobs::claim(&pool, Uuid::new_v4()).await.unwrap().unwrap();
        jobs::admit(&pool, &lease).await.unwrap();
        backend
            .execute(&pool, &lease, installation, material.clone())
            .await
            .unwrap();
        jobs::finish(&pool, &lease, true).await.unwrap();
        for (key, value) in &secrets {
            assert_eq!(fixture.objects.lock().unwrap().get(key), Some(value));
        }
    }
    assert!(fixture.objects.lock().unwrap().values().all(|v| !matches!(
        v["kind"].as_str(),
        Some("Deployment" | "Service" | "Ingress")
    )));
    assert!(
        backend
            .execute(&pool, &lease, installation, material)
            .await
            .is_err()
    );
    {
        let requests = fixture.requests.lock().unwrap();
        assert!(
            requests
                .iter()
                .filter(|(m, _, _)| m == "DELETE")
                .all(|(_, path, _)| !path.contains("/secrets/")
                    && !path.contains("/persistentvolumeclaims/")
                    && !path.contains("/clusters/"))
        );
    }
    pool.close().await;
    admin
        .execute(format!("DROP DATABASE {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
}

#[tokio::test]
async fn backup_configuration_is_profile_scoped_and_drift_is_not_adopted() {
    let fixture = Fixture::new().await;
    for invalid in [
        "",
        "https://fixture/profile",
        "s3://shared?token=x",
        "s3://user@shared",
        "s3://shared:443/path",
        "s3://127.0.0.1/path",
        "s3://shared/a/../b",
        "s3://shared/%2e%2e",
        "S3://shared/path",
    ] {
        let mut config = fixture.config();
        config
            .profiles
            .get_mut(&Uuid::from_u128(1))
            .unwrap()
            .backup_destination = invalid.into();
        assert!(config.validate().is_err());
    }
    let mut config = fixture.config();
    let profile = &config.profiles[&Uuid::from_u128(1)];
    let missing = json!({"endpoint":profile.endpoint,"domain":profile.domain,"signing_key":profile.signing_key,"wrapping_key":profile.wrapping_key,"vault_key":profile.vault_key,"certificate_file":profile.certificate_file,"private_key_file":profile.private_key_file,"backup_secret":profile.backup_secret});
    assert!(serde_json::from_value::<Profile>(missing).is_err());
    let other = Profile {
        endpoint: profile.endpoint.clone(),
        domain: profile.domain,
        signing_key: Uuid::from_u128(6),
        wrapping_key: Uuid::from_u128(7),
        vault_key: Uuid::from_u128(8),
        certificate_file: profile.certificate_file.clone(),
        private_key_file: profile.private_key_file.clone(),
        backup_secret: "other-profile-backup".into(),
        backup_destination: "s3://fixture-profile/another-prefix".into(),
    };
    config.profiles.insert(Uuid::from_u128(9), other);
    assert!(
        config.validate().is_err(),
        "different prefixes do not isolate bucket metadata"
    );
    config
        .profiles
        .get_mut(&Uuid::from_u128(9))
        .unwrap()
        .backup_destination = "s3://other-profile".into();
    config.validate().unwrap();
    let original = custody_identity(&config, &config.profiles[&Uuid::from_u128(1)]);
    config
        .profiles
        .get_mut(&Uuid::from_u128(1))
        .unwrap()
        .backup_destination = "s3://changed-profile".into();
    config.validate().unwrap();
    let changed = custody_identity(&config, &config.profiles[&Uuid::from_u128(1)]);
    assert_ne!(
        original, changed,
        "the existing custody comparison must reject a destination change"
    );
    assert_eq!(original["backup_destination"], "s3://fixture-profile");
    assert_eq!(changed["backup_destination"], "s3://changed-profile");
}

#[tokio::test]
async fn postgres_requires_version_tag_and_immutable_digest() {
    let fixture = Fixture::new().await;
    let mut config = fixture.config();
    config.validate().unwrap();
    for invalid in [
        format!("ghcr.io/fixture/postgresql@sha256:{}", "a".repeat(64)),
        "ghcr.io/fixture/postgresql:17.12".into(),
        format!(
            "ghcr.io/fixture/postgresql:latest@sha256:{}",
            "a".repeat(64)
        ),
    ] {
        config.postgres_image = invalid;
        assert!(config.validate().is_err());
    }
}

/// Relay360 managed manifests carry only service-key files and exact private egress.
#[tokio::test]
async fn relay_manifests_preserve_secret_projection_and_private_egress() {
    let fixture = Fixture::new().await;
    let mut config = fixture.config();
    config.smtp_host.clear();
    config.smtp_security.clear();
    config.smtp_port = 0;
    config.smtp_from.clear();
    config.smtp_username_file.clear();
    config.smtp_password_file.clear();
    config.relay360 = Some(super::RelayConfig {
        endpoint: "https://relay.internal.test".into(),
        sender_id: "identity-email".into(),
        service_key_file: fixture.directory.join("password").to_str().unwrap().into(),
        egress_cidr: "10.20.30.40/32".into(),
    });
    config.validate().unwrap();
    let lease = lease();
    let material = [
        "database-password",
        "admin-session-key",
        "user-session-key",
        "challenge-key",
        "delivery-key",
        "ui-session-key",
        "bootstrap-verifier",
        "administrator-identifier",
    ]
    .map(|s| (s.to_owned(), format!("fixture-{s}")))
    .into_iter()
    .collect();
    let resources = manifests::render(
        &config,
        Uuid::new_v4(),
        &lease,
        1,
        Uuid::from_u128(1),
        "https://api.example.test",
        &format!("https://{}.customer.example.test", lease.deployment_id),
        &format!("/customer-identity/{}", lease.deployment_id),
        &material,
    )
    .unwrap();
    let api = resources
        .iter()
        .find(|r| {
            r["kind"] == "Deployment" && r["metadata"]["name"].as_str().unwrap().ends_with("-api")
        })
        .unwrap();
    let pod = &api["spec"]["template"]["spec"];
    let env = pod["containers"][0]["env"].as_array().unwrap();
    assert!(
        env.iter()
            .any(|v| v["name"] == "CUSTOMER_MAIL_TRANSPORT" && v["value"] == "relay360")
    );
    assert!(
        !env.iter()
            .any(|v| v["name"].as_str().unwrap().starts_with("CUSTOMER_SMTP_"))
    );
    let items = pod["volumes"][0]["secret"]["items"].as_array().unwrap();
    assert!(items.iter().any(|v| v["key"] == "relay360-service-key"));
    assert!(!items.iter().any(|v| v["key"] == "smtp-password"));
    let secret = resources
        .iter()
        .find(|r| {
            r["kind"] == "Secret"
                && r["metadata"]["name"]
                    .as_str()
                    .unwrap()
                    .ends_with("-material")
        })
        .unwrap();
    assert!(secret["data"].get("relay360-service-key").is_some());
    assert!(secret["data"].get("smtp-password").is_none());
    let serialized = serde_json::to_string(
        &resources
            .iter()
            .filter(|r| r["kind"] == "NetworkPolicy")
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(serialized.contains("10.20.30.40/32"));
    config.relay360.as_mut().unwrap().egress_cidr = "10.0.0.0/8".into();
    assert!(config.validate().is_err());
}
