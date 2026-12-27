//! Fixed resource templates. No caller commands, mounts, images or infrastructure inputs.
use super::{Config, client};
use crate::{deployments::Error, jobs::Lease};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};
use uuid::Uuid;
#[allow(clippy::too_many_arguments)]
pub(super) fn render(
    config: &Config,
    installation: Uuid,
    lease: &Lease,
    fence: i64,
    profile: Uuid,
    api_origin: &str,
    ui_origin: &str,
    base: &str,
    material: &BTreeMap<String, String>,
) -> Result<Vec<Value>, Error> {
    let profile_id = profile;
    let profile = config.profiles.get(&profile).ok_or(Error::Conflict)?;
    let api = url::Url::parse(api_origin).map_err(|_| Error::Invalid)?;
    let ui = url::Url::parse(ui_origin).map_err(|_| Error::Invalid)?;
    // Never adopt a draft installation whose customer UI shares the platform
    // origin. Existing public identities require explicit migration, not rewrite.
    let customer_host_prefix = format!("{}.", lease.deployment_id);
    if api.scheme() != "https"
        || ui.scheme() != "https"
        || ui
            .host_str()
            .is_none_or(|host| !host.starts_with(&customer_host_prefix))
        || ui.origin() == api.origin()
    {
        return Err(Error::Invalid);
    }
    let prefix = format!("ci-{}", lease.deployment_id);
    let running = !matches!(lease.command.as_str(), "stop" | "retire");
    let labels = json!({"auth360.io/installation":installation,"auth360.io/workspace":lease.workspace_id,"auth360.io/deployment":lease.deployment_id});
    let metadata = |name: &str| json!({"name":format!("{prefix}-{name}"),"namespace":config.namespace,"labels":labels,"annotations":{"auth360.io/fence":fence.to_string()}});
    let resource = |api_version: &str, kind: &str, name: &str, spec: Value| json!({"apiVersion":api_version,"kind":kind,"metadata":metadata(name),"spec":spec});
    let get = |name: &str| material.get(name).ok_or(Error::Unavailable);
    let mut data = serde_json::Map::new();
    for name in [
        "admin-session-key",
        "user-session-key",
        "challenge-key",
        "delivery-key",
        "ui-session-key",
        "bootstrap-verifier",
        "administrator-identifier",
    ] {
        data.insert(name.into(), json!(STANDARD.encode(get(name)?)));
    }
    for (name, path) in [
        ("tls.crt", &profile.certificate_file),
        ("tls.key", &profile.private_key_file),
    ] {
        data.insert(
            name.into(),
            json!(STANDARD.encode(client::read(Path::new(path))?)),
        );
    }
    if let Some(relay) = &config.relay360 {
        let key = client::read(Path::new(&relay.service_key_file))?;
        data.insert("relay360-service-key".into(), json!(STANDARD.encode(key)));
    } else {
        for (name, file) in [
            ("smtp-username", &config.smtp_username_file),
            ("smtp-password", &config.smtp_password_file),
        ] {
            data.insert(
                name.into(),
                json!(STANDARD.encode(client::read(Path::new(file))?)),
            );
        }
    }
    // The application role is not a PostgreSQL superuser. CNPG owns bootstrap/rotation.
    let db_data = json!({"username":STANDARD.encode("customer"),"password":STANDARD.encode(get("database-password")?)});
    // With a supplied initdb secret CNPG does not generate a -db-app URI.
    // Keep the existing API reference and immutable bootstrap credentials stable.
    let password: String =
        url::form_urlencoded::byte_serialize(get("database-password")?.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
            .replace("%7E", "~");
    let uri =
        format!("postgresql://customer:{password}@{prefix}-db-rw:5432/customer?sslmode=require");
    let secret = |name: &str, data: Value, kind: &str| json!({"apiVersion":"v1","kind":"Secret","metadata":metadata(name),"type":kind,"immutable":true,"data":data});
    let mut out = vec![
        secret("material", Value::Object(data), "Opaque"),
        secret("database", db_data, "kubernetes.io/basic-auth"),
        secret("db-app", json!({"uri": STANDARD.encode(uri)}), "Opaque"),
    ];
    let mut db = resource(
        "postgresql.cnpg.io/v1",
        "Cluster",
        "db",
        json!({
            "instances":1,"imageName":config.postgres_image,"enableSuperuserAccess":false,
            "inheritedMetadata":{"labels":{"auth360.io/deployment":lease.deployment_id,"auth360.io/role":"db"}},
            "bootstrap":{"initdb":{"database":"customer","owner":"customer","secret":{"name":format!("{prefix}-database")}}},
            "storage":{"size":"5Gi","storageClass":config.storage_class},
            "resources":{"requests":{"cpu":"100m","memory":"256Mi"},"limits":{"cpu":"500m","memory":"512Mi"}},
            "backup":{"retentionPolicy":"7d","barmanObjectStore":{"destinationPath":format!("{}/{}/",profile.backup_destination.trim_end_matches('/'),profile_id),"endpointURL":config.backup_endpoint,"s3Credentials":{"accessKeyId":{"name":profile.backup_secret,"key":"AWS_ACCESS_KEY_ID"},"secretAccessKey":{"name":profile.backup_secret,"key":"AWS_SECRET_ACCESS_KEY"}},"wal":{"compression":"gzip"},"data":{"compression":"gzip"}}}
        }),
    );
    db["metadata"]["annotations"]["cnpg.io/hibernation"] =
        json!(if running { "off" } else { "on" });
    out.push(db);
    out.push(resource("postgresql.cnpg.io/v1","ScheduledBackup","backup",json!({"schedule":"0 0 2 * * *","backupOwnerReference":"none","immediate":false,"suspend":!running,"cluster":{"name":format!("{prefix}-db")}})));
    let mut env = BTreeMap::<String, String>::from([
        ("CUSTOMER_ENVIRONMENT".into(), "production".into()),
        ("CUSTOMER_BIND_ADDRESS".into(), "0.0.0.0:3002".into()),
        ("CUSTOMER_PUBLIC_ORIGIN".into(), api_origin.into()),
        ("CUSTOMER_AUTH_UI_ORIGIN".into(), ui_origin.into()),
        ("CUSTOMER_AUTH_UI_BASE_PATH".into(), base.into()),
        (
            "CUSTOMER_PASSKEY_RP_ID".into(),
            ui.host_str().ok_or(Error::Invalid)?.into(),
        ),
        ("CUSTOMER_PASSKEY_ALLOWED_ORIGINS".into(), ui_origin.into()),
        ("CUSTOMER_SIGNING_BACKEND".into(), "ovh_kms".into()),
        ("CUSTOMER_VAULT_BACKEND".into(), "ovh_kms".into()),
        ("CUSTOMER_OVH_KMS_ENDPOINT".into(), profile.endpoint.clone()),
        ("CUSTOMER_OVH_KMS_DOMAIN".into(), profile.domain.to_string()),
        (
            "CUSTOMER_OVH_KMS_WRAPPING_KEY".into(),
            profile.wrapping_key.to_string(),
        ),
        (
            "CUSTOMER_OVH_KMS_SIGNING_KEYS".into(),
            profile.signing_key.to_string(),
        ),
        (
            "CUSTOMER_OVH_VAULT_WRAPPING_KEY".into(),
            profile.vault_key.to_string(),
        ),
        (
            "CUSTOMER_OVH_KMS_CERTIFICATE_FILE".into(),
            "/run/customer/tls.crt".into(),
        ),
        (
            "CUSTOMER_OVH_KMS_PRIVATE_KEY_FILE".into(),
            "/run/customer/tls.key".into(),
        ),
        ("CUSTOMER_MAIL_TRANSPORT".into(), "smtp".into()),
        ("CUSTOMER_SMTP_HOST".into(), config.smtp_host.clone()),
        ("CUSTOMER_SMTP_PORT".into(), config.smtp_port.to_string()),
        (
            "CUSTOMER_SMTP_SECURITY".into(),
            config.smtp_security.clone(),
        ),
        ("CUSTOMER_SMTP_FROM".into(), config.smtp_from.clone()),
        (
            "CUSTOMER_SMTP_USERNAME_FILE".into(),
            "/run/customer/smtp-username".into(),
        ),
        (
            "CUSTOMER_SMTP_PASSWORD_FILE".into(),
            "/run/customer/smtp-password".into(),
        ),
    ]);
    if let Some(relay) = &config.relay360 {
        env.retain(|key, _| !key.starts_with("CUSTOMER_SMTP_"));
        env.insert("CUSTOMER_MAIL_TRANSPORT".into(), "relay360".into());
        env.insert("CUSTOMER_RELAY360_ENDPOINT".into(), relay.endpoint.clone());
        env.insert(
            "CUSTOMER_RELAY360_SENDER_ID".into(),
            relay.sender_id.clone(),
        );
        env.insert(
            "CUSTOMER_RELAY360_SERVICE_KEY_FILE".into(),
            "/run/customer/relay360-service-key".into(),
        );
    }
    for (setting, file) in [
        ("CUSTOMER_ADMIN_SESSION_KEY", "admin-session-key"),
        ("CUSTOMER_USER_SESSION_KEY", "user-session-key"),
        ("CUSTOMER_CHALLENGE_KEY", "challenge-key"),
        ("CUSTOMER_DELIVERY_ENCRYPTION_KEY", "delivery-key"),
        (
            "CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER",
            "administrator-identifier",
        ),
        (
            "CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER",
            "bootstrap-verifier",
        ),
    ] {
        env.insert(format!("{setting}_FILE"), format!("/run/customer/{file}"));
    }
    let mut api_env: Vec<_> = env
        .into_iter()
        .map(|(name, value)| json!({"name":name,"value":value}))
        .collect();
    api_env.push(json!({"name":"CUSTOMER_DATABASE_URL","valueFrom":{"secretKeyRef":{"name":format!("{prefix}-db-app"),"key":"uri"}}}));
    // UI receives only its own session key; it cannot read DB, KMS or mail credentials.
    let ui_env = json!([
        {"name":"API_URL","value":format!("http://{prefix}-api:3002")},
        {"name":"CUSTOMER_UI_ENVIRONMENT","value":"production"},{"name":"CUSTOMER_UI_PUBLIC_ORIGIN","value":ui_origin},{"name":"CUSTOMER_UI_BASE_PATH","value":base},
        {"name":"CUSTOMER_UI_SESSION_KEYS_FILE","value":"/run/customer/ui-session-key"},{"name":"HOST","value":"0.0.0.0"},{"name":"PORT","value":"3012"}
    ]);
    for (role, image, port, env, uid) in [
        ("api", &config.api_image, 3002, json!(api_env), 65532),
        ("ui", &config.ui_image, 3012, ui_env, 1000),
    ] {
        let selector = json!({"auth360.io/deployment":lease.deployment_id,"auth360.io/role":role});
        let mut pod_labels = labels.clone();
        pod_labels["auth360.io/role"] = json!(role);
        let items = if role == "ui" {
            json!([{"key":"ui-session-key","path":"ui-session-key"}])
        } else {
            let mut names = vec![
                "admin-session-key",
                "user-session-key",
                "challenge-key",
                "delivery-key",
                "bootstrap-verifier",
                "administrator-identifier",
                "tls.crt",
                "tls.key",
            ];
            if config.relay360.is_some() {
                names.push("relay360-service-key");
            } else {
                names.extend(["smtp-username", "smtp-password"]);
            }
            json!(
                names
                    .into_iter()
                    .map(|s| json!({"key":s,"path":s}))
                    .collect::<Vec<_>>()
            )
        };
        out.push(resource("apps/v1","Deployment",role,json!({"replicas":if running {1}else{0},"strategy":{"type":"Recreate"},"selector":{"matchLabels":selector},"template":{"metadata":{"labels":pod_labels},"spec":{
            "automountServiceAccountToken":false,"imagePullSecrets":[{"name":config.registry_secret}],"securityContext":{"runAsNonRoot":true,"runAsUser":uid,"runAsGroup":65532,"fsGroup":65532,"seccompProfile":{"type":"RuntimeDefault"}},
            "containers":[{"name":role,"image":image,"ports":[{"containerPort":port}],"env":env,"securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},"resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"512Mi"}},
            "readinessProbe":{"httpGet":{"path":"/health/ready","port":port},"periodSeconds":3},"startupProbe":{"httpGet":{"path":"/health/ready","port":port},"periodSeconds":3,"failureThreshold":60},"livenessProbe":{"httpGet":{"path":"/health/live","port":port},"periodSeconds":10},
            "volumeMounts":[{"name":"material","mountPath":"/run/customer","readOnly":true},{"name":"tmp","mountPath":"/tmp"}]}],
            "volumes":[{"name":"material","secret":{"secretName":format!("{prefix}-material"),"defaultMode":288,"items":items}},{"name":"tmp","emptyDir":{"sizeLimit":"32Mi"}}]
        }}})));
        out.push(resource(
            "v1",
            "Service",
            role,
            json!({"selector":selector,"ports":[{"port":port,"targetPort":port}]}),
        ));
        let (host, path) = if role == "api" {
            (api.host_str().ok_or(Error::Invalid)?, "/")
        } else {
            (ui.host_str().ok_or(Error::Invalid)?, base)
        };
        let mut ingress = resource(
            "networking.k8s.io/v1",
            "Ingress",
            role,
            json!({"ingressClassName":config.ingress_class,"tls":[{"hosts":[host],"secretName":format!("{prefix}-{role}-tls")}],"rules":[{"host":host,"http":{"paths":[{"path":path,"pathType":"Prefix","backend":{"service":{"name":format!("{prefix}-{role}"),"port":{"number":port}}}}]}}]}),
        );
        ingress["metadata"]["annotations"]["cert-manager.io/cluster-issuer"] =
            json!(config.cluster_issuer);
        out.push(ingress);
    }
    let dns = json!({"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},"podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}],"ports":[{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]});
    let internet = |ports: Vec<u16>| json!({"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.168.0.0/16","224.0.0.0/4","240.0.0.0/4"]}}],"ports":ports.into_iter().map(|port|json!({"protocol":"TCP","port":port})).collect::<Vec<_>>()});
    let peer = |role: &str| json!({"podSelector":{"matchLabels":{"auth360.io/deployment":lease.deployment_id,"auth360.io/role":role}}});
    let ingress_peer = json!({"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"ingress-nginx"}}});
    let worker = json!({"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"auth360"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"auth360-worker"}}});
    let mut api_sources = vec![peer("ui"), ingress_peer.clone(), worker.clone()];
    if config.sales_genie_deployment == Some(lease.deployment_id) {
        api_sources.push(json!({"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"auth360"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"sales-genie"}}}));
    }
    out.push(resource("cilium.io/v2","CiliumNetworkPolicy","db-control",json!({"endpointSelector":{"matchLabels":{"auth360.io/deployment":lease.deployment_id,"auth360.io/role":"db"}},"egress":[{"toEntities":["kube-apiserver"],"toPorts":[{"ports":[{"port":"443","protocol":"TCP"},{"port":"6443","protocol":"TCP"}]}]}]})));
    for role in ["api", "ui", "db"] {
        let (ingress, egress) = match role {
            "api" => (json!([{"from":api_sources,"ports":[{"port":3002}]}]), {
                let mut rules = vec![
                    dns.clone(),
                    json!({"to":[peer("db")],"ports":[{"port":5432}]}),
                    internet(if config.relay360.is_some() {
                        vec![443]
                    } else {
                        vec![443, config.smtp_port]
                    }),
                ];
                if let Some(relay) = &config.relay360 {
                    rules.push(json!({"to":[{"ipBlock":{"cidr":relay.egress_cidr}}],"ports":[{"protocol":"TCP","port":443}]}));
                }
                json!(rules)
            }),
            "ui" => (
                json!([{"from":[ingress_peer,worker],"ports":[{"port":3012}]}]),
                json!([dns,{"to":[peer("api")],"ports":[{"port":3002}]}]),
            ),
            _ => {
                let operator = json!({"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"cnpg-system"}}});
                let api_server =
                    std::env::var("KUBERNETES_SERVICE_HOST").unwrap_or_else(|_| "10.96.0.1".into());
                let ip = api_server
                    .parse::<std::net::Ipv4Addr>()
                    .map_err(|_| Error::Invalid)?;
                (
                    json!([{"from":[peer("api"),peer("db")],"ports":[{"port":5432}]},{"from":[operator],"ports":[{"port":8000}]}]),
                    json!([dns,internet(vec![443]),{"to":[peer("db")],"ports":[{"port":5432}]},{"to":[{"ipBlock":{"cidr":format!("{ip}/32")}}],"ports":[{"port":443}]}]),
                )
            }
        };
        out.push(resource("networking.k8s.io/v1","NetworkPolicy",&format!("{role}-isolation"),json!({"podSelector":{"matchLabels":{"auth360.io/deployment":lease.deployment_id,"auth360.io/role":role}},"policyTypes":["Ingress","Egress"],"ingress":ingress,"egress":egress})));
    }
    // Isolation exists before any Pod can be scheduled, including a retry after partial writes.
    out.sort_by_key(|v| match v["kind"].as_str() {
        Some("NetworkPolicy" | "CiliumNetworkPolicy") => 0,
        Some("Secret") => 1,
        Some("Cluster") => 2,
        Some("ScheduledBackup") => 3,
        Some("Deployment") => 4,
        Some("Service") => 5,
        _ => 6,
    });
    Ok(out)
}
