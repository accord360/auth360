"""Deterministic portable GitOps context. Rendering never contacts a live service."""

import argparse
import copy
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

HERE = Path(__file__).resolve().parent
NS = "auth360"
MANAGED = "auth360-managed"
REQUIRED_IMAGES = {
    "platform_api",
    "worker",
    "platform_ui",
    "customer_api",
    "customer_ui",
    "sales_genie",
    "bootstrap",
    "postgres",
}


def obj(kind, name, spec=None, *, api="v1", namespace=NS):
    value = {"apiVersion": api, "kind": kind, "metadata": {"name": name}}
    if namespace:
        value["metadata"]["namespace"] = namespace
    if spec is not None:
        value["spec"] = spec
    return value


def ref(name, secret, key):
    return {"name": name, "valueFrom": {"secretKeyRef": {"name": secret, "key": key}}}


def env(values):
    return [{"name": key, "value": str(value)} for key, value in sorted(values.items())]


def secret_volume(name, secret, items=None):
    volume = {"name": name, "secret": {"secretName": secret, "defaultMode": 288}}
    if items:
        volume["secret"]["items"] = [{"key": key, "path": path} for key, path in items]
    return volume


def deployment(
    name, image, port, values, volumes=(), mounts=(), *, token=False, uid=65532
):
    labels = {"app.kubernetes.io/name": name}
    container = {
        "name": name,
        "image": image,
        "env": values,
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "resources": {
            "requests": {"cpu": "100m", "memory": "128Mi"},
            "limits": {"cpu": "500m", "memory": "512Mi"},
        },
        "volumeMounts": [*mounts, {"name": "tmp", "mountPath": "/tmp"}],
    }
    if port:
        container["ports"] = [{"containerPort": port}]
        for probe, path in [
            ("readinessProbe", "/health/ready"),
            ("startupProbe", "/health/ready"),
            ("livenessProbe", "/health/live"),
        ]:
            container[probe] = {
                "httpGet": {"path": path, "port": port},
                "periodSeconds": 5,
            }
        container["startupProbe"]["failureThreshold"] = 60
    else:
        container["readinessProbe"] = {
            "exec": {
                "command": [
                    "/usr/local/bin/auth360-worker",
                    "--healthcheck",
                ]
            },
            "periodSeconds": 10,
        }
    spec = {
        "automountServiceAccountToken": token,
        "serviceAccountName": name if token else "default",
        "imagePullSecrets": [{"name": "ghcr-pull-secret"}],
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": uid,
            "runAsGroup": 65532,
            "fsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [container],
        "volumes": [*volumes, {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}],
    }
    return obj(
        "Deployment",
        name,
        {
            "replicas": 1,
            "strategy": {"type": "Recreate"},
            "selector": {"matchLabels": labels},
            "template": {"metadata": {"labels": labels}, "spec": spec},
        },
        api="apps/v1",
    )


def mount(name, path):
    return {"name": name, "mountPath": path, "readOnly": True}


def service(name, port):
    return obj(
        "Service",
        name,
        {
            "selector": {"app.kubernetes.io/name": name},
            "ports": [{"port": port, "targetPort": port}],
        },
    )


def ingress(name, host, port, config):
    value = obj(
        "Ingress",
        name,
        {
            "ingressClassName": config["ingress_class"],
            "tls": [{"hosts": [host], "secretName": name + "-tls"}],
            "rules": [
                {
                    "host": host,
                    "http": {
                        "paths": [
                            {
                                "path": "/",
                                "pathType": "Prefix",
                                "backend": {
                                    "service": {"name": name, "port": {"number": port}}
                                },
                            }
                        ]
                    },
                }
            ],
        },
        api="networking.k8s.io/v1",
    )
    value["metadata"]["annotations"] = {
        "cert-manager.io/cluster-issuer": config["cluster_issuer"]
    }
    return value


def database(name, config, release, backup_secret, backup_destination):
    cluster = obj(
        "Cluster",
        name,
        {
            "instances": 1,
            "imageName": release["postgres"],
            "enableSuperuserAccess": False,
            "bootstrap": {"initdb": {"database": "app", "owner": "app"}},
            "storage": {"size": "5Gi", "storageClass": config["storage_class"]},
            "resources": {
                "requests": {"cpu": "100m", "memory": "256Mi"},
                "limits": {"cpu": "500m", "memory": "512Mi"},
            },
            "backup": {
                "retentionPolicy": "7d",
                "barmanObjectStore": {
                    "destinationPath": backup_destination.rstrip("/") + "/" + name,
                    "endpointURL": config["backup_endpoint"],
                    "s3Credentials": {
                        "accessKeyId": {
                            "name": backup_secret,
                            "key": "AWS_ACCESS_KEY_ID",
                        },
                        "secretAccessKey": {
                            "name": backup_secret,
                            "key": "AWS_SECRET_ACCESS_KEY",
                        },
                    },
                    "wal": {"compression": "gzip"},
                    "data": {"compression": "gzip"},
                },
            },
        },
        api="postgresql.cnpg.io/v1",
    )
    schedule = obj(
        "ScheduledBackup",
        name,
        {
            "schedule": "0 0 2 * * *",
            "backupOwnerReference": "none",
            "cluster": {"name": name},
        },
        api="postgresql.cnpg.io/v1",
    )
    return [cluster, schedule]


def relay_settings(c):
    relay = c.get("relay360")
    if relay is None:
        return None
    if c.get("smtp") is not None or set(relay) != {
        "endpoint",
        "sender_id",
        "egress_cidr",
    }:
        raise ValueError("Choose exclusive SMTP or Relay360 configuration")
    url = urlsplit(relay["endpoint"])
    if (
        url.scheme != "https"
        or not url.hostname
        or url.port not in {None, 443}
        or url.username
        or url.password
        or url.query
        or url.fragment
        or url.path not in {"", "/"}
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", relay["sender_id"])
        or ipaddress.ip_network(relay["egress_cidr"]).version != 4
        or ipaddress.ip_network(relay["egress_cidr"]).prefixlen != 32
    ):
        raise ValueError("Invalid private Relay360 configuration")
    return relay


def mail_env(c, prefix):
    relay = relay_settings(c)
    if relay:
        return {
            prefix + "MAIL_TRANSPORT": "relay360",
            prefix + "RELAY360_ENDPOINT": relay["endpoint"],
            prefix + "RELAY360_SENDER_ID": relay["sender_id"],
            prefix + "RELAY360_SERVICE_KEY_FILE": "/mail/service-key",
        }
    return {
        **({prefix + "MAIL_TRANSPORT": "smtp"} if prefix == "CUSTOMER_" else {}),
        prefix + "SMTP_HOST": c["smtp"]["host"],
        prefix + "SMTP_PORT": c["smtp"]["port"],
        prefix + "SMTP_SECURITY": c["smtp"]["security"],
        prefix + "SMTP_FROM": c["smtp"]["from"],
        prefix + "SMTP_USERNAME_FILE": "/smtp/username",
        prefix + "SMTP_PASSWORD_FILE": "/smtp/password",
    }


def render(c, r):
    relay = relay_settings(c)
    mail_secret = "auth360-relay360" if relay else "auth360-smtp"
    mail_volume = "mail" if relay else "smtp"
    mail_path = "/mail" if relay else "/smtp"
    sales_enabled = c.get("sales_genie_enabled") is True
    hosts = c["hosts"]
    origin = "https://" + hosts["platform"]
    auth_ui = "https://" + hosts["identity_ui"]
    auth_api = "https://" + hosts["identity_api"]
    out = [obj("Namespace", name, namespace=None) for name in [NS, MANAGED]]
    out[0]["metadata"]["labels"] = {"pod-security.kubernetes.io/enforce": "restricted"}
    out[1]["metadata"]["labels"] = {"pod-security.kubernetes.io/enforce": "restricted"}
    storage = obj(
        "StorageClass", c["storage_class"], namespace=None, api="storage.k8s.io/v1"
    )
    storage.update(
        provisioner="driver.longhorn.io",
        allowVolumeExpansion=True,
        reclaimPolicy="Retain",
        volumeBindingMode="Immediate",
        parameters={
            "numberOfReplicas": "2",
            "staleReplicaTimeout": "30",
            "fsType": "ext4",
        },
    )
    out.append(storage)
    out.append(
        obj(
            "NetworkPolicy",
            "default-deny",
            {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
            api="networking.k8s.io/v1",
            namespace=MANAGED,
        )
    )
    out.append(
        obj(
            "ResourceQuota",
            "managed-budget",
            {
                "hard": {
                    "requests.cpu": "6",
                    "requests.memory": "16Gi",
                    "limits.cpu": "20",
                    "limits.memory": "32Gi",
                    "requests.storage": "100Gi",
                    "pods": "100",
                    "secrets": "100",
                    "count/clusters.postgresql.cnpg.io": "20",
                }
            },
            namespace=MANAGED,
        )
    )
    out.append(
        obj(
            "LimitRange",
            "managed-defaults",
            {
                "limits": [
                    {
                        "type": "Container",
                        "default": {"cpu": "500m", "memory": "512Mi"},
                        "defaultRequest": {"cpu": "50m", "memory": "64Mi"},
                    }
                ]
            },
            namespace=MANAGED,
        )
    )
    for name in ["auth360-worker", "auth360-bootstrap"]:
        out.append(obj("ServiceAccount", name))
    rules = [
        {
            "apiGroups": [""],
            "resources": ["secrets"],
            "verbs": ["get", "create", "update"],
        },
        {
            "apiGroups": [""],
            "resources": ["services"],
            "verbs": ["get", "create", "update", "delete"],
        },
        {
            "apiGroups": ["apps"],
            "resources": ["deployments"],
            "verbs": ["get", "create", "update", "delete"],
        },
        {
            "apiGroups": ["networking.k8s.io"],
            "resources": ["ingresses"],
            "verbs": ["get", "create", "update", "delete"],
        },
        {
            "apiGroups": ["networking.k8s.io"],
            "resources": ["networkpolicies"],
            "verbs": ["get", "create", "update"],
        },
        {
            "apiGroups": ["postgresql.cnpg.io"],
            "resources": ["clusters", "scheduledbackups"],
            "verbs": ["get", "create", "update"],
        },
    ]
    rules.append(
        {
            "apiGroups": ["cilium.io"],
            "resources": ["ciliumnetworkpolicies"],
            "verbs": ["get", "create", "update"],
        }
    )
    role = obj(
        "Role", "auth360-worker", namespace=MANAGED, api="rbac.authorization.k8s.io/v1"
    )
    role["rules"] = rules
    out.append(role)
    binding = obj(
        "RoleBinding",
        "auth360-worker",
        namespace=MANAGED,
        api="rbac.authorization.k8s.io/v1",
    )
    binding.update(
        roleRef={
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": "auth360-worker",
        },
        subjects=[
            {"kind": "ServiceAccount", "name": "auth360-worker", "namespace": NS}
        ],
    )
    out.append(binding)
    role = obj("Role", "auth360-bootstrap", api="rbac.authorization.k8s.io/v1")
    role["rules"] = [
        {
            "apiGroups": [""],
            "resources": ["secrets"],
            "resourceNames": ["auth360-bootstrap-state", "auth360-platform-oidc"],
            "verbs": ["get", "update"],
        }
    ]
    out.append(role)
    binding = obj(
        "RoleBinding", "auth360-bootstrap", api="rbac.authorization.k8s.io/v1"
    )
    binding.update(
        roleRef={
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": "auth360-bootstrap",
        },
        subjects=[
            {"kind": "ServiceAccount", "name": "auth360-bootstrap", "namespace": NS}
        ],
    )
    out.append(binding)
    out += database(
        "auth360-platform-db", c, r, "auth360-platform-backup", c["backup_destination"]
    )
    out += database(
        "auth360-login-db",
        c,
        r,
        c["platform_auth"]["backup_secret"],
        c["platform_auth"]["backup_destination"],
    )
    public = {
        "backend": "kubernetes",
        "ui_origin": origin,
        "api_domain": hosts["managed_api_suffix"],
        "profiles": sorted(c["profiles"]),
    }
    worker_profiles = {}
    projections = []
    for key, profile in sorted(c["profiles"].items()):
        profile = copy.deepcopy(profile)
        secret = profile.pop("credentials_secret")
        profile["certificate_file"] = "/profiles/" + key + ".crt"
        profile["private_key_file"] = "/profiles/" + key + ".key"
        worker_profiles[key] = profile
        projections.append(
            {
                "secret": {
                    "name": secret,
                    "items": [
                        {"key": "tls.crt", "path": key + ".crt"},
                        {"key": "tls.key", "path": key + ".key"},
                    ],
                }
            }
        )
    worker = {
        "namespace": MANAGED,
        "ingress_class": c["ingress_class"],
        "cluster_issuer": c["cluster_issuer"],
        "storage_class": c["storage_class"],
        "api_image": r["customer_api"],
        "ui_image": r["customer_ui"],
        "postgres_image": r["postgres"],
        "registry_secret": "ghcr-pull-secret",
        "profiles": worker_profiles,
        "backup_endpoint": c["backup_endpoint"],
        "sales_genie_deployment": c.get("sales_genie_deployment")
        if sales_enabled
        else None,
    }
    if relay:
        worker["relay360"] = {**relay, "service_key_file": "/mail/service-key"}
    else:
        worker.update(
            smtp_host=c["smtp"]["host"],
            smtp_port=c["smtp"]["port"],
            smtp_security=c["smtp"]["security"],
            smtp_from=c["smtp"]["from"],
            smtp_username_file="/smtp/username",
            smtp_password_file="/smtp/password",
        )
    config = obj("ConfigMap", "auth360-runtime-config")
    config["data"] = {
        "provisioning.json": json.dumps(public, sort_keys=True),
        "worker.json": json.dumps(worker, sort_keys=True),
    }
    out.append(config)
    runtime_volume = secret_volume("runtime", "auth360-runtime")
    config_volume = {"name": "config", "configMap": {"name": "auth360-runtime-config"}}
    oidc_volume = secret_volume("oidc", "auth360-platform-oidc")
    common = {
        "AUTH360_PLATFORM_INSTALLATION_ID": c["installation"],
        "AUTH360_PROVISIONING_CONFIG_FILE": "/config/provisioning.json",
        "AUTH360_PLATFORM_ENCRYPTION_KEY_FILE": "/runtime/encryption-key",
    }
    platform_env = env(
        {
            **common,
            "AUTH360_PLATFORM_BIND_ADDRESS": "0.0.0.0:3001",
            "AUTH360_PLATFORM_OIDC_FILE": "/oidc/oidc.json",
            "AUTH360_PLATFORM_SESSION_KEY_FILE": "/runtime/session-key",
            "AUTH360_PLATFORM_BFF_KEYS_FILE": "/runtime/bff-key",
            "AUTH360_ISSUER_INTERNAL_ORIGIN": "http://auth360-login-api:3002",
        }
    ) + [ref("AUTH360_PLATFORM_DATABASE_URL", "auth360-platform-db-app", "uri")]
    out.append(
        deployment(
            "auth360-platform-api",
            r["platform_api"],
            3001,
            platform_env,
            [runtime_volume, config_volume, oidc_volume],
            [
                mount("runtime", "/runtime"),
                mount("config", "/config"),
                mount("oidc", "/oidc"),
            ],
        )
    )
    worker_env = env(
        {
            **common,
            "AUTH360_KUBERNETES_CONFIG_FILE": "/config/worker.json",
            **mail_env(c, "AUTH360_PLATFORM_"),
        }
    ) + [ref("AUTH360_PLATFORM_DATABASE_URL", "auth360-platform-db-app", "uri")]
    out.append(
        deployment(
            "auth360-worker",
            r["worker"],
            None,
            worker_env,
            [
                runtime_volume,
                config_volume,
                secret_volume(mail_volume, mail_secret),
                {
                    "name": "profiles",
                    "projected": {"defaultMode": 288, "sources": projections},
                },
            ],
            [
                mount("runtime", "/runtime"),
                mount("config", "/config"),
                mount(mail_volume, mail_path),
                mount("profiles", "/profiles"),
            ],
            token=True,
        )
    )
    ui_env = env(
        {
            "AUTH360_PLATFORM_UI_ENVIRONMENT": "production",
            "AUTH360_PLATFORM_UI_ORIGIN": origin,
            "AUTH360_PLATFORM_API_URL": "http://auth360-platform-api:3001",
            "AUTH360_PLATFORM_BFF_KEYS_FILE": "/runtime/bff-key",
            "HOST": "0.0.0.0",
            "PORT": "3000",
        }
    )
    out.append(
        deployment(
            "auth360-platform-ui",
            r["platform_ui"],
            3000,
            ui_env,
            [secret_volume("runtime", "auth360-runtime", [("bff-key", "bff-key")])],
            [mount("runtime", "/runtime")],
            uid=1000,
        )
    )
    identity = c["platform_auth"]
    auth_values = {
        "CUSTOMER_ENVIRONMENT": "production",
        "CUSTOMER_BIND_ADDRESS": "0.0.0.0:3002",
        "CUSTOMER_PUBLIC_ORIGIN": auth_api,
        "CUSTOMER_AUTH_UI_ORIGIN": auth_ui,
        "CUSTOMER_SIGNING_BACKEND": "ovh_kms",
        "CUSTOMER_VAULT_BACKEND": "ovh_kms",
        "CUSTOMER_OVH_KMS_ENDPOINT": identity["endpoint"],
        "CUSTOMER_OVH_KMS_DOMAIN": identity["domain"],
        "CUSTOMER_OVH_KMS_SIGNING_KEYS": identity["signing_key"],
        "CUSTOMER_OVH_KMS_WRAPPING_KEY": identity["wrapping_key"],
        "CUSTOMER_OVH_VAULT_WRAPPING_KEY": identity["vault_key"],
        "CUSTOMER_OVH_KMS_CERTIFICATE_FILE": "/ovh/tls.crt",
        "CUSTOMER_OVH_KMS_PRIVATE_KEY_FILE": "/ovh/tls.key",
        **mail_env(c, "CUSTOMER_"),
        "CUSTOMER_PASSKEY_RP_ID": hosts["identity_ui"],
        "CUSTOMER_PASSKEY_ALLOWED_ORIGINS": auth_ui,
    }
    for setting, key in [
        ("CUSTOMER_ADMIN_SESSION_KEY", "admin-session-key"),
        ("CUSTOMER_USER_SESSION_KEY", "user-session-key"),
        ("CUSTOMER_CHALLENGE_KEY", "challenge-key"),
        ("CUSTOMER_DELIVERY_ENCRYPTION_KEY", "delivery-key"),
        ("CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER", "administrator-identifier"),
        ("CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER", "bootstrap-verifier"),
    ]:
        auth_values[setting + "_FILE"] = "/identity/" + key
    auth_env = env(auth_values) + [
        ref("CUSTOMER_DATABASE_URL", "auth360-login-db-app", "uri")
    ]
    out.append(
        deployment(
            "auth360-login-api",
            r["customer_api"],
            3002,
            auth_env,
            [
                secret_volume("identity", "auth360-login-runtime"),
                secret_volume("ovh", identity["credentials_secret"]),
                secret_volume(mail_volume, mail_secret),
            ],
            [
                mount("identity", "/identity"),
                mount("ovh", "/ovh"),
                mount(mail_volume, mail_path),
            ],
        )
    )
    out.append(
        deployment(
            "auth360-login-ui",
            r["customer_ui"],
            3012,
            env(
                {
                    "API_URL": "http://auth360-login-api:3002",
                    "CUSTOMER_UI_ENVIRONMENT": "production",
                    "CUSTOMER_UI_PUBLIC_ORIGIN": auth_ui,
                    "CUSTOMER_UI_SESSION_KEYS_FILE": "/identity/ui-session-key",
                    "HOST": "0.0.0.0",
                    "PORT": "3012",
                }
            ),
            [
                secret_volume(
                    "identity",
                    "auth360-login-runtime",
                    [("ui-session-key", "ui-session-key")],
                )
            ],
            [mount("identity", "/identity")],
            uid=1000,
        )
    )
    job = deployment(
        "auth360-bootstrap",
        r["bootstrap"],
        3000,
        env(
            {
                "AUTH360_BOOTSTRAP_STORE": "kubernetes",
                "AUTH360_BOOTSTRAP_NAMESPACE": NS,
                "AUTH360_PLATFORM_INSTALLATION_ID": c["installation"],
                "AUTH360_BOOTSTRAP_API_ORIGIN": "http://auth360-login-api:3002",
                "AUTH360_BOOTSTRAP_PUBLIC_API_ORIGIN": auth_api,
                "AUTH360_BOOTSTRAP_UI_ORIGIN": origin,
                "AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER": c.get(
                    "administrator_identifier", "operator@awwwkshay.com"
                ),
                "AUTH360_BOOTSTRAP_SIGNING_REFERENCE": identity["signing_key"],
            }
        ),
        [
            secret_volume("inputs", "auth360-bootstrap-inputs"),
            {"name": "state-dir", "emptyDir": {}},
        ],
        [
            mount("inputs", "/bootstrap-inputs"),
            {"name": "state-dir", "mountPath": "/secrets"},
        ],
        token=True,
    )
    pod = job["spec"]["template"]
    pod["spec"]["restartPolicy"] = "Never"
    for probe in ["readinessProbe", "startupProbe", "livenessProbe"]:
        pod["spec"]["containers"][0].pop(probe)
    out.append(
        obj(
            "Job",
            "auth360-bootstrap",
            {"backoffLimit": 0, "template": pod},
            api="batch/v1",
        )
    )
    if sales_enabled:
        sales = {
            "SALES_GENIE_ENVIRONMENT": "production",
            "SALES_GENIE_PUBLIC_ORIGIN": "https://" + hosts["sales_genie"],
        }
        sales.update(
            {
                "SALES_GENIE_" + key.upper(): value
                for key, value in c["sales_genie"].items()
            }
        )
        sales["SALES_GENIE_API_TRANSPORT"] = "kubernetes"
        sales["SALES_GENIE_JOURNAL_PATH"] = "/app/data/operations.sqlite"
        journal = obj(
            "PersistentVolumeClaim",
            "sales-genie-journal",
            {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": c["storage_class"],
                "resources": {"requests": {"storage": "2Gi"}},
            },
        )
        journal["metadata"]["annotations"] = {
            "argocd.argoproj.io/sync-options": "Delete=false,Prune=false"
        }
        out.append(journal)
        genie = deployment(
            "sales-genie",
            r["sales_genie"],
            3022,
            env(sales),
            [
                secret_volume("credentials", "sales-genie-credentials"),
                {
                    "name": "journal",
                    "persistentVolumeClaim": {"claimName": "sales-genie-journal"},
                },
            ],
            [
                mount("credentials", "/run/secrets"),
                {"name": "journal", "mountPath": "/app/data"},
            ],
        )
        genie["spec"]["replicas"] = 1
        out.append(genie)
    for name, port, host in [
        ("auth360-platform-api", 3001, None),
        ("auth360-platform-ui", 3000, hosts["platform"]),
        ("auth360-login-api", 3002, hosts["identity_api"]),
        ("auth360-login-ui", 3012, hosts["identity_ui"]),
        *([("sales-genie", 3022, hosts["sales_genie"])] if sales_enabled else []),
    ]:
        out.append(service(name, port))
        if host:
            out.append(ingress(name, host, port, c))
    # Static namespace default denial, followed by exact per-role traffic grants.
    out.append(
        obj(
            "NetworkPolicy",
            "default-deny",
            {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
            api="networking.k8s.io/v1",
        )
    )
    internet = {
        "ipBlock": {
            "cidr": "0.0.0.0/0",
            "except": [
                "0.0.0.0/8",
                "10.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "224.0.0.0/4",
                "240.0.0.0/4",
            ],
        }
    }
    dns = {
        "to": [
            {
                "namespaceSelector": {
                    "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
                },
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }
        ],
        "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
    }

    def peer(name):
        return {"podSelector": {"matchLabels": {"app.kubernetes.io/name": name}}}

    edges = {
        "auth360-platform-ui": [("auth360-platform-api", 3001)],
        "auth360-platform-api": [("auth360-login-api", 3002)],
        "auth360-bootstrap": [("auth360-login-api", 3002)],
        "auth360-login-ui": [("auth360-login-api", 3002)],
    }
    db_peers = {
        "auth360-platform-api": "auth360-platform-db",
        "auth360-worker": "auth360-platform-db",
        "auth360-login-api": "auth360-login-db",
    }
    for name in [
        "auth360-platform-api",
        "auth360-platform-ui",
        "auth360-worker",
        "auth360-login-api",
        "auth360-login-ui",
        "auth360-bootstrap",
        *(["sales-genie"] if sales_enabled else []),
    ]:
        incoming = [
            peer(source)
            for source, targets in edges.items()
            if any(target == name for target, _ in targets)
        ]
        if name in [
            "auth360-platform-ui",
            "auth360-login-api",
            "auth360-login-ui",
            "sales-genie",
        ]:
            incoming.append(
                {
                    "namespaceSelector": {
                        "matchLabels": {"kubernetes.io/metadata.name": "ingress-nginx"}
                    }
                }
            )
        egress = [
            dns,
            *[
                {"to": [peer(target)], "ports": [{"port": port}]}
                for target, port in edges.get(name, [])
            ],
        ]
        if name in db_peers:
            egress.append(
                {
                    "to": [
                        {
                            "podSelector": {
                                "matchLabels": {"cnpg.io/cluster": db_peers[name]}
                            }
                        }
                    ],
                    "ports": [{"port": 5432}],
                }
            )
        if name in ["auth360-login-api", "auth360-worker", "sales-genie"]:
            egress.append(
                {
                    "to": [internet],
                    "ports": [{"port": 443}]
                    if relay
                    else [{"port": 443}, {"port": c["smtp"]["port"]}],
                }
            )
        if relay and name in {"auth360-login-api", "auth360-worker"}:
            egress.append(
                {
                    "to": [{"ipBlock": {"cidr": relay["egress_cidr"]}}],
                    "ports": [{"protocol": "TCP", "port": 443}],
                }
            )
        if name == "auth360-worker":
            egress.append(
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": "ingress-nginx"
                                }
                            }
                        }
                    ],
                    "ports": [{"port": 443}],
                }
            )
        if name in ["auth360-worker", "sales-genie"]:
            egress.append(
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {"kubernetes.io/metadata.name": MANAGED}
                            }
                        }
                    ],
                    "ports": [{"port": 3002}, {"port": 3012}],
                }
            )
        out.append(
            obj(
                "NetworkPolicy",
                name,
                {
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": name}},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [{"from": incoming}] if incoming else [],
                    "egress": egress,
                },
                api="networking.k8s.io/v1",
            )
        )
    # Cilium resolves the Kubernetes API endpoints, including DNAT/private node addresses.
    out.append(
        obj(
            "CiliumNetworkPolicy",
            "kubernetes-control",
            {
                "endpointSelector": {
                    "matchExpressions": [
                        {
                            "key": "app.kubernetes.io/name",
                            "operator": "In",
                            "values": ["auth360-worker", "auth360-bootstrap"],
                        }
                    ]
                },
                "egress": [
                    {
                        "toEntities": ["kube-apiserver"],
                        "toPorts": [
                            {
                                "ports": [
                                    {"port": "443", "protocol": "TCP"},
                                    {"port": "6443", "protocol": "TCP"},
                                ]
                            }
                        ],
                    }
                ],
            },
            api="cilium.io/v2",
        )
    )
    for name in ["auth360-platform-db", "auth360-login-db"]:
        clients = [
            peer(source) for source, target in db_peers.items() if target == name
        ]
        out.append(
            obj(
                "NetworkPolicy",
                name,
                {
                    "podSelector": {"matchLabels": {"cnpg.io/cluster": name}},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [
                        {"from": clients, "ports": [{"port": 5432}]},
                        {
                            "from": [
                                {
                                    "namespaceSelector": {
                                        "matchLabels": {
                                            "kubernetes.io/metadata.name": "cnpg-system"
                                        }
                                    }
                                }
                            ],
                            "ports": [{"port": 8000}],
                        },
                    ],
                    "egress": [dns, {"to": [internet], "ports": [{"port": 443}]}],
                },
                api="networking.k8s.io/v1",
            )
        )
        out.append(
            obj(
                "CiliumNetworkPolicy",
                name,
                {
                    "endpointSelector": {"matchLabels": {"cnpg.io/cluster": name}},
                    "egress": [
                        {
                            "toEntities": ["kube-apiserver"],
                            "toPorts": [
                                {
                                    "ports": [
                                        {"port": "443", "protocol": "TCP"},
                                        {"port": "6443", "protocol": "TCP"},
                                    ]
                                }
                            ],
                        }
                    ],
                },
                api="cilium.io/v2",
            )
        )
    # Argo waits for the identity dependency and resumable bootstrap before the BFF/API.
    for value in out:
        kind = value["kind"]
        name = value["metadata"]["name"]
        wave = (
            -20
            if kind
            in [
                "Namespace",
                "StorageClass",
                "ServiceAccount",
                "Role",
                "RoleBinding",
                "ConfigMap",
                "NetworkPolicy",
                "CiliumNetworkPolicy",
                "ResourceQuota",
                "LimitRange",
            ]
            else -10
            if kind in ["Cluster", "ScheduledBackup"]
            else -5
            if name.startswith("auth360-login")
            else 0
            if kind == "Job"
            else 5
        )
        value["metadata"].setdefault("annotations", {})[
            "argocd.argoproj.io/sync-wave"
        ] = str(wave)
    # No automatic pruning of data, namespaces, credentials or database recovery state.
    for value in out:
        if value["kind"] in [
            "Namespace",
            "Cluster",
            "PersistentVolumeClaim",
            "StorageClass",
        ]:
            value["metadata"].setdefault("annotations", {})[
                "argocd.argoproj.io/sync-options"
            ] = "Delete=false,Prune=false"
    return {"apiVersion": "v1", "kind": "List", "items": out}


def preflight(c, r):
    errors = []
    try:
        relay_settings(c)
    except (ValueError, KeyError, TypeError):
        errors.append("Invalid or conflicting mail transport settings")
    enabled = c.get("sales_genie_enabled", False)
    required_images = (
        REQUIRED_IMAGES if enabled is True else REQUIRED_IMAGES - {"sales_genie"}
    )
    try:
        assert UUID(c["installation"]).int
        seen_keys = set()
        for profile in [c["platform_auth"], *c["profiles"].values()]:
            assert UUID(profile["domain"]).int
            for key in ["signing_key", "wrapping_key", "vault_key"]:
                identity = (profile["domain"], profile[key])
                assert UUID(profile[key]).int and identity not in seen_keys
                seen_keys.add(identity)
    except (KeyError, ValueError, AssertionError):
        errors.append(
            "Supply distinct immutable installation/domain/profile key identities"
        )
    try:
        destinations = [
            c["backup_destination"],
            c["platform_auth"]["backup_destination"],
            *[profile["backup_destination"] for profile in c["profiles"].values()],
        ]
        buckets = []
        for value in destinations:
            assert isinstance(value, str) and value.startswith("s3://")
            parsed = urlsplit(value)
            bucket = parsed.netloc
            assert parsed.scheme == "s3" and not parsed.query and not parsed.fragment
            assert (
                re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)
                and ".." not in bucket
            )
            assert not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", bucket)
            assert not any(
                part in [".", ".."] or "%" in part for part in parsed.path.split("/")
            )
            buckets.append(bucket)
        assert len(set(buckets)) == len(buckets)
    except (KeyError, ValueError, TypeError, AssertionError):
        errors.append(
            "Supply a distinct canonical S3 backup bucket for platform, login and every managed profile"
        )
    for name in sorted(required_images - r.keys()):
        errors.append("Missing immutable image pin: " + name)
    if not c.get("profiles"):
        errors.append(
            "At least one independently scoped managed custody profile is required"
        )
    for name, image in r.items():
        if name == "sales_genie" and enabled is not True:
            continue
        if (
            not isinstance(image, str)
            or not re.fullmatch(
                r"[a-z0-9./_-]+:[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9._-]+)?@sha256:[a-f0-9]{64}"
                if name == "postgres"
                else r"[a-z0-9./_-]+@sha256:[a-f0-9]{64}",
                image,
            )
            or image.endswith("0" * 64)
        ):
            errors.append("Immutable published digest required: " + name)
    enabled = c.get("sales_genie_enabled", False)
    if not isinstance(enabled, bool):
        errors.append("sales_genie_enabled must be an explicit boolean")
    checked = (
        c
        if enabled
        else {key: value for key, value in c.items() if key != "sales_genie"}
    )
    if "REPLACE" in json.dumps(checked):
        errors.append("Replace all operator configuration placeholders")
    if enabled:
        try:
            deployment = str(UUID(c["sales_genie_deployment"]))
            sales = c["sales_genie"]
            for key in ["client_id", "calendar_connector_id", "gmail_connector_id"]:
                assert str(UUID(sales[key])) == sales[key]
            assert sales["calendar_connector_id"] != sales["gmail_connector_id"]
            assert sales["issuer"].startswith("https://" + deployment + ".")
            assert (
                sales["api_url"]
                == f"http://ci-{deployment}-api.auth360-managed.svc:3002"
            )
            assert sales["gemini_model"].startswith("gemini-")
        except (KeyError, ValueError, AssertionError, TypeError):
            errors.append(
                "Enabled Sales Genie requires its registered deployment, client, connectors and model"
            )
    if c.get("dns_ownership_verified") is not True:
        errors.append(
            "Verify domain registration, DNS authority and each actual hostname depth before activation"
        )
    if c.get("capacity_approved") is not True:
        errors.append(
            "Measured capacity approval is required; current nodes have no assumed headroom"
        )
    if c.get("secret_inventory_verified") is not True:
        errors.append(
            "Verify scoped OVH/SMTP/GHCR/backup/runtime/bootstrap Secrets in both namespaces"
        )
    if len(set(c["hosts"].values())) != len(c["hosts"]):
        errors.append(
            "Public hosts must be distinct and exclude existing portfolio/FinSnap hosts"
        )
    if c["hosts"]["managed_api_suffix"] == "customer." + c["hosts"]["platform"]:
        errors.append(
            "Customer API and console issuers require distinct browser origins"
        )
    for host in c["hosts"].values():
        if (
            not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host)
            or host.endswith(".localhost")
            or host in ["finsnap.awwwkshay.com", "awwwkshay.com", "www.awwwkshay.com"]
        ):
            errors.append("Invalid or existing public hostname")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=HERE / "config.example.json")
    parser.add_argument("--release", type=Path, default=HERE / "release.example.json")
    parser.add_argument("--output", type=Path, default=HERE / "base" / "resources.json")
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    release = json.loads(args.release.read_text())
    if args.preflight:
        errors = preflight(config, release)
        if errors:
            raise SystemExit(
                "Deployment prerequisites missing:\n- " + "\n- ".join(errors)
            )
        print(
            "Local release prerequisites verified; live KMS/SMTP/cluster/restore/provider acceptance remains pending"
        )
        return
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(render(config, release), sort_keys=True, indent=2) + "\n"
    )


if __name__ == "__main__":
    main()
