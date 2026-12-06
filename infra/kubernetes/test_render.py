"""Offline regression checks for the portable release and namespace boundary."""

import copy
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import render

HERE = Path(__file__).resolve().parent
MODULE = importlib.util.spec_from_file_location("portable_sync", HERE / "sync.py")
portable_sync = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(portable_sync)


class PortableReleaseTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((HERE / "config.example.json").read_text())
        self.release = json.loads((HERE / "release.example.json").read_text())

    def ready_fixture(self):
        """Synthetic offline inputs; never evidence of real credentials/capacity."""
        self.config["backup_destination"] = "s3://fixture-auth360-backups"
        self.config["platform_auth"]["backup_destination"] = (
            "s3://fixture-auth360-login"
        )
        for i, profile in enumerate(self.config["profiles"].values()):
            profile["backup_destination"] = f"s3://fixture-profile-{i}"
        self.config["smtp"]["host"] = "smtp.example.com"
        self.config["sales_genie"] = {
            key: value.replace("REPLACE", "fixture")
            for key, value in self.config["sales_genie"].items()
        }
        self.config["dns_ownership_verified"] = True
        self.config["capacity_approved"] = True
        self.config["secret_inventory_verified"] = True
        self.release = {
            key: image.replace("0" * 64, "a" * 64)
            for key, image in self.release.items()
        }

    def test_relay_routes_static_and_managed_mail_without_smtp(self):
        self.ready_fixture()
        self.config.pop("smtp")
        self.config["relay360"] = {
            "endpoint": "https://relay.internal.test",
            "sender_id": "identity-email",
            "egress_cidr": "10.20.30.40/32",
        }
        self.assertEqual(render.preflight(self.config, self.release), [])
        resources = render.render(self.config, self.release)["items"]
        deployments = {
            r["metadata"]["name"]: r for r in resources if r["kind"] == "Deployment"
        }
        for name, prefix in [
            ("auth360-worker", "AUTH360_PLATFORM_"),
            ("auth360-login-api", "CUSTOMER_"),
        ]:
            pod = deployments[name]["spec"]["template"]["spec"]
            env = {v["name"]: v.get("value") for v in pod["containers"][0]["env"]}
            self.assertEqual(env[prefix + "MAIL_TRANSPORT"], "relay360")
            self.assertEqual(
                env[prefix + "RELAY360_SERVICE_KEY_FILE"], "/mail/service-key"
            )
            self.assertFalse(any("SMTP" in key for key in env))
            self.assertTrue(
                any(
                    v.get("secret", {}).get("secretName") == "auth360-relay360"
                    for v in pod["volumes"]
                )
            )
        config = next(
            r
            for r in resources
            if r["kind"] == "ConfigMap"
            and r["metadata"]["name"] == "auth360-runtime-config"
        )
        worker = json.loads(config["data"]["worker.json"])
        self.assertEqual(worker["relay360"]["service_key_file"], "/mail/service-key")
        self.assertFalse(any(key.startswith("smtp_") for key in worker))
        policies = [r for r in resources if r["kind"] == "NetworkPolicy"]
        for name in ["auth360-login-api", "auth360-worker"]:
            policy = next(
                p
                for p in policies
                if p["spec"]["podSelector"]
                .get("matchLabels", {})
                .get("app.kubernetes.io/name")
                == name
            )
            self.assertTrue(
                any(
                    rule.get("to") == [{"ipBlock": {"cidr": "10.20.30.40/32"}}]
                    for rule in policy["spec"]["egress"]
                )
            )
        for field, bad in [
            ("endpoint", "http://relay.internal.test"),
            ("endpoint", "https://user:key@relay.internal.test"),
            ("egress_cidr", "10.0.0.0/8"),
        ]:
            invalid = copy.deepcopy(self.config)
            invalid["relay360"][field] = bad
            self.assertIn(
                "Invalid or conflicting mail transport settings",
                render.preflight(invalid, self.release),
            )
        self.config["smtp"] = {"host": "smtp.example.test"}
        self.assertIn(
            "Invalid or conflicting mail transport settings",
            render.preflight(self.config, self.release),
        )

    def test_dedicated_backup_destinations_and_worker_contract(self):
        self.ready_fixture()
        self.assertEqual(render.preflight(self.config, self.release), [])
        resources = render.render(self.config, self.release)["items"]
        clusters = {
            r["metadata"]["name"]: r for r in resources if r["kind"] == "Cluster"
        }
        self.assertEqual(
            clusters["auth360-platform-db"]["spec"]["backup"]["barmanObjectStore"][
                "destinationPath"
            ],
            "s3://fixture-auth360-backups/auth360-platform-db",
        )
        self.assertEqual(
            clusters["auth360-login-db"]["spec"]["backup"]["barmanObjectStore"][
                "destinationPath"
            ],
            "s3://fixture-auth360-login/auth360-login-db",
        )
        config = next(
            r
            for r in resources
            if r["kind"] == "ConfigMap"
            and r["metadata"]["name"] == "auth360-runtime-config"
        )
        worker = json.loads(config["data"]["worker.json"])
        self.assertNotIn("backup_destination", worker)
        for key, profile in worker["profiles"].items():
            self.assertEqual(
                profile["backup_destination"],
                self.config["profiles"][key]["backup_destination"],
            )

    def test_backup_preflight_rejects_missing_shared_and_noncanonical_buckets(self):
        self.ready_fixture()
        for invalid in [
            None,
            "s3://fixture-auth360-backups/other-prefix",
            "https://other-bucket",
            "s3://user@bucket",
            "s3://bucket:443/path",
            "s3://bucket?token=x",
            "s3://127.0.0.1/path",
            "s3://bucket/a/../b",
            "s3://bucket/%2e%2e",
            "S3://bucket/path",
        ]:
            with self.subTest(value=invalid):
                config = copy.deepcopy(self.config)
                if invalid is None:
                    del config["platform_auth"]["backup_destination"]
                else:
                    config["platform_auth"]["backup_destination"] = invalid
                self.assertTrue(
                    any(
                        "distinct canonical S3 backup bucket" in error
                        for error in render.preflight(config, self.release)
                    )
                )
        config = copy.deepcopy(self.config)
        next(iter(config["profiles"].values()))["backup_destination"] = config[
            "platform_auth"
        ]["backup_destination"]
        self.assertTrue(render.preflight(config, self.release))

    def test_postgres_pin_keeps_cnpg_version_tag_and_content_digest(self):
        self.ready_fixture()
        self.assertEqual(render.preflight(self.config, self.release), [])
        for image in [
            self.release["postgres"].replace(":17.12", ""),
            self.release["postgres"].replace(":17.12", ":latest"),
            self.release["postgres"].split("@")[0],
        ]:
            release = dict(self.release, postgres=image)
            self.assertTrue(
                any(
                    "Immutable published digest required: postgres" in e
                    for e in render.preflight(self.config, release)
                )
            )

    def test_example_is_reproducible_but_not_deployable(self):
        expected = json.loads((HERE / "base/resources.json").read_text())
        self.assertEqual(render.render(self.config, self.release), expected)
        errors = render.preflight(self.config, self.release)
        self.assertTrue(any("capacity" in error for error in errors))
        self.assertTrue(any("Secrets" in error for error in errors))
        self.assertTrue(any("digest" in error for error in errors))
        self.assertTrue(any("placeholders" in error for error in errors))

    def test_complete_fixture_and_each_missing_pin(self):
        self.ready_fixture()
        self.assertEqual(render.preflight(self.config, self.release), [])
        for name in render.REQUIRED_IMAGES - {"sales_genie"}:
            with self.subTest(image=name):
                incomplete = dict(self.release)
                incomplete.pop(name)
                self.assertIn(
                    "Missing immutable image pin: " + name,
                    render.preflight(self.config, incomplete),
                )
        for invalid in [None, 42, "ghcr.io/example/api:latest"]:
            invalid_release = dict(self.release, platform_api=invalid)
            self.assertTrue(render.preflight(self.config, invalid_release))

    def test_approvals_require_boolean_true(self):
        self.ready_fixture()
        for gate in [
            "capacity_approved",
            "secret_inventory_verified",
            "dns_ownership_verified",
        ]:
            for value in [False, "true", "false", 1, None]:
                config = copy.deepcopy(self.config)
                config[gate] = value
                self.assertTrue(render.preflight(config, self.release))

    def test_host_and_key_collisions_are_rejected(self):
        self.ready_fixture()
        for host in [
            "awwwkshay.com",
            "finsnap.awwwkshay.com",
            "www.awwwkshay.com",
            "http://auth360cloud.com",
            "auth.localhost",
        ]:
            with self.subTest(host=host):
                config = copy.deepcopy(self.config)
                config["hosts"]["platform"] = host
                self.assertTrue(render.preflight(config, self.release))
        profile = next(iter(self.config["profiles"].values()))
        profile["wrapping_key"] = profile["signing_key"]
        self.assertTrue(render.preflight(self.config, self.release))

    def test_independent_login_and_domain_namespace_layout(self):
        self.ready_fixture()
        resources = render.render(self.config, self.release)["items"]
        deployments = {
            item["metadata"]["name"]: item
            for item in resources
            if item["kind"] == "Deployment"
        }

        def values(item):
            return {
                entry["name"]: entry.get("value")
                for entry in item["spec"]["template"]["spec"]["containers"][0]["env"]
            }

        self.assertEqual(
            values(deployments["auth360-platform-ui"])["AUTH360_PLATFORM_UI_ORIGIN"],
            "https://auth360cloud.com",
        )
        login = values(deployments["auth360-login-api"])
        self.assertEqual(
            login["CUSTOMER_PUBLIC_ORIGIN"], "https://login-api.auth360cloud.com"
        )
        self.assertEqual(
            login["CUSTOMER_AUTH_UI_ORIGIN"], "https://login.auth360cloud.com"
        )
        self.assertEqual(login["CUSTOMER_PASSKEY_RP_ID"], "login.auth360cloud.com")
        bootstrap = next(item for item in resources if item["kind"] == "Job")
        self.assertEqual(
            values(bootstrap)["AUTH360_BOOTSTRAP_UI_ORIGIN"], "https://auth360cloud.com"
        )
        hosts = {
            rule["host"]
            for item in resources
            if item["kind"] == "Ingress"
            for rule in item["spec"]["rules"]
        }
        self.assertEqual(
            hosts,
            {
                "auth360cloud.com",
                "login.auth360cloud.com",
                "login-api.auth360cloud.com",
            },
        )
        self.assertTrue(
            all(
                path["path"] == "/"
                for item in resources
                if item["kind"] == "Ingress"
                for rule in item["spec"]["rules"]
                for path in rule["http"]["paths"]
            )
        )
        runtime = next(
            item
            for item in resources
            if item["kind"] == "ConfigMap"
            and item["metadata"]["name"] == "auth360-runtime-config"
        )
        self.assertEqual(
            json.loads(runtime["data"]["provisioning.json"])["api_domain"],
            "api.customer.auth360cloud.com",
        )
        collision = copy.deepcopy(self.config)
        collision["hosts"]["managed_api_suffix"] = "customer.auth360cloud.com"
        self.assertTrue(render.preflight(collision, self.release))

    def test_retention_worker_privileges_and_private_inputs(self):
        resources = render.render(self.config, self.release)["items"]
        worker = next(
            item
            for item in resources
            if item["kind"] == "Deployment"
            and item["metadata"]["name"] == "auth360-worker"
        )["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(
            worker["readinessProbe"]["exec"]["command"],
            ["/usr/local/bin/auth360-worker", "--healthcheck"],
        )
        self.assertEqual(
            {
                item["metadata"]["name"]
                for item in resources
                if item["kind"] == "Namespace"
            },
            {"auth360", "auth360-managed"},
        )
        self.assertFalse(
            any(
                item["kind"] in ["Secret", "ClusterRole", "ClusterRoleBinding"]
                for item in resources
            )
        )
        worker_role = next(
            item
            for item in resources
            if item["kind"] == "Role" and item["metadata"]["name"] == "auth360-worker"
        )
        self.assertEqual(worker_role["metadata"]["namespace"], "auth360-managed")
        for rule in worker_role["rules"]:
            self.assertNotIn("*", rule["verbs"])
            self.assertNotIn("persistentvolumeclaims", rule["resources"])
            if "secrets" in rule["resources"]:
                self.assertNotIn("delete", rule["verbs"])
        for item in resources:
            if item["kind"] in [
                "Namespace",
                "StorageClass",
                "Cluster",
                "PersistentVolumeClaim",
            ]:
                self.assertIn(
                    "Prune=false",
                    item["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
                )
            if item["kind"] == "Deployment":
                pod = item["spec"]["template"]["spec"]
                self.assertEqual(
                    pod["automountServiceAccountToken"],
                    item["metadata"]["name"] == "auth360-worker",
                )
                self.assertFalse(any("hostPath" in volume for volume in pod["volumes"]))
                if item["metadata"]["name"] == "sales-genie":
                    self.assertEqual(item["spec"]["replicas"], 0)
        rendered = json.dumps(resources)
        self.assertNotIn("localhost", rendered)
        self.assertNotIn("auth360-demo.awwwkshay.com", rendered)
        platform_ingress = next(
            item
            for item in resources
            if item["kind"] == "Ingress"
            and item["metadata"]["name"] == "auth360-platform-ui"
        )
        self.assertEqual(
            platform_ingress["spec"]["rules"][0]["host"], "auth360cloud.com"
        )

    def test_sync_is_exact_and_excludes_private_config(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            portable_sync.sync(destination)
            portable_sync.sync(destination, check=True)
            self.assertEqual(
                {
                    path.relative_to(destination)
                    for path in destination.rglob("*")
                    if path.is_file()
                },
                set(portable_sync.FILES),
            )
            (destination / "base/resources.json").write_text("drift")
            with self.assertRaises(SystemExit):
                portable_sync.sync(destination, check=True)

    def test_preflight_failure_does_not_write_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "resources.json"
            result = subprocess.run(
                [
                    "python3",
                    str(HERE / "render.py"),
                    "--preflight",
                    "--output",
                    str(output),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Deployment prerequisites missing", result.stderr)
            self.assertFalse(output.exists())

    def test_disabled_example_creates_no_workload_route_storage_or_dependency(self):
        self.ready_fixture()
        self.config.pop("sales_genie")
        self.config["hosts"].pop("sales_genie")
        self.release.pop("sales_genie")
        self.assertEqual(render.preflight(self.config, self.release), [])
        resources = render.render(self.config, self.release)["items"]
        self.assertFalse(any("sales-genie" in r["metadata"]["name"] for r in resources))
        worker = next(
            r
            for r in resources
            if r["kind"] == "ConfigMap"
            and r["metadata"]["name"] == "auth360-runtime-config"
        )
        self.assertIsNone(
            json.loads(worker["data"]["worker.json"])["sales_genie_deployment"]
        )

    def test_sales_genie_is_enabled_only_after_independent_registration(self):
        self.ready_fixture()
        self.config["sales_genie"]["client_id"] = "REPLACE"
        self.assertEqual(render.preflight(self.config, self.release), [])
        self.config["sales_genie_enabled"] = True
        self.assertTrue(render.preflight(self.config, self.release))
        deployment = "30000000-0000-4000-8000-000000000001"
        self.config["sales_genie_deployment"] = deployment
        self.config["sales_genie"].update(
            {
                "issuer": f"https://{deployment}.api.customer.auth360cloud.com/directories/30000000-0000-4000-8000-000000000002",
                "api_url": f"http://ci-{deployment}-api.auth360-managed.svc:3002",
                "client_id": "30000000-0000-4000-8000-000000000003",
                "calendar_connector_id": "30000000-0000-4000-8000-000000000004",
                "gmail_connector_id": "30000000-0000-4000-8000-000000000005",
                "gemini_model": "gemini-fixture",
            }
        )
        self.assertEqual(render.preflight(self.config, self.release), [])
        sales = next(
            v
            for v in render.render(self.config, self.release)["items"]
            if v["kind"] == "Deployment" and v["metadata"]["name"] == "sales-genie"
        )
        self.assertEqual(sales["spec"]["replicas"], 1)


if __name__ == "__main__":
    unittest.main()
