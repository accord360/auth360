"""Exercise real worker recovery in a disposable root Compose installation.

Seeds trusted job intent directly; API authorization/idempotency have separate
PostgreSQL tests. Never uses or mutates the normal installation's data.
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "reset", ROOT / "scripts/test-platform-reset.py"
)
assert spec is not None and spec.loader is not None
reset: Any = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reset)
run = reset.run


def main():
    project = "auth360-vault-" + uuid.uuid4().hex[:10]
    config = json.loads(
        run(
            "docker",
            "compose",
            "--profile",
            "*",
            "config",
            "--format",
            "json",
            capture=True,
        )
    )
    for group in ["services", "networks", "volumes"]:
        config[group] = {
            k: v
            for k, v in config.get(group, {}).items()
            if not k.startswith("customer-")
        }
    config.pop("x-auth360-managed", None)
    config["name"] = "${COMPOSE_PROJECT_NAME}"
    for group in ["networks", "volumes"]:
        for value in config[group].values():
            value.pop("name", None)
    for name, service in config["services"].items():
        if "build" in service and "image" not in service:
            service["image"] = "auth360-" + name + ":latest"
        for port in service.get("ports", []):
            port["published"] = str(reset.unused_port())
    config["services"]["platform-worker"]["environment"]["COMPOSE_PROJECT_NAME"] = (
        project
    )
    new_worker = run(
        "docker",
        "image",
        "inspect",
        "--format",
        "{{.Id}}",
        "auth360-platform-worker:latest",
        capture=True,
    ).strip()
    legacy_worker = os.environ["AUTH360_LEGACY_WORKER_IMAGE"]
    config["services"]["platform-worker"]["image"] = legacy_worker
    unrelated = set(run("docker", "ps", "-aq", capture=True).splitlines())
    with tempfile.TemporaryDirectory(prefix=project + "-", dir=ROOT) as name:
        root = Path(name)
        for service in ["platform-material", "platform-worker"]:
            for mount in config["services"][service]["volumes"]:
                if mount["target"] == "/workspace":
                    mount["source"] = str(root)
        (root / "docker-compose.yml").write_text(json.dumps(config))
        (root / ".env").write_text(
            f"COMPOSE_PROJECT_NAME={project}\nCOMPOSE_PROFILES=*\n"
        )

        def compose(*args, capture=False):
            return run("docker", "compose", *args, cwd=root, capture=capture)

        def sql(
            statement, service="platform-postgres", database="auth360", user="postgres"
        ):
            return compose(
                "exec",
                "-T",
                service,
                "psql",
                "-U",
                user,
                "-d",
                database,
                "-v",
                "ON_ERROR_STOP=1",
                "-Atc",
                statement,
                capture=True,
            ).strip()

        def wait(query, expected, timeout=150):
            until = time.monotonic() + timeout
            while time.monotonic() < until:
                if sql(query) == expected:
                    return
                time.sleep(1)
            raise AssertionError(f"Expected fixture state {expected}")

        actor, workspace, first, second = [str(uuid.uuid4()) for _ in range(4)]

        def state(deployment):
            return f"SELECT status FROM platform.platform_deployments WHERE id='{deployment}'"

        def enqueue(deployment, command):
            status, desired = {
                "retry": ("provisioning", "running"),
                "start": ("starting", "running"),
                "stop": ("stopping", "stopped"),
                "retire": ("retiring", "retired"),
            }[command]
            sql(
                f"BEGIN; UPDATE platform.platform_deployments SET status='{status}',desired_state='{desired}',revision=revision+1 WHERE id='{deployment}'; INSERT INTO platform.platform_jobs(id,workspace_id,deployment_id,actor_id,command) VALUES('{uuid.uuid4()}','{workspace}','{deployment}','{actor}','{command}'); COMMIT;"
            )

        def customer_sql(deployment, statement):
            return sql(statement, f"customer-{deployment}-db", "customer", "customer")

        try:
            compose(
                "up",
                "-d",
                "--no-build",
                "platform-auth-bootstrap",
                "platform-auth-ui",
                "platform-worker",
            )
            compose("wait", "platform-auth-bootstrap")
            wait(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='platform' AND table_name='platform_jobs'",
                "1",
            )
            compose("stop", "platform-worker")
            sql(
                f"INSERT INTO platform.platform_principals(id,issuer,subject) VALUES('{actor}','https://fixture.test','vault-recovery'); INSERT INTO platform.platform_workspaces(id,kind,name) VALUES('{workspace}','team','Vault fixture'); INSERT INTO platform.platform_memberships(workspace_id,principal_id,role) VALUES('{workspace}','{actor}','owner');"
            )
            for deployment, port in [(first, 32974), (second, 32975)]:
                sql(
                    f"INSERT INTO platform.platform_deployments(workspace_id,id,name,product,administrator_identifier,status,desired_state,desired_version,api_port,ui_port) VALUES('{workspace}','{deployment}','Vault fixture','customer_identity','vault@example.test','requested','running','local-v1',{port},{port + 1000}); INSERT INTO platform.platform_jobs(id,workspace_id,deployment_id,actor_id,command) VALUES('{uuid.uuid4()}','{workspace}','{deployment}','{actor}','create');"
                )
            compose("up", "-d", "--no-deps", "platform-worker")
            for deployment in [first, second]:
                wait(state(deployment), "ready")
            enqueue(second, "stop")
            wait(state(second), "stopped")
            compose("stop", "platform-worker")
            # Change only the worker in the disposable fixture; customer image pins stay intact.
            config["services"]["platform-worker"]["image"] = new_worker
            (root / "docker-compose.yml").write_text(json.dumps(config))
            before = json.loads((root / "docker-compose.override.yml").read_text())

            def reject_upgrade(deployment, reason):
                protected = sql(
                    "SELECT string_agg(md5(protected_config),',' ORDER BY deployment_id) FROM platform.platform_deployment_secrets"
                )
                inventory = (root / "docker-compose.override.yml").read_bytes()
                containers = compose("ps", "-aq", capture=True).splitlines()
                result = subprocess.run(
                    [
                        "docker",
                        "compose",
                        "run",
                        "--rm",
                        "--no-deps",
                        "platform-worker",
                        "upgrade-vault",
                        deployment,
                    ],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert result.returncode != 0 and reason in result.stderr, reason
                assert protected == sql(
                    "SELECT string_agg(md5(protected_config),',' ORDER BY deployment_id) FROM platform.platform_deployment_secrets"
                )
                assert inventory == (root / "docker-compose.override.yml").read_bytes()
                assert containers == compose("ps", "-aq", capture=True).splitlines()

            reject_upgrade(str(uuid.uuid4()), "deployment not found")
            job = str(uuid.uuid4())
            sql(
                f"INSERT INTO platform.platform_jobs(id,workspace_id,deployment_id,actor_id,command) VALUES('{job}','{workspace}','{first}','{actor}','retry')"
            )
            reject_upgrade(first, "pending deployment jobs")
            sql(f"DELETE FROM platform.platform_jobs WHERE id='{job}'")
            for field in ["installation", "workspace", "custody"]:
                document = json.loads(json.dumps(before))
                if field == "installation":
                    document["x-auth360-managed"]["installation"] = str(uuid.uuid4())
                elif field == "workspace":
                    record = next(
                        row
                        for row in document["x-auth360-managed"]["records"]
                        if row["id"] == first
                    )
                    record["workspace"] = str(uuid.uuid4())
                else:
                    document["services"][f"customer-{first}-api"]["environment"][
                        "CUSTOMER_VAULT_BACKEND"
                    ] = "aws_kms"
                (root / "docker-compose.override.yml").write_text(json.dumps(document))
                try:
                    reject_upgrade(
                        first,
                        {
                            "installation": "ownership mismatch",
                            "workspace": "owned deployment required",
                            "custody": "custom vault custody",
                        }[field],
                    )
                finally:
                    (root / "docker-compose.override.yml").write_text(
                        json.dumps(before)
                    )
            for deployment in [first, second]:
                compose(
                    "run",
                    "--rm",
                    "--no-deps",
                    "platform-worker",
                    "upgrade-vault",
                    deployment,
                )
                original = sql(
                    f"SELECT md5(protected_config) FROM platform.platform_deployment_secrets WHERE deployment_id='{deployment}'"
                )
                compose(
                    "run",
                    "--rm",
                    "--no-deps",
                    "platform-worker",
                    "upgrade-vault",
                    deployment,
                )
                assert original == sql(
                    f"SELECT md5(protected_config) FROM platform.platform_deployment_secrets WHERE deployment_id='{deployment}'"
                )
            after = json.loads((root / "docker-compose.override.yml").read_text())
            assert (
                before["x-auth360-managed"]["images"]
                == after["x-auth360-managed"]["images"]
            )
            assert sql(state(first)) == "ready" and sql(state(second)) == "stopped"
            assert not compose(
                "ps", "-q", f"customer-{second}-api", capture=True
            ).strip()
            # Establish known credentials only in this disposable customer database.
            password = "Vault-fixture-Password-123!"
            verifier = run(
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "python",
                "auth360-platform-auth-material:latest",
                "-c",
                "from argon2 import PasswordHasher; print(PasswordHasher(time_cost=2,memory_cost=19456,parallelism=1).hash('Vault-fixture-Password-123!'))",
                capture=True,
            ).strip()
            directory = str(uuid.uuid4())
            customer_sql(
                first,
                f"UPDATE customer_administrator_credentials SET password_hash='{verifier}'; UPDATE customer_administrators SET must_rotate_credential=false; INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES('{directory}','Vault fixture','http://localhost:32974/identity-directories/{directory}','active','closed')",
            )

            def probe():
                compose(
                    "run",
                    "--rm",
                    "--no-deps",
                    "-e",
                    f"FIXTURE_DEPLOYMENT={first}",
                    "-e",
                    f"FIXTURE_DIRECTORY={directory}",
                    "-e",
                    f"FIXTURE_PASSWORD={password}",
                    "-e",
                    "FIXTURE_API_PORT=32974",
                    "--entrypoint",
                    "python3",
                    "platform-worker",
                    str(ROOT / "scripts/platform-vault-probe.py").replace(
                        str(ROOT), "/workspace-source"
                    ),
                )

            # The fixture /workspace is disposable; mount only the maintained probe separately.
            config["services"]["platform-worker"]["volumes"].append(
                {
                    "type": "bind",
                    "source": str(ROOT / "scripts/platform-vault-probe.py"),
                    "target": "/workspace-source/scripts/platform-vault-probe.py",
                    "read_only": True,
                }
            )
            (root / "docker-compose.yml").write_text(json.dumps(config))
            probe()
            source_container = compose(
                "ps", "-q", f"customer-{first}-db", capture=True
            ).strip()
            run(
                sys.executable,
                str(ROOT / "scripts/test-platform-customer-restore.py"),
                "--source-container",
                source_container,
            )
            # Hash only: do not expose fixture encryption keys in test logs.
            key_checks = """import hashlib,json,os,stat; from pathlib import Path
ids=json.loads(os.environ['FIXTURE_IDS']); maps=[{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (Path('/managed-material')/id).iterdir() if p.is_file() and not p.name.startswith('.')} for id in ids]
assert maps[0]['vault-key'] != maps[1]['vault-key']
for id,m in zip(ids,maps):
 assert all(v != m['vault-key'] for k,v in m.items() if k != 'vault-key')
 assert stat.S_IMODE((Path('/managed-material')/id/'vault-key').stat().st_mode)==0o400
print('Distinct persistent vault keys and private permissions verified')
"""
            compose(
                "run",
                "--rm",
                "--no-deps",
                "-e",
                "FIXTURE_IDS=" + json.dumps([first, second]),
                "--entrypoint",
                "python3",
                "platform-worker",
                "-c",
                key_checks,
            )
            remove_key = "from pathlib import Path; import os; (Path('/managed-material')/os.environ['FIXTURE_DEPLOYMENT']/'vault-key').unlink()"
            compose(
                "run",
                "--rm",
                "--no-deps",
                "-e",
                f"FIXTURE_DEPLOYMENT={first}",
                "--entrypoint",
                "python3",
                "platform-worker",
                "-c",
                remove_key,
            )
            original = sql(
                f"SELECT md5(protected_config) FROM platform.platform_deployment_secrets WHERE deployment_id='{first}'"
            )
            compose(
                "run", "--rm", "--no-deps", "platform-worker", "upgrade-vault", first
            )
            assert original == sql(
                f"SELECT md5(protected_config) FROM platform.platform_deployment_secrets WHERE deployment_id='{first}'"
            )
            probe()
            compose("up", "-d", "--no-deps", "platform-worker")
            # A regular worker excludes the explicit upgrade command.
            rejected = subprocess.run(
                [
                    "docker",
                    "compose",
                    "run",
                    "--rm",
                    "--no-deps",
                    "platform-worker",
                    "upgrade-vault",
                    first,
                ],
                cwd=root,
                capture_output=True,
                check=False,
            )
            assert rejected.returncode != 0
            fresh_ids = [str(uuid.uuid4()), str(uuid.uuid4())]
            for fresh, port in zip(fresh_ids, [32976, 32977]):
                sql(
                    f"INSERT INTO platform.platform_deployments(workspace_id,id,name,product,administrator_identifier,status,desired_state,desired_version,api_port,ui_port) VALUES('{workspace}','{fresh}','Fresh vault','customer_identity','vault@example.test','requested','running','local-v1',{port},{port + 1000}); INSERT INTO platform.platform_jobs(id,workspace_id,deployment_id,actor_id,command) VALUES('{uuid.uuid4()}','{workspace}','{fresh}','{actor}','create');"
                )
                wait(state(fresh), "ready")
            compose(
                "run",
                "--rm",
                "--no-deps",
                "-e",
                "FIXTURE_IDS=" + json.dumps(fresh_ids),
                "--entrypoint",
                "python3",
                "platform-worker",
                "-c",
                key_checks,
            )
            # Verify the same native form journey on an automatically provisioned server.
            fresh = fresh_ids[0]
            customer_sql(
                fresh,
                f"UPDATE customer_administrator_credentials SET password_hash='{verifier}'; UPDATE customer_administrators SET must_rotate_credential=false; INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES('{directory}','Vault fixture','http://localhost:32976/identity-directories/{directory}','active','closed')",
            )
            compose(
                "run",
                "--rm",
                "--no-deps",
                "-e",
                f"FIXTURE_DEPLOYMENT={fresh}",
                "-e",
                f"FIXTURE_DIRECTORY={directory}",
                "-e",
                f"FIXTURE_PASSWORD={password}",
                "-e",
                "FIXTURE_API_PORT=32976",
                "--entrypoint",
                "python3",
                "platform-worker",
                "/workspace-source/scripts/platform-vault-probe.py",
            )
            enqueue(first, "stop")
            wait(state(first), "stopped")
            enqueue(first, "start")
            wait(state(first), "ready")
            probe()
            enqueue(second, "start")
            wait(state(second), "ready")
            print(
                "Legacy vault upgrade, repeatability, stopped-state preservation, key isolation and worker exclusion passed",
                flush=True,
            )
        finally:
            compose("down", "-v")
            assert unrelated.issubset(
                set(run("docker", "ps", "-aq", capture=True).splitlines())
            ), "Unrelated containers changed"


if __name__ == "__main__":
    main()
