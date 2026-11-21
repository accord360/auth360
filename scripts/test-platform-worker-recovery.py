"""Exercise real worker recovery in a disposable root Compose installation.

Seeds trusted job intent directly; API authorization/idempotency have separate
PostgreSQL tests. Never uses or mutates the normal installation's data.
"""

import importlib.util
import json
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "reset", ROOT / "scripts/test-platform-reset.py"
)
reset = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reset)
run = reset.run


def main():
    project = "auth360-recovery-" + uuid.uuid4().hex[:10]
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
                f"INSERT INTO platform.platform_principals(id,issuer,subject) VALUES('{actor}','https://fixture.test','worker-recovery'); INSERT INTO platform.platform_workspaces(id,kind,name) VALUES('{workspace}','team','Recovery fixture'); INSERT INTO platform.platform_memberships(workspace_id,principal_id,role) VALUES('{workspace}','{actor}','owner');"
            )
            for deployment, port in [(first, 32970), (second, 32971)]:
                sql(
                    f"INSERT INTO platform.platform_deployments(workspace_id,id,name,product,administrator_identifier,status,desired_state,desired_version,api_port,ui_port) VALUES('{workspace}','{deployment}','Recovery fixture','customer_identity','recovery@example.test','requested','running','local-v1',{port},{port + 1000}); INSERT INTO platform.platform_jobs(id,workspace_id,deployment_id,actor_id,command) VALUES('{uuid.uuid4()}','{workspace}','{deployment}','{actor}','create');"
                )
            # A resource bearing this Compose service name but foreign ownership
            # must be rejected without deleting or adopting it.
            conflict = project + "-ownership-conflict"
            run(
                "docker",
                "create",
                "--name",
                conflict,
                "--label",
                f"com.docker.compose.project={project}",
                "--label",
                f"com.docker.compose.service=customer-{second}-api",
                "--label",
                "auth360.installation=foreign",
                "postgres:17-alpine",
                "sleep",
                "300",
            )
            compose("up", "-d", "--no-deps", "platform-worker")
            # Interrupt a real job after resources are created and before finish.
            until = time.monotonic() + 90
            while time.monotonic() < until:
                ids = (
                    compose("ps", "-aq", f"customer-{first}-api", capture=True).strip()
                    if (root / "docker-compose.override.yml").exists()
                    else ""
                )
                if ids:
                    break
                time.sleep(0.2)
            else:
                raise AssertionError("First runtime was not created")
            assert sql(state(first)) != "ready", "Crash injection missed active job"
            compose("kill", "-s", "SIGKILL", "platform-worker")
            material = sql(
                f"SELECT md5(protected_config) FROM platform.platform_deployment_secrets WHERE deployment_id='{first}'"
            )
            sql(
                "UPDATE platform.platform_jobs SET lease_until=now()-interval '1 second' WHERE status='leased'"
            )
            compose("up", "-d", "--no-deps", "platform-worker")
            wait(state(first), "ready")
            assert material == sql(
                f"SELECT md5(protected_config) FROM platform.platform_deployment_secrets WHERE deployment_id='{first}'"
            )
            print(
                "Worker crash/reclaim preserved protected material and reached ready",
                flush=True,
            )
            wait(state(second), "failed")
            assert (
                json.loads(run("docker", "inspect", conflict, capture=True))[0][
                    "Config"
                ]["Labels"]["auth360.installation"]
                == "foreign"
            )
            compose("stop", "platform-worker")
            run("docker", "rm", conflict)
            compose("up", "-d", "--no-build", f"customer-{second}-db")
            for _ in range(60):
                result = subprocess.run(
                    [
                        "docker",
                        "compose",
                        "exec",
                        "-T",
                        f"customer-{second}-db",
                        "pg_isready",
                        "-U",
                        "customer",
                    ],
                    cwd=root,
                    capture_output=True,
                    check=False,
                )
                if result.returncode == 0:
                    break
                time.sleep(1)
            customer_sql(
                second,
                "CREATE TABLE interrupted_foreign_initialization(marker text); INSERT INTO interrupted_foreign_initialization VALUES('preserve-me');",
            )
            enqueue(second, "retry")
            compose("up", "-d", "--no-deps", "platform-worker")
            wait(state(second), "failed")
            assert (
                customer_sql(
                    second, "SELECT marker FROM interrupted_foreign_initialization"
                )
                == "preserve-me"
            )
            customer_sql(second, "DROP TABLE interrupted_foreign_initialization")
            enqueue(second, "retry")
            wait(state(second), "ready")
            print(
                "Foreign labels and partial database initialization failed closed; explicit repair/retry succeeded",
                flush=True,
            )
            directory = str(uuid.uuid4())
            issuer = f"http://localhost:32970/identity-directories/{directory}"
            customer_sql(
                first,
                f"INSERT INTO identity_directories(id,name,issuer,status,signup_policy) VALUES('{directory}','Retained directory','{issuer}','active','closed')",
            )
            for deployment in [first, second]:
                assert (
                    customer_sql(
                        deployment,
                        "SELECT bool_and(must_rotate_credential) FROM customer_administrators",
                    )
                    == "t"
                )
            enqueue(first, "stop")
            wait(state(first), "stopped")
            enqueue(first, "start")
            wait(state(first), "ready")
            assert (
                customer_sql(
                    first,
                    f"SELECT issuer FROM identity_directories WHERE id='{directory}'",
                )
                == issuer
            )
            # Stop control plane only: product containers and auth remain healthy.
            compose("stop", "platform-worker")
            reset.wait_ready(
                root,
                [
                    f"customer-{first}-api",
                    f"customer-{first}-ui",
                    f"customer-{second}-api",
                    f"customer-{second}-ui",
                    "platform-auth-api",
                    "platform-auth-ui",
                ],
            )
            compose("up", "-d", "--no-deps", "platform-worker")
            enqueue(first, "retire")
            wait(state(first), "retired")
            assert not compose(
                "ps", "-aq", f"customer-{first}-api", capture=True
            ).strip()
            volume = f"{project}_customer-{first}-data"
            run("docker", "volume", "inspect", volume, capture=True)
            wait(state(second), "ready")
            print(
                "Stop/start preserved issuer; retirement removed runtime and retained data volume; independent services stayed ready",
                flush=True,
            )
        finally:
            compose("down", "-v", "--remove-orphans")
        assert unrelated.issubset(
            set(run("docker", "ps", "-aq", capture=True).splitlines())
        )
        for kind in ["container", "network", "volume"]:
            assert not reset.resources(kind, project)
        print(
            "Worker recovery rehearsal passed; disposable resources removed", flush=True
        )


if __name__ == "__main__":
    main()
