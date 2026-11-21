"""Restore a managed fixture database into an isolated volume without source writes."""

import argparse
import json
import subprocess
import tempfile
import time
import uuid
from pathlib import Path


def run(*args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError("Restore rehearsal command failed; no secret output emitted")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-container", required=True)
    parser.add_argument(
        "--recover-owner",
        action="store_true",
        help="Rehearse offline owner recovery only on the restored copy",
    )
    args = parser.parse_args()
    source = json.loads(run("docker", "inspect", args.source_container))[0]
    labels = source["Config"].get("Labels") or {}
    if not labels.get("auth360.installation") or not labels.get("auth360.deployment"):
        raise RuntimeError("Source must be an explicitly owned managed fixture")
    name = "auth360-restore-fixture-" + uuid.uuid4().hex[:12]
    volume = name + "-data"
    dump = run(
        "docker",
        "exec",
        args.source_container,
        "pg_dump",
        "-U",
        "customer",
        "-d",
        "customer",
        "--no-owner",
        "--no-privileges",
    )
    with tempfile.TemporaryDirectory(prefix="auth360-private-restore-") as directory:
        backup = Path(directory) / "customer.sql"
        backup.touch(mode=0o600)
        backup.write_bytes(dump)
        try:
            run("docker", "volume", "create", "--label", "auth360.test=restore", volume)
            run(
                "docker",
                "run",
                "-d",
                "--name",
                name,
                "--network",
                "none",
                "--label",
                "auth360.test=restore",
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                "-e",
                "POSTGRES_USER=customer",
                "-e",
                "POSTGRES_DB=customer",
                "-v",
                volume + ":/var/lib/postgresql/data",
                source["Image"],
            )
            for _ in range(60):
                result = subprocess.run(
                    ["docker", "exec", name, "pg_isready", "-U", "customer"],
                    capture_output=True,
                    check=False,
                )
                if result.returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError("Isolated restore database did not become ready")
            run(
                "docker",
                "exec",
                "-i",
                name,
                "psql",
                "-U",
                "customer",
                "-d",
                "customer",
                "-v",
                "ON_ERROR_STOP=1",
                "--single-transaction",
                data=backup.read_bytes(),
            )

            # Compare structural definitions and sorted row fingerprints. Dump
            # command order can differ after restore even for identical objects.
            def snapshot(container):
                def sql(query):
                    return run(
                        "docker",
                        "exec",
                        container,
                        "psql",
                        "-U",
                        "customer",
                        "-d",
                        "customer",
                        "-At",
                        "-c",
                        query,
                    )

                tables = (
                    sql(
                        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename"
                    )
                    .decode()
                    .splitlines()
                )
                schema = sql(
                    "SELECT table_name,column_name,data_type,is_nullable,coalesce(column_default,'') FROM information_schema.columns WHERE table_schema='public' ORDER BY table_name,ordinal_position"
                )
                constraints = sql(
                    "SELECT conrelid::regclass::text,conname,pg_get_constraintdef(oid,true) FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY conrelid::regclass::text,conname"
                )
                rows = []
                for table in tables:
                    if not table.replace("_", "").isalnum():
                        raise RuntimeError("Unexpected table identifier")
                    rows.append(
                        sql(
                            "SELECT md5(coalesce(string_agg(fingerprint,'' ORDER BY fingerprint),'')) FROM (SELECT md5(to_jsonb(t)::text) fingerprint FROM \""
                            + table
                            + '" t) hashes'
                        )
                    )
                return schema, constraints, dict(zip(tables, rows, strict=True))

            source_snapshot, restored_snapshot = (
                snapshot(args.source_container),
                snapshot(name),
            )
            if source_snapshot != restored_snapshot:
                print(
                    "Schema equal:",
                    source_snapshot[0] == restored_snapshot[0],
                    "constraints equal:",
                    source_snapshot[1] == restored_snapshot[1],
                )
                print(
                    "Constraint differences:",
                    set(source_snapshot[1].decode().splitlines())
                    ^ set(restored_snapshot[1].decode().splitlines()),
                )
                print(
                    "Different table fingerprints:",
                    [
                        table
                        for table, value in source_snapshot[2].items()
                        if restored_snapshot[2].get(table) != value
                    ],
                )
                raise RuntimeError("Restored schema/data did not match source snapshot")
            if args.recover_owner:
                api_name = args.source_container.removesuffix("-db-1") + "-api-1"
                api = json.loads(run("docker", "inspect", api_name))[0]
                api_labels = api["Config"].get("Labels") or {}
                if any(
                    api_labels.get(key) != labels.get(key)
                    for key in ["auth360.installation", "auth360.deployment"]
                ):
                    raise RuntimeError("Recovery source API ownership mismatch")
                environment = dict(item.split("=", 1) for item in api["Config"]["Env"])
                environment.pop("CUSTOMER_DATABASE_URL_FILE", None)
                environment.update(
                    {
                        "CUSTOMER_DATABASE_URL": "postgres://customer@127.0.0.1:5432/customer",
                        "CUSTOMER_OPERATOR_RECOVERY_CONFIRM": "restore-deployment-owner",
                        "CUSTOMER_OPERATOR_RECOVERY_IDENTIFIER_FILE": "/run/customer/administrator-identifier",
                        "CUSTOMER_OPERATOR_RECOVERY_PASSWORD_VERIFIER_FILE": "/run/customer/bootstrap-verifier",
                    }
                )
                env_file = Path(directory) / "recovery.env"
                env_file.touch(mode=0o600)
                env_file.write_text(
                    "".join(
                        key + "=" + value + "\n" for key, value in environment.items()
                    )
                )
                run(
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "container:" + name,
                    "--volumes-from",
                    api_name + ":ro",
                    "--env-file",
                    str(env_file),
                    "--entrypoint",
                    "customer-recover-owner",
                    api["Image"],
                )
                recovered = run(
                    "docker",
                    "exec",
                    name,
                    "psql",
                    "-U",
                    "customer",
                    "-d",
                    "customer",
                    "-At",
                    "-c",
                    "SELECT count(*) FROM customer_administrators WHERE must_rotate_credential AND status='active'",
                ).strip()
                assert int(recovered) >= 1, (
                    "Recovery did not require credential rotation"
                )
                assert snapshot(args.source_container) == source_snapshot, (
                    "Source changed during copy recovery"
                )
                print(
                    "Offline owner recovery passed on network-isolated restored copy with no platform API/UI/database connectivity; original unchanged"
                )
            print(
                "Customer restore passed: isolated database matches source snapshot; source untouched"
            )
        finally:
            subprocess.run(
                ["docker", "rm", "-f", name], capture_output=True, check=False
            )
            subprocess.run(
                ["docker", "volume", "rm", volume], capture_output=True, check=False
            )


if __name__ == "__main__":
    main()
