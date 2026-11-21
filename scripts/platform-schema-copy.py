"""Copy stopped-application PostgreSQL databases into empty platform schemas.

This operator tool never alters source databases. Stop all application writers
first. Keep the private dumps and original volumes until acceptance. The target
must already have the restricted platform/platform_auth roles and empty schemas.
"""

import argparse
import os
import re
import subprocess
from pathlib import Path


def execute(args, *, data=None):
    result = subprocess.run(args, input=data, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError("PostgreSQL copy command failed; source remains unchanged")
    return result.stdout


def table_counts(container, database, role, schema):
    sql = (
        "SELECT tablename FROM pg_tables WHERE schemaname='"
        + schema
        + "' ORDER BY tablename"
    )
    tables = (
        execute(
            [
                "docker",
                "exec",
                container,
                "psql",
                "-U",
                role,
                "-d",
                database,
                "-Atc",
                sql,
            ]
        )
        .decode()
        .splitlines()
    )
    result = {}
    for table in tables:
        quoted = '"' + table.replace('"', '""') + '"'
        result[table] = int(
            execute(
                [
                    "docker",
                    "exec",
                    container,
                    "psql",
                    "-U",
                    role,
                    "-d",
                    database,
                    "-Atc",
                    f"SELECT count(*) FROM {schema}.{quoted}",
                ]
            )
        )
    return result


def remap(dump, schema):
    """Remap pg_dump DDL and COPY headers, never COPY data values."""
    lines, copying = [], False
    for line in dump.splitlines(keepends=True):
        if copying:
            lines.append(line)
            if line.strip() == b"\\.":
                copying = False
            continue
        if line.startswith((b"CREATE SCHEMA public;",b"COMMENT ON SCHEMA public ")):
            continue
        line = line.replace(b"public.", schema.encode() + b".")
        line = line.replace(
            b"SET search_path = public,", b"SET search_path = " + schema.encode() + b","
        )
        lines.append(line)
        if line.startswith(b"COPY ") and b" FROM stdin;" in line:
            copying = True
    return b"SET ROLE " + schema.encode() + b";\n" + b"".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform-source", required=True)
    parser.add_argument("--auth-source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--backup-directory", type=Path, required=True)
    parser.add_argument("--writers-stopped", action="store_true", required=True)
    args = parser.parse_args()
    for value in [args.platform_source, args.auth_source, args.target]:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value):
            raise SystemExit("Invalid container identifier")
    if args.target in [args.platform_source, args.auth_source]:
        raise SystemExit("Target must be separate from both sources")
    args.backup_directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    sources = [("platform", args.platform_source), ("platform_auth", args.auth_source)]
    for schema, _ in sources:
        if table_counts(args.target, "auth360", "postgres", schema):
            raise SystemExit("Target schema is not empty; refusing overwrite")
    for schema, source in sources:
        before = table_counts(source, schema, schema, "public")
        if not before or "_sqlx_migrations" not in before:
            raise SystemExit(
                "Source does not contain the expected application migration history"
            )
        dump = execute(
            [
                "docker",
                "exec",
                source,
                "pg_dump",
                "-U",
                schema,
                "-d",
                schema,
                "--schema=public",
                "--no-owner",
                "--no-privileges",
            ]
        )
        fd = os.open(
            args.backup_directory / (schema + ".sql"),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        with os.fdopen(fd, "wb") as output:
            output.write(dump)
            output.flush()
            os.fsync(output.fileno())
        execute(
            [
                "docker",
                "exec",
                "-i",
                args.target,
                "psql",
                "-U",
                "postgres",
                "-d",
                "auth360",
                "-v",
                "ON_ERROR_STOP=1",
                "--single-transaction",
            ],
            data=remap(dump, schema),
        )
        after = table_counts(args.target, "auth360", "postgres", schema)
        if before != after:
            raise SystemExit(
                "Restored table counts differ; keep application writers stopped"
            )
        print(
            schema
            + ": copied and verified "
            + str(len(before))
            + " tables; source unchanged"
        )
    print(
        "Copy complete. Preserve keys and installation identity; validate both apps before cutover."
    )


if __name__ == "__main__":
    main()
