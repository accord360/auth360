#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["openapi-spec-validator==0.9.0"]
# ///
"""Export, validate, generate, and check API contracts without deployment services.

Run through `vp run contracts:generate`, `contracts:check`, or
`contracts:coverage`; uv provides the isolated Python validator dependency.
"""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from openapi_spec_validator import validate

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/api-client"
METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def run(*command):
    subprocess.run(command, cwd=ROOT, check=True)


def validate_document(document):
    """Validate syntax and resolve every local JSON pointer, including nested schemas."""

    def walk(value):
        if isinstance(value, dict):
            if "$ref" in value:
                reference = value["$ref"]
                if not isinstance(reference, str) or not reference.startswith("#/"):
                    raise ValueError(
                        "API contracts must contain only local schema references"
                    )
                target = document
                try:
                    for part in reference[2:].split("/"):
                        key = part.replace("~1", "/").replace("~0", "~")
                        target = (
                            target[int(key)]
                            if isinstance(target, list)
                            else target[key]
                        )
                except (KeyError, IndexError, TypeError, ValueError) as error:
                    raise ValueError(
                        f"Unresolved API contract reference: {reference}"
                    ) from error
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(document)
    validate(document)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--coverage", action="store_true")
    args = parser.parse_args()
    run("python3", "scripts/migration-inventory.py", "--check")
    inventory = json.loads((ROOT / "docs/migrations/api-operations.json").read_text())
    with tempfile.TemporaryDirectory(prefix="auth360-contracts-") as directory:
        temporary = Path(directory)
        run(
            "cargo",
            "run",
            "--locked",
            "--quiet",
            "-p",
            "auth360-api-old",
            "--bin",
            "export-openapi",
            "--",
            directory,
        )
        for deployment in ("managed", "standalone"):
            schema_path = temporary / f"openapi-{deployment}.json"
            source = schema_path.read_text()
            document = json.loads(source)
            validate_document(document)
            types_path = temporary / f"{deployment}.d.ts"
            run(
                "vp",
                "exec",
                "openapi-typescript",
                str(schema_path),
                "--output",
                str(types_path),
            )
            types = (
                "// Generated from API-owned OpenAPI. Run vp run contracts:generate.\n"
                + types_path.read_text()
            )
            for relative, value in (
                (f"openapi/{schema_path.name}", source),
                (f"src/{types_path.name}", types),
            ):
                destination = PACKAGE / relative
                if args.write:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_text(value)
                elif not destination.exists() or destination.read_text() != value:
                    raise SystemExit(
                        f"Contract drift: packages/api-client/{relative}; run vp run contracts:generate"
                    )
            actual = {
                f"{method.upper()} {path}"
                for path, methods in document["paths"].items()
                for method in methods
                if method in METHODS
            }
            expected = {
                f"{operation['method']} {operation['path']}"
                for operation in inventory[deployment]
            }
            missing, extra = expected - actual, actual - expected
            if extra or args.coverage and missing:
                details = [f"Missing: {value}" for value in sorted(missing)] + [
                    f"Not mounted: {value}" for value in sorted(extra)
                ]
                raise SystemExit(
                    f"{deployment} route coverage mismatch:\n" + "\n".join(details)
                )
            print(
                f"{deployment}: {len(actual)}/{len(expected)} operations documented"
                + (" (migration coverage incomplete)" if missing else "")
            )


if __name__ == "__main__":
    main()
