# /// script
# requires-python = ">=3.11"
# dependencies = ["openapi-spec-validator==0.9.0"]
# ///
"""Export, validate, generate, and check API contracts without deployment services.

Run through `vp run contracts:generate`, `contracts:check`, or
`contracts:coverage`; uv provides the isolated Python validator dependency.
"""

import subprocess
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
    """Compatibility entry point for the maintained platform contract generator."""
    import runpy

    runpy.run_path(str(ROOT / "scripts/platform-api-contracts.py"), run_name="__main__")


if __name__ == "__main__":
    main()
