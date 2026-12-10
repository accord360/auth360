# /// script
# requires-python = ">=3.11"
# dependencies = ["openapi-spec-validator==0.9.0"]
# ///
"""Export customer contracts and optionally enforce complete business inventory."""

import argparse
import importlib.util
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/customer-identity/customer-identity-api-client"
METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def required_operations():
    """Read the reviewed API guide; never derive required coverage from implementation."""
    result = set()
    for line in (ROOT / "docs/customer-identity-api.md").read_text().splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) == 7 and cells[1].lower() in METHODS:
            operation = (cells[1].lower(), cells[2])
            if operation in result:
                raise ValueError(f"Duplicate inventory operation: {operation}")
            result.add(operation)
    if not result:
        raise ValueError("Required operation inventory is empty")
    return result


def missing_operations(document):
    """Return planned operations absent from the actual generated specification."""
    actual = {
        (method, path)
        for path, item in document["paths"].items()
        for method in item
        if method in METHODS
    }
    return required_operations() - actual


def main():
    """Generate in a temporary directory before writing or comparing artifacts."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--coverage", action="store_true")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location(
        "contracts", ROOT / "scripts/api-contracts.py"
    )
    validator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validator)
    exported = subprocess.run(
        [
            "cargo",
            "run",
            "--quiet",
            "--locked",
            "-p",
            "customer-identity-api-server",
            "--bin",
            "export-customer-openapi",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    document = json.loads(exported)
    validator.validate_document(document)
    serialized = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if "realm" in serialized.lower():
        raise ValueError("Legacy terminology in customer contracts")
    with tempfile.TemporaryDirectory(prefix="customer-contracts-") as directory:
        temporary = Path(directory)
        schema = temporary / "openapi.json"
        types = temporary / "index.d.ts"
        schema.write_text(serialized)
        subprocess.run(
            ["vp", "exec", "openapi-typescript", str(schema), "--output", str(types)],
            cwd=ROOT,
            check=True,
        )
        for source, target in [
            (schema, PACKAGE / "openapi.json"),
            (types, PACKAGE / "src/index.d.ts"),
        ]:
            if args.write:
                target.write_bytes(source.read_bytes())
            elif not target.exists() or target.read_bytes() != source.read_bytes():
                raise ValueError(f"Contract drift: {target.relative_to(ROOT)}")
    if args.coverage:
        missing = missing_operations(document)
        if missing:
            raise ValueError(
                f"{len(missing)} required customer operations missing: "
                + ", ".join(
                    f"{method.upper()} {path}" for method, path in sorted(missing)
                )
            )
    print("Customer contract generation/drift check passed")


if __name__ == "__main__":
    main()
