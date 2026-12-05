"""Prepare canonical image-pinned review manifests; never approve or deploy them."""

import argparse
import importlib.util
import json
import os
import re
from pathlib import Path

COMPONENTS = {
    "platform_api",
    "worker",
    "platform_ui",
    "customer_api",
    "customer_ui",
    "sales_genie",
    "bootstrap",
}


def resolve_postgres_image(infra, fallback=""):
    """Reuse the production pin; an approved environment pin bootstraps placeholders."""
    target = infra / "k8s/argocd/workloads/auth360"
    candidates = []
    release = target / "release.json"
    if release.is_file():
        candidates.append(json.loads(release.read_text())["postgres"])
    resources = json.loads((target / "base/resources.json").read_text())
    for item in resources["items"]:
        if item.get("kind") == "Cluster" and item.get("apiVersion", "").startswith(
            "postgresql.cnpg.io/"
        ):
            candidates.append(item["spec"]["imageName"])
        if item.get("kind") == "ConfigMap" and "worker.json" in item.get("data", {}):
            candidates.append(json.loads(item["data"]["worker.json"])["postgres_image"])
    pins = set()
    for image in candidates:
        validate_postgres_image(image, allow_placeholder=True)
        if not image.endswith("@sha256:" + "0" * 64):
            pins.add(image)
    if len(pins) > 1:
        raise ValueError(
            "Conflicting production PostgreSQL pins; reconcile infrastructure first"
        )
    if pins:
        return pins.pop()
    if not fallback:
        raise ValueError(
            "Production has no approved PostgreSQL pin; configure production environment "
            "variable AUTH360_POSTGRES_IMAGE with a reviewed version-tagged SHA-256 reference"
        )
    validate_postgres_image(fallback)
    return fallback


def validate_postgres_image(image, allow_placeholder=False):
    digest = r"[0-9a-f]{64}" if allow_placeholder else r"(?!0{64}$)[0-9a-f]{64}"
    if not isinstance(image, str) or not re.fullmatch(
        r"[a-z0-9][a-z0-9./_-]*:[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9._-]+)?@sha256:" + digest,
        image,
    ):
        raise ValueError(
            "A reviewed version-tagged immutable PostgreSQL pin is required"
        )


def prepare(auth360, infra, release, source_record, commit, repository, postgres):
    """Validate the whole artifact set before writing within the portable boundary."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("An exact source commit is required")
    if source_record != {"source_commit": commit} or set(release) not in [
        COMPONENTS,
        COMPONENTS - {"sales_genie"},
    ]:
        raise ValueError("Release source or component inventory mismatch")
    if not re.fullmatch(r"[a-z0-9_.-]+/[a-z0-9_.-]+", repository):
        raise ValueError("Invalid source repository")
    digest = r"@sha256:(?!0{64}$)[0-9a-f]{64}"
    for component, image in release.items():
        expected = "ghcr.io/" + repository + "-" + component.replace("_", "-")
        if not isinstance(image, str) or not re.fullmatch(
            re.escape(expected) + digest, image
        ):
            raise ValueError("Missing or foreign immutable application pin")
    validate_postgres_image(postgres)
    target = infra / "k8s/argocd/workloads/auth360"
    root = infra / "k8s/argocd/apps/kustomization.yaml"
    if not root.is_file() or not target.is_dir():
        raise ValueError("Expected existing companion infrastructure checkout")
    # Reject an already activated root instead of altering its rollout authority.
    if re.search(
        r"^\s*-\s*(?:(?:manual/)?auth360\.yaml|manual/?)\s*$",
        root.read_text(),
        re.MULTILINE,
    ):
        raise ValueError("Automatic Auth360 root registration requires separate review")
    canonical = auth360 / "infra/kubernetes"
    config = json.loads((canonical / "config.example.json").read_text())
    for flag in [
        "capacity_approved",
        "secret_inventory_verified",
        "dns_ownership_verified",
    ]:
        if config.get(flag) is not False:
            raise ValueError("A review proposal must preserve false activation gates")
    if config.get("sales_genie_enabled") is not False:
        raise ValueError("Sales Genie activation requires separate acceptance")
    module_spec = importlib.util.spec_from_file_location(
        "auth360_release_renderer", canonical / "render.py"
    )
    renderer = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(renderer)
    pins = {**release, "postgres": postgres}
    resources = renderer.render(config, pins)
    if any(item["kind"] == "Secret" for item in resources["items"]):
        raise ValueError("Static secret material is forbidden")
    # Render at the canonical source before exporting, matching the operator flow.
    (canonical / "base/resources.json").write_text(
        json.dumps(resources, sort_keys=True, indent=2) + "\n"
    )
    sync_spec = importlib.util.spec_from_file_location(
        "auth360_release_sync", canonical / "sync.py"
    )
    sync = importlib.util.module_from_spec(sync_spec)
    sync_spec.loader.exec_module(sync)
    sync.sync(target)
    (target / "release.json").write_text(
        json.dumps(pins, sort_keys=True, indent=2) + "\n"
    )
    (target / "release-source.json").write_text(
        json.dumps(
            {"source_commit": commit, "activation_approved": False},
            sort_keys=True,
            indent=2,
        )
        + "\n"
    )
    print(
        "Prepared immutable review pins; private configuration and live activation remain unapproved"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth360", type=Path, required=True)
    parser.add_argument("--infra", type=Path, required=True)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--source-record", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--repository", required=True)
    args = parser.parse_args()
    try:
        prepare(
            args.auth360,
            args.infra,
            json.loads(args.release.read_text()),
            json.loads(args.source_record.read_text()),
            args.source_commit,
            args.repository.lower(),
            resolve_postgres_image(
                args.infra, os.environ.get("AUTH360_POSTGRES_IMAGE", "")
            ),
        )
    except (ValueError, KeyError, OSError, TypeError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
