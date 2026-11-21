"""Export reviewed portable files only; never push, apply or sync Argo."""

import argparse
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = [
    Path("README.md"),
    Path("base/kustomization.yaml"),
    Path("base/resources.json"),
    Path("overlays/cluster/kustomization.yaml"),
    Path("overlays/prod/kustomization.yaml"),
]


def sync(destination, check=False):
    for relative in FILES:
        source = HERE / relative
        target = destination / relative
        if check:
            if not target.is_file() or target.read_bytes() != source.read_bytes():
                raise SystemExit("Portable context differs: " + str(relative))
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
    print(
        "Portable context matches"
        if check
        else "Portable context exported; no rollout performed"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--infra", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not (args.infra / "k8s/argocd/apps/kustomization.yaml").is_file():
        raise SystemExit("Expected the attached infrastructure repository")
    sync(args.infra / "k8s/argocd/workloads/auth360", args.check)
