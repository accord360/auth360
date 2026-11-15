"""Disposable release-proposal regressions; no GitHub, cluster or provider access."""

import copy
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "delivery", ROOT / "scripts/prepare-k0s-deployment.py"
)
delivery = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(delivery)


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / "source"
        self.infra = Path(self.temp.name) / "infra"
        shutil.copytree(ROOT / "infra/kubernetes", self.source / "infra/kubernetes")
        self.target = self.infra / "k8s/argocd/workloads/auth360"
        self.target.mkdir(parents=True)
        root = self.infra / "k8s/argocd/apps/kustomization.yaml"
        root.parent.mkdir(parents=True)
        root.write_text("resources:\n  - portfolio.yaml\n")
        (self.infra / "unrelated.txt").write_text("preserve")
        self.commit = "a" * 40
        self.release = {
            name: "ghcr.io/awwwkshay-org/auth360-"
            + name.replace("_", "-")
            + "@sha256:"
            + "1" * 64
            for name in delivery.COMPONENTS
        }
        self.record = {"source_commit": self.commit}
        self.postgres = "ghcr.io/cloudnative-pg/postgresql@sha256:" + "2" * 64

    def run_prepare(self, release=None, record=None, postgres=None):
        delivery.prepare(
            self.source,
            self.infra,
            self.release if release is None else release,
            self.record if record is None else record,
            self.commit,
            "awwwkshay-org/auth360",
            self.postgres if postgres is None else postgres,
        )

    def test_complete_release_uses_canonical_renderer_and_retains_activation_boundary(
        self,
    ):
        self.run_prepare()
        items = json.loads((self.target / "base/resources.json").read_text())["items"]
        self.assertEqual(len(items), 47)
        self.assertFalse(any(x["kind"] == "Secret" for x in items))
        self.assertEqual((self.infra / "unrelated.txt").read_text(), "preserve")
        self.assertEqual(
            (self.source / "infra/kubernetes/base/resources.json").read_bytes(),
            (self.target / "base/resources.json").read_bytes(),
        )
        self.assertEqual(
            json.loads((self.target / "release-source.json").read_text()),
            {"source_commit": self.commit, "activation_approved": False},
        )
        self.assertEqual(
            set(json.loads((self.target / "release.json").read_text())),
            delivery.COMPONENTS | {"postgres"},
        )

    def test_partial_foreign_mutable_placeholder_or_wrong_source_releases_fail_before_writes(
        self,
    ):
        partial = copy.deepcopy(self.release)
        partial.pop("worker")
        foreign = {**self.release, "worker": "ghcr.io/other/worker@sha256:" + "1" * 64}
        mutable = {
            **self.release,
            "worker": "ghcr.io/awwwkshay-org/auth360-worker:latest",
        }
        zero = {
            **self.release,
            "worker": "ghcr.io/awwwkshay-org/auth360-worker@sha256:" + "0" * 64,
        }
        for release, record, postgres in [
            (partial, self.record, self.postgres),
            (foreign, self.record, self.postgres),
            (mutable, self.record, self.postgres),
            (zero, self.record, self.postgres),
            (self.release, {"source_commit": "b" * 40}, self.postgres),
            (self.release, self.record, "postgres:16"),
        ]:
            with self.subTest(release=release), self.assertRaises(ValueError):
                self.run_prepare(release, record, postgres)
            self.assertEqual(list(self.target.iterdir()), [])

    def test_automatic_root_registration_rejected_before_writes(self):
        root = self.infra / "k8s/argocd/apps/kustomization.yaml"
        for entry in ["auth360.yaml", "manual/auth360.yaml", "manual"]:
            with self.subTest(entry=entry):
                root.write_text("resources:\n  - " + entry + "\n")
                with self.assertRaises(ValueError):
                    self.run_prepare()
                self.assertEqual(list(self.target.iterdir()), [])

    def test_automatic_activation_or_approved_config_cannot_enter_review_proposal(self):
        config_path = self.source / "infra/kubernetes/config.example.json"
        config = json.loads(config_path.read_text())
        config["capacity_approved"] = True
        config_path.write_text(json.dumps(config))
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.assertEqual(list(self.target.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
