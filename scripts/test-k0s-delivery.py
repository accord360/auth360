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
        self.postgres = (
            "ghcr.io/cloudnative-pg/postgresql:17.12-system-trixie@sha256:" + "2" * 64
        )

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
        self.assertFalse(any("sales-genie" in x["metadata"]["name"] for x in items))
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

    def test_publisher_source_outputs_are_real_lines_and_match_selected_components(
        self,
    ):
        import os
        import textwrap
        from unittest.mock import patch

        workflow = (ROOT / ".github/workflows/cd.yml").read_text()
        block = workflow.split("      - name: Resolve immutable source\n", 1)[1].split(
            "\n  publish:", 1
        )[0]
        script = textwrap.dedent(block.split("        run: |\n", 1)[1])
        for enabled in ["false", "true"]:
            output = Path(self.temp.name) / (enabled + "-outputs")
            with (
                patch.dict(
                    os.environ,
                    {"GITHUB_OUTPUT": str(output), "INCLUDE_SALES_GENIE": enabled},
                ),
                patch("subprocess.check_output", return_value=self.commit + "\n"),
            ):
                # Exercise only the repository-owned workflow step with mocked I/O.
                exec(compile(script, "publisher-source-step", "exec"), {})  # noqa: S102
            lines = output.read_text().splitlines()
            self.assertEqual(lines[0], "commit=" + self.commit)
            self.assertEqual(len(lines), 2)
            names = {r["name"] for r in json.loads(lines[1].split("=", 1)[1])}
            self.assertEqual(
                names,
                delivery.COMPONENTS
                if enabled == "true"
                else delivery.COMPONENTS - {"sales_genie"},
            )

    def test_release_artifact_combines_selected_pins_and_rejects_incomplete_builds(
        self,
    ):
        import os
        import textwrap
        from unittest.mock import patch

        workflow = (ROOT / ".github/workflows/cd.yml").read_text()
        block = workflow.split("      - name: Combine pins\n", 1)[1].split(
            "      - uses:", 1
        )[0]
        script = textwrap.dedent(block.split("        run: |\n", 1)[1])
        for include_example in [False, True]:
            names = delivery.COMPONENTS - (
                {"sales_genie"} if not include_example else set()
            )
            work = Path(self.temp.name) / str(include_example)
            for name in names:
                pin = work / "pins" / ("pin-" + name) / "pin.json"
                pin.parent.mkdir(parents=True)
                pin.write_text(json.dumps({name: self.release[name]}))
            with (
                patch.dict(
                    os.environ,
                    {
                        "SOURCE_COMMIT": self.commit,
                        "COMPONENTS": json.dumps([{"name": name} for name in names]),
                    },
                ),
            ):
                previous = Path.cwd()
                os.chdir(work)
                try:
                    exec(compile(script, "release-step", "exec"), {})  # noqa: S102
                    self.assertEqual(
                        json.loads(Path("release.json").read_text()),
                        {name: self.release[name] for name in names},
                    )
                    self.assertEqual(
                        json.loads(Path("source.json").read_text()), self.record
                    )
                    Path("release.json").unlink()
                    Path("pins/pin-worker/pin.json").unlink()
                    with self.assertRaises(AssertionError):
                        exec(compile(script, "release-step", "exec"), {})  # noqa: S102
                    self.assertFalse(Path("release.json").exists())
                finally:
                    os.chdir(previous)

    def test_publisher_defaults_to_core_and_example_is_explicit(self):
        import runpy

        select = runpy.run_path(str(ROOT / "scripts/auth360-release-components.py"))[
            "components"
        ]
        self.assertEqual(
            {r["name"] for r in select()}, delivery.COMPONENTS - {"sales_genie"}
        )
        self.assertEqual({r["name"] for r in select(True)}, delivery.COMPONENTS)

    def test_core_release_without_example_image_is_complete(self):
        release = {k: v for k, v in self.release.items() if k != "sales_genie"}
        self.run_prepare(release=release)
        items = json.loads((self.target / "base/resources.json").read_text())["items"]
        self.assertFalse(any("sales-genie" in x["metadata"]["name"] for x in items))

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
