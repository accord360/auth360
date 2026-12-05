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
                    {"GITHUB_OUTPUT": str(output), "INCLUDE_EXAMPLES": enabled},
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

    def write_production_postgres(self, *images):
        base = self.target / "base"
        base.mkdir(exist_ok=True)
        (base / "resources.json").write_text(
            json.dumps(
                {
                    "items": [
                        {
                            "apiVersion": "postgresql.cnpg.io/v1",
                            "kind": "Cluster",
                            "spec": {"imageName": image},
                        }
                        for image in images
                    ]
                }
            )
        )

    def test_production_pin_is_reused_without_fallback_override(self):
        self.write_production_postgres(self.postgres, self.postgres)
        (self.target / "release.json").write_text(
            json.dumps({"postgres": self.postgres})
        )
        self.assertEqual(delivery.resolve_postgres_image(self.infra), self.postgres)
        self.assertEqual(
            delivery.resolve_postgres_image(self.infra, "postgres:16"), self.postgres
        )

    def test_initial_placeholder_requires_reviewed_environment_pin(self):
        placeholder = self.postgres.split("@", 1)[0] + "@sha256:" + "0" * 64
        self.write_production_postgres(placeholder, placeholder)
        with self.assertRaisesRegex(ValueError, "AUTH360_POSTGRES_IMAGE"):
            delivery.resolve_postgres_image(self.infra)
        self.assertEqual(
            delivery.resolve_postgres_image(self.infra, self.postgres), self.postgres
        )
        for invalid in [
            "postgres:latest",
            "postgres:17",
            placeholder,
            "ghcr.io/cloudnative-pg/postgresql@sha256:" + "1" * 64,
        ]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                delivery.resolve_postgres_image(self.infra, invalid)

    def test_conflicting_or_mutable_production_pins_cannot_use_fallback(self):
        for images in [
            [self.postgres, self.postgres.replace("17.12", "16.4")],
            ["ghcr.io/cloudnative-pg/postgresql:16.4"],
        ]:
            self.write_production_postgres(*images)
            with self.subTest(images=images), self.assertRaises(ValueError):
                delivery.resolve_postgres_image(self.infra, self.postgres)
        self.write_production_postgres(self.postgres)
        (self.target / "release.json").write_text(
            json.dumps({"postgres": self.postgres.replace("17.12", "16.4")})
        )
        with self.assertRaises(ValueError):
            delivery.resolve_postgres_image(self.infra, self.postgres)

    def test_proposal_cli_uses_environment_pin_and_fails_before_writes_without_it(self):
        import os
        import subprocess
        import sys

        self.write_production_postgres(
            self.postgres.split("@", 1)[0] + "@sha256:" + "0" * 64
        )
        release = Path(self.temp.name) / "release.json"
        record = Path(self.temp.name) / "source.json"
        release.write_text(json.dumps(self.release))
        record.write_text(json.dumps(self.record))
        command = [
            sys.executable,
            str(ROOT / "scripts/prepare-k0s-deployment.py"),
            "--auth360",
            str(self.source),
            "--infra",
            str(self.infra),
            "--release",
            str(release),
            "--source-record",
            str(record),
            "--source-commit",
            self.commit,
            "--repository",
            "awwwkshay-org/auth360",
        ]
        env = {**os.environ, "AUTH360_POSTGRES_IMAGE": ""}
        result = subprocess.run(command, env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AUTH360_POSTGRES_IMAGE", result.stderr)
        self.assertFalse((self.target / "release.json").exists())
        env["AUTH360_POSTGRES_IMAGE"] = self.postgres
        result = subprocess.run(command, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads((self.target / "release.json").read_text())["postgres"],
            self.postgres,
        )

    def test_proposal_destinations_and_manual_input_boundary(self):
        workflow = (ROOT / ".github/workflows/cd.yml").read_text()
        inputs = workflow.split("    inputs:\n", 1)[1].split("permissions:", 1)[0]
        names = [
            line.strip()[:-1]
            for line in inputs.splitlines()
            if line.startswith("      ") and not line.startswith("       ")
        ]
        self.assertEqual(names, ["include_examples", "propose_deployment"])
        self.assertEqual(inputs.count("type: boolean"), 2)
        self.assertIn("ref: ${{ github.sha }}", workflow)
        self.assertNotIn("source_ref", workflow)
        proposal = workflow.split("  propose:\n", 1)[1]
        self.assertIn("if: inputs.propose_deployment", proposal)
        self.assertIn("INFRA_REPO: accord360/accord360-infra", proposal)
        self.assertIn("BASE_BRANCH: dev", proposal)
        self.assertIn(
            "repository: accord360/accord360-infra\n          ref: dev", proposal
        )
        self.assertIn('--base "$BASE_BRANCH"', proposal)
        self.assertNotIn("awwwkshay-org/awwwkshay-infra", workflow)
        self.assertNotIn("AUTH360_POSTGRES_IMAGE", workflow.split("  propose:\n", 1)[0])

    def test_all_publishable_examples_are_selected(self):
        import runpy

        select = runpy.run_path(str(ROOT / "scripts/auth360-release-components.py"))[
            "components"
        ]
        selected = {row["file"] for row in select(True)} - {
            row["file"] for row in select(False)
        }
        self.assertEqual(
            selected,
            {
                str(path.relative_to(ROOT))
                for path in (ROOT / "apps/examples").rglob("Dockerfile")
            },
        )
        self.assertEqual(selected, {"apps/examples/sales-genie/Dockerfile"})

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
