# /// script
# requires-python = ">=3.11"
# dependencies = ["openapi-spec-validator==0.9.0"]
# ///
"""Fault-injection checks for the generated API contract reference guard."""

import copy
import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
validate_document = runpy.run_path(str(ROOT / "scripts/api-contracts.py"))[
    "validate_document"
]


class ContractReferences(unittest.TestCase):
    def document(self, mode="platform"):
        return json.loads(
            (
                ROOT
                / (
                    "packages/auth360-platform-api-client/openapi.json"
                    if mode == "platform"
                    else "packages/customer-identity/customer-identity-api-client/openapi.json"
                )
            ).read_text()
        )

    def test_both_complete_documents_resolve_without_external_services(self):
        for mode in ("platform", "customer"):
            with self.subTest(mode=mode):
                validate_document(self.document(mode))

    def test_nested_dangling_reference_fails_even_when_shape_validation_accepts_it(
        self,
    ):
        document = copy.deepcopy(self.document())
        document["components"]["schemas"]["BrokenRequest"] = {
            "$ref": "#/components/schemas/DeliberatelyMissingSchema"
        }
        with self.assertRaisesRegex(ValueError, "Unresolved API contract reference"):
            validate_document(document)

    def test_unreferenced_component_cannot_hide_a_dangling_reference(self):
        document = self.document()
        document["components"]["schemas"]["UnusedBrokenSchema"] = {
            "type": "object",
            "properties": {"nested": {"$ref": "#/components/schemas/MissingSchema"}},
        }
        with self.assertRaisesRegex(ValueError, "Unresolved API contract reference"):
            validate_document(document)


if __name__ == "__main__":
    unittest.main()
