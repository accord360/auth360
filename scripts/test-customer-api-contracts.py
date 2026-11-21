"""Verify the independent required-operation gate detects incomplete APIs."""

import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "customer_contracts", Path(__file__).with_name("customer-api-contracts.py")
)
contracts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contracts)


class CoverageTests(unittest.TestCase):
    """Required coverage cannot be satisfied by probes or generated placeholders."""

    def test_probes_are_not_complete(self):
        """Foundation-only export leaves every business operation missing."""
        missing = contracts.missing_operations({"paths": {"/health/live": {"get": {}}}})
        self.assertEqual(missing, contracts.required_operations())
        self.assertGreater(len(missing), 100)

    def test_each_required_operation_is_checked(self):
        """Removing one operation from a complete inventory identifies exactly it."""
        document = {"paths": {}}
        for method, path in contracts.required_operations():
            document["paths"].setdefault(path, {})[method] = {}
        self.assertFalse(contracts.missing_operations(document))
        operation = min(contracts.required_operations())
        del document["paths"][operation[1]][operation[0]]
        self.assertEqual(contracts.missing_operations(document), {operation})


if __name__ == "__main__":
    unittest.main()
