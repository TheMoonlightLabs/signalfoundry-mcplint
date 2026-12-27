#!/usr/bin/env python3
"""Validate all MCP failure corpus fixtures for structural integrity."""
import json
import pathlib
import sys
import unittest


FIXTURES_DIR = pathlib.Path(__file__).parent / "fixtures"


class TestMCPFailureCorpus(unittest.TestCase):
    def test_all_fixtures_valid(self):
        files = sorted(FIXTURES_DIR.glob("*.json"))
        self.assertGreaterEqual(len(files), 4, "Expected at least 4 fixture files")
        for path in files:
            with self.subTest(fixture=path.name):
                data = json.loads(path.read_text(encoding="utf-8"))
                self.assertIn("fixture_id", data)
                self.assertIn("source_evidence", data)
                self.assertIn("tools", data)
                self.assertIsInstance(data["tools"], list)
                self.assertGreater(len(data["tools"]), 0)
                self.assertIn("expected_findings", data)
                self.assertGreater(len(data["expected_findings"]), 0)
                for tool in data["tools"]:
                    self.assertIn("name", tool)
                    self.assertIn("description", tool)
                    self.assertIn("inputSchema", tool)


if __name__ == "__main__":
    unittest.main()
