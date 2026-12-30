import json
import tempfile
import unittest
from pathlib import Path

from aiir.dashboard import render
from aiir.engine import load_scenarios


class Extensions(unittest.TestCase):
    def test_report_escaping(self):
        html = render([dict(epoch=10, event="<script>")])
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_empty_report(self):
        self.assertIn("No events", render([]))

    def test_scenario_contract(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.json"
            a = ["orders", "v1/orders", "item"]
            b = ["returns", "returns", "ticket"]
            for entries in [[a], [a, a], [a, ["extra", "../secret", "id"]]]:
                path.write_text(json.dumps({"shop": entries}))
                with self.assertRaises(ValueError):
                    load_scenarios(path)
            path.write_text(json.dumps({"shop": [a, b]}))
            self.assertEqual(load_scenarios(path)["shop"], [a, b])
