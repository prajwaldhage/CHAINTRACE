import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import main
from backend.analysis import analyze, risk_court


class AnalysisTests(unittest.TestCase):
    def test_literal_loader_and_negative_controls(self):
        def verdict(code, version="5.3.1", alias="CVE-2020-14343"):
            result = analyze({"files": {"library.py": code}})
            item = dict(name="pyyaml", version=version, id=alias, status="unknown")
            risk_court([item], result, [dict(name="pyyaml")])
            return item

        code = "from yaml import full_load as parse\ndef read_config():\n    return parse('x: 1')"
        row = verdict(code)
        self.assertEqual(row["status"], "reachable")
        self.assertIn("literal input", row["rationale"])
        for item in [
            verdict(code.replace("full_load", "safe_load")),
            verdict(code.replace("read_config", "_unused")),
            verdict(code.replace("read_config()", "read_config(parse)")),
            verdict(code.replace("return parse", "return None\n    return parse")),
            verdict(code, version="5.4"),
            verdict(code, alias="CVE-2024-22195"),
            verdict("# yaml.FullLoader"),
            verdict("def incomplete("),
        ]:
            self.assertEqual(item["status"], "unknown")

    def test_imports_alone_do_not_classify(self):
        result = analyze({"files": {"app.py": "import yaml\nimport jinja2"}})
        self.assertEqual(result["paths"], [])
        with self.assertRaises(ValueError):
            analyze({"files": {"../outside.py": ""}})
        with self.assertRaises(ValueError):
            analyze({"files": {"large.py": " " * 256001}})

    def test_cross_module_static_evidence_survives_refresh(self):
        def matches(_):
            return {"rows": [dict(
                name="jinja2", version="3.1.2", id=aid,
                path=["OSV package match"], source="OSV", status="unknown",
            ) for aid in ["GHSA-h75v-3vvj-5mfj", "GHSA-q2x7-8rv6-6q7h"]]}

        source = {
            "api.py": "from helpers import show as html\ndef present(user):\n    return html(values=user)",
            "helpers.py": (
                "import jinja2 as j\ndef show(values):\n"
                "    return j.Environment().from_string('{{ attrs|xmlattr }}').render(attrs=values)"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp, patch.object(main, "DATA", Path(tmp)), \
                patch.object(main, "advisories", side_effect=matches):
            client = TestClient(main.app)
            body = dict(filename="requirements.txt", project="sample", commit="1", text="jinja2==3.1.2")
            inventory = client.post("/api/scan", json=body).json()
            self.assertTrue(all(r["status"] == "unknown" for r in inventory["report"]["rows"]))
            scan = client.post("/api/scan", json=dict(body, python=dict(files=source))).json()
            self.assertNotIn("def present", json.dumps(scan))
            url = "/api/scans/" + scan["id"]
            for result in [scan, client.get(url).json(), client.post(url + "/rescan", json={}).json()]:
                rows = result["report"]["rows"]
                self.assertEqual([r["status"] for r in rows], ["reachable", "unknown"])
                self.assertIn("public function argument", rows[0]["rationale"])
                self.assertIn("helpers.py:3", rows[0]["path"][-1])
                self.assertEqual(result["report"]["gate"], "review")
            self.assertEqual(client.get(url + "/call-graph").json(), [rows[0]["path"]])


    def test_limit_diagnostics_do_not_copy_source(self):
        data = analyze({"files": {"mod.py": "def show():\n    with open('secret-text'):\n        pass"}})
        self.assertEqual(data["limitations"], [dict(file="mod.py", line=2, scope="mod.show", construct="With")])
        self.assertNotIn("secret-text", json.dumps(data))
        data = analyze({"files": {"mod.py": "pass\n" * 150}})
        self.assertEqual(len(data["limitations"]), 100)
        self.assertEqual(data["unsupported"], 150)
