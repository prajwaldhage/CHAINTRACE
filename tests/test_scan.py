import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from backend import main


class ScanTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.enterContext(patch.object(main, "DATA", Path(work.name)))
        self.client = TestClient(main.app)
        self.body = dict(project="audit", commit="local", filename="requirements.txt",
                         text="Flask==2.2.5")

    def lookup(self, response):
        with patch("backend.inventory.httpx.Client") as factory:
            factory.return_value.__enter__.return_value.request.side_effect = response
            return self.client.post("/api/scan", json=dict(self.body, online=True)).json()

    def test_no_matches(self):
        self.body["text"] = "Flask==3.1.3"
        result = self.lookup(lambda *a, **k: httpx.Response(
            200, request=httpx.Request("POST", a[1]), json={"results": [{}]}))
        self.assertEqual(result["scanStatus"], "complete")
        self.assertEqual(result["report"]["rows"], [])

    def test_failure(self):
        with patch("backend.inventory.sleep") as delay:
            result = self.lookup(httpx.ConnectError("offline"))
            self.assertEqual(delay.call_count, 2)
        self.assertEqual(result["scanStatus"], "failed")
        self.assertEqual(result["report"]["gate"], "review")
        self.assertEqual(self.client.get("/api/scans").json()[0]["scanStatus"], "failed")

    def test_bad_response(self):
        result = self.lookup(lambda *a, **k: httpx.Response(
            200, request=httpx.Request("POST", a[1]), json={"results": []}))
        self.assertEqual(result["scanStatus"], "failed")

    def test_rescan(self):
        inventory = self.client.post("/api/scan", json=dict(self.body, online=False)).json()
        self.assertEqual(inventory["scanStatus"], "not_scanned")
        ids = ["GHSA-68rp-wp8r-4726", "PYSEC-2026-2151"]

        def respond(method, url, **kwargs):
            if method == "POST":
                data = {"results": [{"vulns": [{"id": i} for i in ids]}]}
            else:
                data = {"id": url.split("/")[-1], "aliases": ["CVE-2026-27205"],
                        "affected": [{"package": {"ecosystem": "PyPI", "name": "Flask"}}]}
            return httpx.Response(200, request=httpx.Request(method, url), json=data)

        with patch("backend.inventory.httpx.Client") as factory:
            factory.return_value.__enter__.return_value.request.side_effect = respond
            path = "/api/scans/" + inventory["id"] + "/rescan"
            scan = self.client.post(path, json={}).json()
            self.assertEqual(scan, self.client.post(path, json={}).json())
        self.assertEqual(len(self.client.get("/api/scans").json()), 2)
        saved = self.client.get("/api/scans/" + scan["id"]).json()
        row, = saved["report"]["rows"]
        self.assertEqual(row["status"], "unknown")
        self.assertIsNone(row["cvss"])
        self.assertIsNone(row["score"])
        self.assertIn("CVE-2026-27205", row["aliases"])
        self.assertEqual(saved["scanStatus"], "complete")
