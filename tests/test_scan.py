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
            200, request=httpx.Request("POST", a[1]), json={}))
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
            200, request=httpx.Request("POST", a[1]), json={"vulns": {}}))
        self.assertEqual(result["scanStatus"], "failed")

    def test_rescan(self):
        inventory = self.client.post("/api/scan", json=dict(self.body, online=False)).json()
        self.assertEqual(inventory["scanStatus"], "not_scanned")
        ids = ["GHSA-68rp-wp8r-4726", "PYSEC-2026-2151"]

        def respond(method, url, **kwargs):
            data = {"vulns": [{"id": aid, "aliases": ["CVE-2026-27205"],
                               "affected": [{"package": {"ecosystem": "PyPI", "name": "Flask"}}]}
                              for aid in ids]}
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

    def test_versions_and_partial_results(self):
        self.body["text"] = "orbit==1\norbit==2\nother==3"

        def respond(method, url, json):
            package = json["package"]
            if package["name"] == "other":
                return httpx.Response(404, request=httpx.Request(method, url))
            return httpx.Response(200, request=httpx.Request(method, url), json={
                "vulns": [{"id": "TEST-1", "affected": [{"package": package}]}]
            })

        result = self.lookup(respond)
        self.assertEqual(result["scanStatus"], "partial")
        self.assertEqual(result["lookupFailures"][0]["name"], "other")
        self.assertEqual(result["diagnostics"]["unknownReasons"], {"SOURCE_CODE_NOT_FOUND": 2})
        rows = result["report"]["rows"]
        self.assertEqual([r["version"] for r in rows], ["1", "2"])
        self.assertTrue(all(r["analyzedAt"] and r["analysisStatus"] == "incomplete" for r in rows))
        path = "/api/scans/" + result["id"]
        reviewed = self.client.post(path + "/categorize", json={
            "ids": [0], "status": "dormant", "evidence": "Reviewed first version only"
        }).json()
        self.assertEqual(reviewed["diagnostics"]["classified"], 1)
        self.assertEqual(reviewed["diagnostics"]["unknownReasons"], {"SOURCE_CODE_NOT_FOUND": 1})
        self.assertEqual(self.client.get(path).json(), result)

    def test_interrupted_pagination_preserves_known_rows(self):
        def respond(method, url, json):
            if "page_token" in json:
                raise httpx.ReadTimeout("interrupted")
            return httpx.Response(200, request=httpx.Request(method, url), json={
                "vulns": [{"id": "TEST-1", "affected": [{"package": json["package"]}]}],
                "next_page_token": "more"
            })

        with patch("backend.inventory.sleep"):
            result = self.lookup(respond)
        self.assertEqual(result["scanStatus"], "partial")
        self.assertEqual(result["diagnostics"]["unknownReasons"], {"ADVISORY_NOT_ENRICHED": 1})
        self.assertEqual(result["lookupFailures"][0]["reason"], "ReadTimeout")

    def test_rate_limit_and_more_than_sixty_coordinates(self):
        self.body["text"] = "\n".join(f"pkg{i}==1" for i in range(61))
        attempts = []

        def respond(method, url, json):
            attempts.append(json["package"]["name"])
            if len(attempts) == 1:
                return httpx.Response(429, headers={"Retry-After": "2"})
            return httpx.Response(200, request=httpx.Request(method, url), json={})

        with patch("backend.inventory.sleep") as delay:
            result = self.lookup(respond)
        delay.assert_called_once_with(2)
        self.assertEqual(result["scanStatus"], "complete")
        self.assertEqual(len(set(attempts)), 61)

    def test_live_progress_is_scoped_to_upload(self):
        token = "a" * 32
        self.body.update(progressToken=token, python={"files": {"app.py": "pass"}})
        path = "/api/scan-progress/" + token

        def respond(method, url, **kwargs):
            current = self.client.get(path).json()
            self.assertEqual(current["stage"], "osv")
            self.assertEqual((current["selected"], current["total"]), (1, 1))
            self.assertEqual(self.client.post("/api/scan", json=self.body).status_code, 409)
            return httpx.Response(200, request=httpx.Request(method, url), json={})

        result = self.lookup(respond)
        self.assertEqual(result["scanStatus"], "complete")
        self.assertNotIn(token, str(result))
        self.assertEqual(self.client.get(path).json(), {})
        self.body.update(text="not valid !")
        self.assertEqual(self.client.post("/api/scan", json=self.body).status_code, 422)
        self.assertEqual(self.client.get(path).json(), {})
