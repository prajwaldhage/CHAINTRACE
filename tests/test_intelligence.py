import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from backend import main, intelligence as intel


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(main, "DATA", Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.calls = []
        self.first = dict(status="OK", total=1, data=[
            dict(cve="CVE-2024-1111", epss="0.0104", percentile="0.65693", date="2026-12-19")])
        self.catalog = dict(count=1, catalogVersion="v1", vulnerabilities=[
            dict(cveID="CVE-2024-1111", vendorProject="Example", product="Example",
                 requiredAction="Review", dateAdded="2026-10-10")])
        self.client = self.enterContext(httpx.Client(transport=httpx.MockTransport(self.respond)))
        self.rows = [dict(id="GHSA-a", aliases=[" cve-2024-1111 ", "CVE-2024-1111"]),
                     dict(id="CVE-2024-2222"), dict(id="PYSEC-2024-9")]

    def respond(self, req):
        self.calls.append(req)
        return httpx.Response(200, json=self.first if req.url.host=="api.first.org" else self.catalog)

    def check(self, force=False):
        intel.enrich(self.rows, main.db, force=force, client=self.client)
        return [r["intelligence"] for r in self.rows]

    def test_lookup_missing_no_cve_and_cache(self):
        a, b, c = self.check()
        self.assertEqual(self.calls[0].url.params["cve"], "CVE-2024-1111,CVE-2024-2222")
        self.assertEqual(a["kevStatus"], "LISTED")
        self.assertEqual(a["cves"][0]["kev"]["entry"]["requiredAction"], "Review")
        self.assertEqual(self.rows[0]["epss"], .0104)
        self.assertEqual(a["cves"][0]["epss"]["percentile"], .65693)
        self.assertEqual(b["epssStatus"], "NO_SCORE_AVAILABLE")
        self.assertIsNone(self.rows[1]["epss"])
        self.assertFalse(self.rows[1]["kev"])
        self.assertEqual(c["epssStatus"], "NO_CVE_ASSIGNED")
        self.assertEqual(c["kevStatus"], "NO_CVE_ASSIGNED")
        self.assertIsNone(self.rows[2]["kev"])
        self.check()
        self.assertEqual(len(self.calls), 2)
        self.check(True)
        self.assertEqual(len(self.calls), 4)

    def test_malformed_feeds(self):
        self.first["data"][0]["epss"] = "nan"
        self.catalog["count"] = 100
        a, b, _ = self.check()
        self.assertEqual(a["epssStatus"], "API_ERROR")
        self.assertEqual(b["kevStatus"], "UNKNOWN")
        self.assertIsNone(self.rows[1]["kev"])

    def test_rate_limits(self):
        with patch.object(self.client, "get", side_effect=httpx.ReadTimeout("timeout")) as request, \
                patch.object(intel, "sleep"):
            a, _, _ = self.check()
            self.assertEqual(request.call_count, 6)
            self.assertEqual(a["epssStatus"], "API_ERROR")
            self.assertEqual(a["kevStatus"], "UNKNOWN")

    def test_batches_and_priority(self):
        ids = ["CVE-2024-123456789012345"+str(i) for i in range(230)]
        batches = list(intel.batches(ids*2))
        self.assertEqual(sum(map(len,batches)), 230)
        self.assertTrue(all(len(",".join(x))<=2000 and len(x)<=100 for x in batches))
        self.assertEqual(intel.priority(dict(status="unknown"))["level"], "UNASSESSED")
        self.assertEqual(intel.priority(dict(status="unknown", cvss=8))["level"], "HIGH")

    def test_persist_and_refresh(self):
        api = TestClient(main.app)
        def mock_osv(bom):
            return dict(rows=[dict(self.rows[0], source="OSV", name="example", version="1",
                                   status="unknown", path=["OSV package match"])])
        with patch.object(main, "advisories", side_effect=mock_osv), \
                patch.object(intel.httpx, "Client") as factory:
            factory.return_value.__enter__.return_value = self.client
            snapshot = api.post("/api/scan", json=dict(project="local", commit="v1",
                                filename="requirements.txt",text="example==1")).json()
            first = snapshot["report"]["rows"][0]
            self.assertEqual(first["priority"]["level"], "CRITICAL")
            self.assertEqual(first["status"], "unknown")
            self.first.update(total=0, data=[])
            second = api.post("/api/scans/"+snapshot["id"]+"/intelligence", json={}).json()
            self.assertIsNone(second["report"]["rows"][0]["epss"])
            self.assertEqual(main.load(snapshot["id"]), snapshot)
            with main.db() as conn:
                dims = conn.execute("SELECT dimensions FROM run_findings JOIN analysis_runs ON run=id WHERE scan=?",
                                    (snapshot["id"],)).fetchone()[0]
                self.assertEqual(json.loads(dims)["intelligence"], first["intelligence"])

