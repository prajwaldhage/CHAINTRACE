import copy
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import main


class LiveTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(main, "DATA", Path(directory)))
        self.client = TestClient(main.app)
        self.lookup = self.enterContext(patch.object(main, "advisories"))
        rows = [dict(name="jinja2", version="3.1.2", id=aid, status="unknown",
                     path=["OSV package match"], source="OSV")
                for aid in ("GHSA-q2x7-8rv6-6q7h", "GHSA-h5c8-rqwp-cp95")]
        self.lookup.side_effect = lambda bom: dict(rows=copy.deepcopy(rows), truncated=False)
        self.scan = self.client.post("/api/scan", json=dict(
            filename="requirements.txt", text="jinja2==3.1.2", project="test",
            commit="abc")).json()
        self.url = "/api/scans/" + self.scan["id"] + "/categorize"

    def test_due(self):
        job, = main.schedules()
        self.assertEqual(self.lookup.call_count, 1)
        main.run_due(job["due"] - timedelta(seconds=1))
        self.assertEqual(self.lookup.call_count, 1)
        main.run_due(job["due"])
        self.assertEqual(self.lookup.call_count, 2)
        self.assertEqual(len(main.revisions()), 2)
        self.assertEqual(len(main.schedules()), 1)

    def test_bulk_review(self):
        job, = main.schedules()
        body = dict(ids=[0, 1], status="exposed", evidence="  ")
        self.assertEqual(self.client.post(self.url, json=body).status_code, 422)
        body["evidence"] = "Test fixture: both paths verified"
        reviewed = self.client.post(self.url, json=body).json()
        self.assertEqual(main.revisions()[0]["exposedCount"], 2)
        self.assertEqual(main.revisions()[1]["unknownCount"], 2)
        self.assertEqual(main.schedules()[0]["due"], job["due"])
        self.assertEqual(main.load(self.scan["id"]), self.scan)
        main.run_due(job["due"])
        self.assertEqual(main.revisions()[0]["exposedCount"], 2)
        self.assertEqual(main.revisions()[0]["unknownCount"], 0)
        self.assertEqual(reviewed["report"]["gate"], "block")

    def test_single_and_invalid_selection(self):
        body = dict(ids=[0, 15], status="reachable", evidence="Test fixture")
        self.assertEqual(self.client.post(self.url, json=body).status_code, 409)
        self.assertEqual(len(main.revisions()), 1)
        self.client.post(self.url, json=dict(body, ids=[0])).raise_for_status()
        self.assertEqual(main.revisions()[0]["unknownCount"], 1)
        self.assertEqual(main.revisions()[0]["reachableCount"], 1)
        self.assertEqual(self.client.post(self.url, json=dict(body, ids=[1])).status_code, 409)

    def test_review_evidence_is_not_a_path(self):
        original = self.scan["report"]["rows"][0]
        for status in ["dormant", "exposed"]:
            with self.subTest(status=status):
                current = self.client.post("/api/scan", json=dict(
                    filename="requirements.txt", text="jinja2==3.1.2", project=status,
                    commit="test")).json()
                response = self.client.post("/api/scans/"+current["id"]+"/categorize", json=dict(
                    ids=[0], status=status, evidence="Separate review record", scope="Test boundary",
                    assumptions="Local test only"))
                response.raise_for_status()
                reviewed = response.json()
                row = next(r for r in reviewed["report"]["rows"] if r["status"] == status)
                self.assertEqual(row["path"], original["path"])
                self.assertEqual(row["dimensions"]["automaticVerdict"], "unknown")
                self.assertEqual(row["dimensions"]["review"]["scope"], "Test boundary")
                self.assertEqual(row["dimensions"]["negativeStatus"], "NOT_RUN")
                self.assertEqual(reviewed["diagnostics"]["reviewerDecisions"], 1)
                self.assertEqual(reviewed["diagnostics"]["automaticVerdicts"], {"unknown": 2})
                self.assertEqual(self.client.get("/api/scans/"+reviewed["id"]+"/call-graph").json(), [])
                detail = main.provenance(reviewed["id"])
                self.assertEqual(detail["run"]["status"], "PARTIAL")
                evidence = next(e for e in detail["evidence"] if e["kind"]=="review")
                self.assertEqual(evidence["details"]["verification"], "asserted")
                self.assertEqual(evidence["details"]["decision"]["sourceScan"], current["id"])

    def test_conflicting_review_is_withheld(self):
        for reason in ("ADVISORY_NOT_ENRICHED", "ANALYSIS_ERROR", "ANALYSIS_TIMEOUT", "STATIC_PATH_FOUND"):
            item = dict(status="reachable" if reason=="STATIC_PATH_FOUND" else "unknown",
                        reasonCode=reason, reachability="static_path" if reason=="STATIC_PATH_FOUND" else "not_checked")
            for status in ("dormant", "fixed"):
                main.apply_review(item, dict(status=status, evidence="Old review"))
                self.assertEqual(item["reasonCode"], reason)
                self.assertEqual(item["dimensions"]["conflictingReview"], status)
