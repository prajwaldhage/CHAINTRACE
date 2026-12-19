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
