import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import foundation, main
from backend.inventory import component_rows


class FoundationTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(main, "DATA", Path(root)))
        self.enterContext(patch.dict(os.environ, CHAINTRACE_RETENTION_HOURS="24"))
        self.lookup = self.enterContext(patch.object(main, "advisories"))
        self.lookup.side_effect = lambda bom: dict(rows=[dict(name="sample", version="1",
            id="TEST-1", source="OSV", status="unknown", path=["OSV package match"])])
        self.client = TestClient(main.app)
        self.body = dict(filename="requirements.txt", manifestPath="nested/requirements.txt",
                         text="sample==1", project="repo", commit="label", archiveHash="a"*64,
                         python=dict(files={"sub/app.py": "private_marker = 1"}, excluded={"test": 1}))

    def scan(self, **updates):
        r = self.client.post("/api/scan", json=dict(self.body, **updates))
        r.raise_for_status()
        return r.json()

    def test_git_and_archive_identity(self):
        a = self.scan()
        b = self.scan()
        self.assertEqual(a, b)
        self.assertEqual(a["snapshot"]["files"][0]["role"], "entry candidate")
        self.assertEqual(a["snapshot"]["excluded"]["test"], 1)
        self.assertNotIn("private_marker", json.dumps(a))
        c = self.scan(archiveHash=None, gitSha="b"*40)
        self.assertEqual(c["snapshot"]["repositoryId"], a["snapshot"]["repositoryId"])
        self.assertNotEqual(c["snapshot"]["snapshotId"], a["snapshot"]["snapshotId"])
        self.assertEqual(c["snapshot"]["provenance"], "git-export")
        self.assertNotEqual(self.scan(repositoryKey="other")["id"], a["id"])
        self.assertNotEqual(self.scan(archiveHash="e"*64)["id"], a["id"])

    def test_retention_reanalysis_and_expiry(self):
        scan = self.scan()
        url = "/api/scans/" + scan["id"]
        post = lambda value: self.client.post(url + "/reanalyze", json={"snapshotId": value})
        sid = scan["snapshot"]["snapshotId"]
        self.assertEqual(post("other").status_code, 409)
        self.assertEqual(post(sid).json()["snapshot"], scan["snapshot"])
        with main.db() as db:
            db.execute("UPDATE snapshots SET bundle='{}'")
        self.assertEqual(post(sid).status_code, 409)
        with main.db() as db:
            db.execute("UPDATE snapshots SET expires='2000'")
            foundation.cleanup(db)
            self.assertIsNone(db.execute("SELECT bundle FROM snapshots").fetchone()[0])
        self.assertEqual(post(sid).status_code, 410)
        self.assertFalse(main.provenance(scan["id"])["available"])
        self.assertEqual(main.load(scan["id"]), scan)

    def test_run_relationships_and_demo_isolation(self):
        a = self.scan()
        b = self.scan(archiveHash="b"*64)
        item = main.provenance(a["id"])
        self.assertEqual(item["run"]["status"], "PARTIAL")
        self.assertEqual(item["run"]["details"]["coverage"]["unknownReasons"],
                         {"VULNERABLE_SYMBOL_UNKNOWN": 1})
        self.assertEqual({x["kind"] for x in item["evidence"]},
                         {"dependency_version", "advisory_match", "limitation"})
        self.assertFalse(main.provenance("demo")["available"])
        with main.db() as db:
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(db.execute("SELECT count(*) FROM run_findings").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT sum(unknown_count) FROM revisions").fetchone()[0], 2)
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE analysis_runs SET snapshot=? WHERE scan=?",
                           (b["snapshot"]["snapshotId"], a["id"]))
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE evidence SET finding='orphan'")

    def test_analysis_failure(self):
        with patch.object(main, "analyze", side_effect=TimeoutError):
            a = self.scan()
        self.assertEqual(a["report"]["rows"][0]["reasonCode"], "ANALYSIS_TIMEOUT")
        self.assertEqual(main.provenance(a["id"])["run"]["status"], "FAILED")

    def test_interrupted_run(self):
        with main.db() as db:
            rid = foundation.begin(db, foundation.identity(self.body))
            db.execute("UPDATE analysis_runs SET started='2000'")
            foundation.cleanup(db)
            self.assertEqual(db.execute("SELECT status FROM analysis_runs WHERE id=?", (rid,)).fetchone()[0], "FAILED")

    def test_aliases_and_malformed_details(self):
        c = {"name": "sample", "version": "1"}
        rows = component_rows(c, {"A": {"aliases":[" cve-2020-1111 "]},
                                  "B": {"aliases":["CVE-2020-1111"], "severity": [None]}})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["reasonCode"], "ADVISORY_NOT_ENRICHED")

    def test_invalid_paths(self):
        for name in ("../file.py", "C:/file.py", "/file.py", "x//file.py"):
            body = dict(self.body, python={"files": {name: "pass"}})
            self.assertEqual(self.client.post("/api/scan", json=body).status_code, 422)


    def test_replayed_upload(self):
        a = self.scan(idempotencyKey="first")
        self.assertEqual(a, self.scan(idempotencyKey="first"))
        self.assertEqual(len(main.revisions()), 1)
        changed = dict(self.body, archiveHash="c"*64, idempotencyKey="first")
        self.assertEqual(self.client.post("/api/scan", json=changed).status_code, 409)

    def test_run_reporting(self):
        self.lookup.side_effect = lambda bom: dict(rows=[
            dict(name="sample", version="1", id=f"TEST-{i}", aliases=[f"ALIAS-{i}"],
                 source="OSV", status="unknown", path=["OSV package match"])
            for i in range(30)])
        scan = self.scan()
        self.scan()
        root = "/api/reachability/runs"
        events = self.client.get(root, params={"scan": scan["id"], "limit": 1}).json()
        self.assertEqual(events["total"], 2)
        self.assertEqual(len(events["items"]), 1)
        run = events["items"][0]
        self.assertEqual(run["revision"], 2)
        url = root + "/" + run["id"]
        self.assertEqual(self.client.get(url + "/status").json()["status"], "PARTIAL")
        report = self.client.get(url + "/export").json()
        self.assertEqual(report["coverage"]["checks"], {"not_checked": 30})
        self.assertEqual(report["coverage"]["verdicts"], {"unknown": 30})
        self.assertEqual(report["coverage"], self.client.get(url + "/coverage").json())
        self.assertNotIn("private_marker", json.dumps(report))
        self.assertNotIn("requestHash", json.dumps(report))
        items = url + "/findings"
        self.assertEqual(len(self.client.get(items + "?offset=25").json()["items"]), 5)
        self.assertEqual(self.client.get(items + "?advisory=alias-29&package=Sample").json()["total"], 1)
        self.assertEqual(self.client.get(items + "?check=static_path").json()["total"], 0)
        self.assertEqual(self.client.get(items + "?limit=101").status_code, 422)
        self.assertEqual(self.client.get(root + "/missing").status_code, 404)
        self.assertEqual(self.client.get(root + "?scan=demo").json()["total"], 0)
