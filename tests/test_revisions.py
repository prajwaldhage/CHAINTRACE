import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import database, main
from backend.evidence import demo


class RevisionTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(main, "DATA", self.directory))

    def test_repeated_revision_and_restart(self):
        payload = demo()
        payload["head"]["findings"][1]["status"] = "unknown"
        with TestClient(main.app) as client:
            first = client.post("/api/compare-commits", json=payload).json()
            second = client.post("/api/compare-commits", json=payload).json()
            self.assertEqual(first["id"], second["id"])
        with TestClient(main.app) as client:
            entries = client.get("/api/revisions").json()
            self.assertEqual(len(entries), 2)
            self.assertGreater(entries[0]["revisionId"], entries[1]["revisionId"])
            self.assertEqual(len(client.get("/api/scans").json()), 1)
            rows = first["report"]["rows"]
            for entry in entries:
                self.assertIn(payload["head"]["project"], entry["scanDescription"])
                for state in ("unknown", "exposed", "reachable", "dormant", "fixed"):
                    count = sum(row["status"] == state for row in rows)
                    self.assertEqual(entry[state + "Count"], count)
                self.assertGreater(entry["unknownCount"], 0)
                self.assertGreater(entry["exposedCount"], 0)
                self.assertEqual(client.get("/api/scans/" + entry["id"]).json(), first)

    def test_legacy_import_once(self):
        legacy = self.directory / "old.db"
        item = main.compile_review(demo())
        conn = sqlite3.connect(legacy)
        with conn:
            conn.execute("CREATE TABLE scans(id TEXT PRIMARY KEY, created TEXT, body TEXT)")
            conn.execute("INSERT INTO scans VALUES (?,?,?)",
                         (item["id"], item["created"], json.dumps(item)))
        conn.close()
        before = legacy.read_bytes()
        for _ in range(2):
            with database.connect(self.directory, legacy) as db:
                self.assertEqual(db.execute("SELECT scan_id FROM revisions").fetchall(), [(item["id"],)])
        self.assertEqual(before, legacy.read_bytes())

    def test_transaction_rollback(self):
        with self.assertRaises(RuntimeError):
            with main.db() as db:
                database.store(db, main.compile_review(demo()))
                raise RuntimeError("interrupted")
        with main.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM scans").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM revisions").fetchone()[0], 0)
