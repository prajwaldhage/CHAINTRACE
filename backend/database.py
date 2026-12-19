"""SQLite scan snapshots and append-only revision history."""

import json
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from pathlib import Path

from . import foundation

ROOT = Path(__file__).resolve().parent

SCHEMA = """
CREATE TABLE IF NOT EXISTS revisions (
    revision_id INTEGER PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    created TEXT NOT NULL,
    scan_description TEXT NOT NULL,
    project TEXT NOT NULL,
    revision TEXT NOT NULL,
    base_revision TEXT NOT NULL,
    source TEXT NOT NULL,
    scan_status TEXT NOT NULL,
    gate TEXT NOT NULL,
    component_count INTEGER NOT NULL,
    unknown_count INTEGER NOT NULL,
    exposed_count INTEGER NOT NULL,
    reachable_count INTEGER NOT NULL,
    dormant_count INTEGER NOT NULL,
    fixed_count INTEGER NOT NULL,
    total INTEGER NOT NULL,
    CHECK(total = unknown_count + exposed_count + reachable_count + dormant_count + fixed_count)
)
"""


def record_revision(conn, data):
    report = data["report"]
    counts = Counter(row["status"] for row in report["rows"])
    source = data["source"]
    status = data.get("scanStatus") or {
        "Inventory": "not_scanned", "OSV": "unrecorded"
    }.get(source, "evidence")
    subject = data.get("manifestName") or source
    description = f"{report['project']} / {subject} / {report['base']} -> {report['head']}"
    cursor = conn.execute(
        """INSERT INTO revisions (
            scan_id, created, scan_description, project, revision, base_revision,
            source, scan_status, gate, component_count, unknown_count, exposed_count,
            reachable_count, dormant_count, fixed_count, total
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (data["id"], data["created"], description, report["project"], report["head"],
         report["base"], source, status, report["gate"],
         len(data.get("bom", {}).get("components", [])), counts["unknown"],
         counts["exposed"], counts["reachable"], counts["dormant"], counts["fixed"],
         len(report["rows"])),
    )
    return cursor.lastrowid


def initialize(conn, path, legacy):
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='revisions'").fetchone():
        return
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, created TEXT, body TEXT)")
    conn.execute(SCHEMA)
    conn.execute("CREATE INDEX IF NOT EXISTS revisions_scan ON revisions(scan_id, revision_id)")
    if legacy and legacy.is_file() and legacy.resolve() != path.resolve():
        with closing(sqlite3.connect(legacy.resolve().as_uri() + "?mode=ro", uri=True)) as old:
            if old.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scans'").fetchone():
                conn.executemany(
                    "INSERT OR IGNORE INTO scans(id,created,body) VALUES (?,?,?)",
                    old.execute("SELECT id,created,body FROM scans"),
                )
    for (body,) in conn.execute(
        """SELECT body FROM scans s WHERE NOT EXISTS
           (SELECT 1 FROM revisions r WHERE r.scan_id=s.id) ORDER BY created,id"""
    ):
        record_revision(conn, json.loads(body))
    conn.commit()


@contextmanager
def connect(directory, legacy=None):
    directory.mkdir(exist_ok=True, parents=True)
    path = directory / "workspace.db"
    with closing(sqlite3.connect(path, timeout=10)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        initialize(conn, path, legacy)
        foundation.migrate(conn)
        conn.execute("""CREATE TABLE IF NOT EXISTS intelligence_cache(
            key TEXT PRIMARY KEY, value TEXT NOT NULL, expires REAL NOT NULL)""")
        yield conn


def store(conn, data, rid=None):
    conn.execute(
        "INSERT OR IGNORE INTO scans(id,created,body) VALUES (?,?,?)",
        (data["id"], data["created"], json.dumps(data)),
    )
    revision = record_revision(conn, data)
    if data.get('snapshot'):
        foundation.finish(conn, data, revision, rid)
