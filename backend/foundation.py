"""Immutable input metadata, expiring local source and revision-scoped evidence."""
import json
import logging
import os
import re
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from .analysis import MAPPINGS
from .evidence import digest

VERSION = "python-subset-1"
CONFIG = digest([VERSION, 250, 256000, 2000000, 32,
                 [(p, v, s, sorted(ids)) for p, v, s, ids in MAPPINGS]])
REASONS = {
    "SOURCE_CODE_NOT_FOUND", "SOURCE_SNAPSHOT_UNAVAILABLE", "SOURCE_SNAPSHOT_MISMATCH",
    "UNSUPPORTED_LANGUAGE", "ADVISORY_NOT_ENRICHED", "VULNERABLE_SYMBOL_UNKNOWN",
    "SYMBOL_MAPPING_UNVERIFIED", "REACHABILITY_NOT_RUN", "CALL_GRAPH_INCOMPLETE",
    "ANALYSIS_TIMEOUT", "ANALYSIS_LIMIT_REACHED", "ANALYSIS_ERROR",
    "INSUFFICIENT_EVIDENCE", "AMBIGUOUS_VERSION",
}


def now():
    return datetime.now(UTC).isoformat()


def migrate(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='analysis_runs'").fetchone():
        return
    db.executescript("""
    BEGIN IMMEDIATE;
    CREATE UNIQUE INDEX IF NOT EXISTS revision_scan_pair ON revisions(revision_id,scan_id);
    CREATE TABLE IF NOT EXISTS repositories(id TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS snapshots(
      id TEXT PRIMARY KEY, repository TEXT NOT NULL REFERENCES repositories(id),
      metadata TEXT NOT NULL, bundle TEXT, expires TEXT);
    CREATE INDEX IF NOT EXISTS retention ON snapshots(expires);
    CREATE TABLE IF NOT EXISTS analysis_runs(
      id TEXT PRIMARY KEY, revision INTEGER UNIQUE, scan TEXT,
      snapshot TEXT NOT NULL REFERENCES snapshots(id), started TEXT NOT NULL, finished TEXT,
      status TEXT NOT NULL CHECK(status IN ('PENDING','RUNNING','COMPLETED','PARTIAL','FAILED','CANCELLED')),
      details TEXT NOT NULL,
      FOREIGN KEY(revision,scan) REFERENCES revisions(revision_id,scan_id),
      CHECK((revision IS NULL)=(scan IS NULL)));
    CREATE TRIGGER IF NOT EXISTS run_snapshot_guard BEFORE UPDATE OF scan,snapshot ON analysis_runs
    WHEN NEW.scan IS NOT NULL AND NEW.snapshot IS NOT
      (SELECT json_extract(body,'$.snapshot.snapshotId') FROM scans WHERE id=NEW.scan)
    BEGIN SELECT RAISE(ABORT,'SOURCE_SNAPSHOT_MISMATCH'); END;
    CREATE INDEX IF NOT EXISTS runs_scan ON analysis_runs(scan);
    CREATE TABLE IF NOT EXISTS run_findings(
      run TEXT REFERENCES analysis_runs(id), finding TEXT, package TEXT NOT NULL,
      advisory TEXT NOT NULL, verdict TEXT NOT NULL, dimensions TEXT NOT NULL,
      PRIMARY KEY(run,finding)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS evidence(
      id TEXT PRIMARY KEY, run TEXT NOT NULL, finding TEXT NOT NULL, kind TEXT NOT NULL,
      details TEXT NOT NULL, FOREIGN KEY(run,finding) REFERENCES run_findings(run,finding));
    CREATE INDEX IF NOT EXISTS evidence_owner ON evidence(run,finding);
    CREATE TABLE IF NOT EXISTS mapping_reviews(
      advisory TEXT, aliases TEXT, ecosystem TEXT, package TEXT, versions TEXT,
      symbol TEXT, symbol_type TEXT, reference TEXT, verification TEXT,
      conditions TEXT, provenance TEXT, PRIMARY KEY(advisory,package,versions,symbol));
    COMMIT;
    """)
    for package, versions, symbol, ids in MAPPINGS:
        ghsa = next(x for x in ids if x.startswith("GHSA-"))
        db.execute("INSERT OR IGNORE INTO mapping_reviews VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (ghsa, json.dumps(sorted(ids)), "PyPI", package, versions, symbol,
                    "operation", "https://github.com/advisories/" + ghsa, "curated",
                    None, "backend.analysis.MAPPINGS"))
    db.commit()


def cleanup(db):
    db.execute("UPDATE snapshots SET bundle=NULL,expires=NULL WHERE expires<=?", (now(),))
    cutoff = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    db.execute("""UPDATE analysis_runs SET status='FAILED',finished=?,
        details=json_set(details,'$.error','ANALYSIS_TIMEOUT')
        WHERE status IN ('PENDING','RUNNING') AND started<?""", (now(), cutoff))


def identity(body):
    path = body.get("manifestPath") or body["filename"]
    if (not isinstance(path, str) or len(path) > 1024 or re.search(r'[:\\\x00]', path)
            or any(x in ("", ".", "..") for x in path.split("/"))
            or path.split("/")[-1].lower() != body["filename"].lower()):
        raise ValueError("Invalid relative manifest path")
    sha, archive = body.get("gitSha"), body.get("archiveHash")
    if sha and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha):
        raise ValueError("Invalid Git SHA")
    if archive and not re.fullmatch("[0-9a-f]{64}", archive):
        raise ValueError("Invalid archive digest")
    source = body.get("python") or {}
    files = source.get("files", {})
    if not isinstance(files, dict) or len(files) > 250:
        raise ValueError("Invalid source count")
    inventory = []
    size = 0
    for name, text in sorted(files.items()):
        if (not name.endswith(".py") or len(name) > 512 or re.search(r'[:\\\x00]', name)
                or any(x in ("", ".", "..") for x in name.split("/"))
                or not isinstance(text, str)):
            raise ValueError("Invalid Python file")
        n = len(text.encode())
        size += n
        if n > 256000 or size > 2000000:
            raise ValueError("Python source budget exceeded")
        role = {"__init__.py": "package", "settings.py": "configuration",
                "manage.py": "entry candidate", "__main__.py": "entry candidate",
                "app.py": "entry candidate"}.get(name.split("/")[-1], "module")
        inventory.append(dict(path=name, bytes=n, digest=digest(text), role=role))
    exclusions = source.get("excluded", {})
    if (not isinstance(exclusions, dict) or len(exclusions) > 20 or
            any(not re.fullmatch("[a-z_]{1,32}", k) or type(v) is not int or not 0 <= v <= 30000
                for k, v in exclusions.items())):
        raise ValueError("Invalid exclusions")
    skipped = source.get("skipped", 0)
    if type(skipped) is not int or not 0 <= skipped <= 30000:
        raise ValueError("Invalid skipped count")
    key = body.get("repositoryKey") or body["project"]
    if not isinstance(key, str) or not key.strip() or len(key) > 512:
        raise ValueError("Invalid repository key")
    meta = dict(repositoryId=digest(["repository", key.strip()]), manifestPath=path,
                manifestDigest=digest(body["text"]), gitSha=sha, archiveHash=archive,
                provenance="zip" if archive else "git-export" if sha else "folder" if source else "manifest",
                sourceDigest=digest(files), files=inventory, bytes=size, skipped=skipped,
                excluded=exclusions)
    meta["snapshotId"] = digest(meta)
    return meta


def begin(db, meta, files=None, module="upload"):
    rid = uuid4().hex
    sid = meta["snapshotId"]
    db.execute("INSERT OR IGNORE INTO repositories VALUES(?)", (meta["repositoryId"],))
    db.execute("INSERT OR IGNORE INTO snapshots(id,repository,metadata) VALUES(?,?,?)",
               (sid, meta["repositoryId"], json.dumps(meta)))
    hours = max(0, min(720, int(os.getenv("CHAINTRACE_RETENTION_HOURS", "24"))))
    if files:
        until = (datetime.now(UTC) + timedelta(hours=hours)).isoformat()
        db.execute("UPDATE snapshots SET bundle=?,expires=? WHERE id=?",
                   (json.dumps(files) if hours else None, until if hours else None, sid))
    details = dict(module=module, analyzerVersion=VERSION, configurationHash=CONFIG)
    db.execute("""INSERT INTO analysis_runs(id,snapshot,started,status,details)
                  VALUES(?,?,?,'PENDING',?)""", (rid, sid, now(), json.dumps(details)))
    return rid


def finish(db, data, revision, rid):
    meta = data["snapshot"]
    reused = not rid
    if not rid:
        rid = begin(db, meta, module="review" if data.get("reviewOf") else "advisory-refresh")
    analysis = data.get("analysis", {})
    if analysis and analysis.get("digest") != meta["sourceDigest"]:
        raise ValueError("SOURCE_SNAPSHOT_MISMATCH")
    rows = data["report"]["rows"]
    status = "COMPLETED"
    if data.get("intelligenceFailures") or data["scanStatus"] != "complete" or not analysis.get("parsed") or analysis.get("skipped") or analysis.get("unsupported") or any(r["status"] == "unknown" or r.get("analysisStatus") == "reviewed" for r in rows):
        status = "PARTIAL"
    if data["scanStatus"] == "failed" or data.get("analysisError"):
        status = "FAILED"
    details = dict(sourceStage="FAILED" if data.get("analysisError") else
                   "REUSED" if reused and analysis.get("parsed") else
                   "ANALYZED" if analysis.get("parsed") else "NOT_RUN",
                   coverage=data.get("diagnostics", {}), warnings=data["notes"],
                   errors=data.get("lookupFailures", []), analysisError=data.get("analysisError"))
    changed = db.execute("""UPDATE analysis_runs SET revision=?, scan=?, finished=?, status=?,
        details=json_patch(details,?) WHERE id=? AND snapshot=? AND status IN ('RUNNING','PENDING')""",
        (revision, data["id"], now(), status, json.dumps(details), rid, meta["snapshotId"]))
    if not changed.rowcount:
        raise ValueError("SOURCE_SNAPSHOT_MISMATCH")
    for row in rows:
        fid = digest([meta["snapshotId"], row["name"], row["version"], row["id"]])
        dims = {k:row.get(k) for k in ("cvss","severity","reasonCode","rationale","reachability",
                "dataFlow","analysisStatus","dimensions","aliases","intelligence","priority","epss","kev")}
        db.execute("INSERT INTO run_findings VALUES(?,?,?,?,?,?)",
                   (rid, fid, f"pkg:pypi/{row['name']}@{row['version']}", row["id"],
                    row["status"], json.dumps(dims)))
        def add(kind, source, verification, **extra):
            record = dict(source=source, verification=verification, created=now(), **extra)
            db.execute("INSERT INTO evidence VALUES(?,?,?,?,?)",
                       (uuid4().hex, rid, fid, kind, json.dumps(record)))
        add("dependency_version", meta["manifestPath"], "declared", version=row["version"])
        add("advisory_match", "OSV", row["dimensions"]["enrichment"], advisory=row["id"])
        if row.get("symbol"):
            add("mapping", "backend.analysis.MAPPINGS", "curated", symbol=row["symbol"])
        if row.get("reachability") == "static_path":
            hit = next(p for p in analysis["paths"] if p["symbol"] == row["symbol"])
            add("reachability_path", "AST", "static", path=hit["path"], assumption="public module boundary")
            for step in hit["path"]:
                match = re.search(r" \((.+):(\d+)\)$", step)
                if match:
                    add("source_reference", "AST", "static", file=match[1],
                        start=int(match[2]), end=int(match[2]))
        if row["status"] == "unknown":
            add("limitation", "Risk Court", "incomplete", reason=row["reasonCode"])
        if row.get("analysisStatus") == "reviewed":
            add("review", "reviewer", "asserted", statement=row["rationale"],
                decision=(row.get("dimensions") or {}).get("review"))
    logging.info("analysis_run %s %s revision=%s", rid, status, revision)

