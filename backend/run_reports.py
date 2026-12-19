"""Read-only reports on persisted Phase 0 events. Never infer missing checks."""
import json
import sqlite3
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Query

from .foundation import now


def summary(row):
    info = json.loads(row["details"])
    elapsed = None
    if row["finished"]:
        elapsed = round((datetime.fromisoformat(row["finished"]) -
                         datetime.fromisoformat(row["started"])).total_seconds(), 3)
    return dict(id=row["id"], revision=row["revision"], scan=row["scan"],
                snapshot=row["snapshot"], repository=row["repository"],
                status=row["status"], started=row["started"], finished=row["finished"],
                durationSeconds=elapsed, module=info.get("module"),
                sourceStage=info.get("sourceStage"), analyzerVersion=info.get("analyzerVersion"),
                configurationHash=info.get("configurationHash"),
                available=bool(row["expires"] and row["expires"] > now()),
                error=info.get("error") or info.get("analysisError"))


RUN = """SELECT a.*,s.repository,s.expires FROM analysis_runs a
         JOIN snapshots s ON s.id=a.snapshot"""


def run(conn, rid):
    conn.row_factory = sqlite3.Row
    row = conn.execute(RUN + " WHERE a.id=?", (rid,)).fetchone()
    if not row:
        raise HTTPException(404, "Analysis run not found")
    return row


def coverage(conn, row):
    details = json.loads(row["details"])
    counts = dict(conn.execute("""SELECT json_extract(dimensions,'$.reachability'), count(*)
        FROM run_findings WHERE run=? GROUP BY 1""", (row["id"],)))
    verdicts = dict(conn.execute("""SELECT verdict,count(*) FROM run_findings
                                    WHERE run=? GROUP BY verdict""", (row["id"],)))
    return dict(metrics=details.get("coverage"), checks=counts, verdicts=verdicts,
                warnings=details.get("warnings", []), errors=details.get("errors", []))


def router(db):
    api = APIRouter(prefix="/api/reachability/runs")

    @api.get("")
    def history(scan: str | None = None, limit: int = Query(25, ge=1, le=100),
                offset: int = Query(0, ge=0)):
        where = " WHERE a.scan=?" if scan else ""
        args = (scan,) if scan else ()
        with db() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(RUN + where + " ORDER BY a.started DESC,a.id LIMIT ? OFFSET ?",
                                (*args, limit, offset))
            items = [summary(r) for r in rows]
            total = conn.execute("SELECT count(*) FROM analysis_runs a" + where, args).fetchone()[0]
            return dict(items=items, total=total)

    @api.get("/{rid}/status")
    def status(rid: str):
        with db() as conn:
            return summary(run(conn, rid))

    @api.get("/{rid}/coverage")
    def metrics(rid: str):
        with db() as conn:
            return coverage(conn, run(conn, rid))

    @api.get("/{rid}")
    @api.get("/{rid}/export")
    def report(rid: str):
        with db() as conn:
            row = run(conn, rid)
            return dict(run=summary(row), coverage=coverage(conn, row))

    @api.get("/{rid}/findings")
    def findings(rid: str, package: str = Query("", max_length=160),
                 advisory: str = Query("", max_length=160),
                 check: Literal["static_path", "inconclusive", "not_checked"] | None = None,
                 limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0)):
        with db() as conn:
            run(conn, rid)
            where = """ FROM run_findings WHERE run=? AND instr(lower(package),lower(?))
                        AND (instr(lower(advisory),lower(?)) OR
                         EXISTS (SELECT 1 FROM json_each(dimensions,'$.aliases')
                                 WHERE instr(lower(value),lower(?))))"""
            args = [rid, package, advisory, advisory]
            if check:
                where += " AND json_extract(dimensions,'$.reachability')=?"
                args.append(check)
            total = conn.execute("SELECT count(*)" + where, args).fetchone()[0]
            rows = conn.execute("SELECT *" + where + " ORDER BY package,advisory,finding LIMIT ? OFFSET ?",
                                (*args, limit, offset))
            items = []
            for r in rows:
                d = json.loads(r["dimensions"])
                items.append(dict(id=r["finding"], package=r["package"], advisory=r["advisory"],
                                  verdict=r["verdict"], priority=d.get("priority"), check=d.get("reachability"),
                                  reason=d.get("reasonCode"), status=d.get("analysisStatus"),
                                  explanation=d.get("rationale"), aliases=d.get("aliases") or [],
                                  flowStatus=(d.get("dimensions") or {}).get("flowStatus"),
                                  negativeStatus=(d.get("dimensions") or {}).get("negativeStatus"),
                                  automatic=(d.get("dimensions") or {}).get("automaticVerdict")))
            return dict(items=items, total=total)

    return api

