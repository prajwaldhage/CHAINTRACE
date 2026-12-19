"""Public CVE intelligence. Send only normalized advisory identifiers to FIRST."""
import json
import os
import re
from datetime import UTC, date, datetime
from time import sleep

import httpx

from .inventory import normalize_id

FIRST = "https://api.first.org/data/v1/epss"
CISA = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
ERRORS = (httpx.HTTPError, ValueError, KeyError, AttributeError, TypeError, OverflowError)


def identifiers(row):
    ids = {normalize_id(x) for x in [row["id"], *row.get("aliases", [])]}
    return sorted(x for x in ids if CVE.fullmatch(x))


def get(client, url, **params):
    for attempt in range(3):
        delay = 0.25 * 2**attempt
        try:
            response = client.get(url, params=params, headers={"Accept": "application/json"})
        except httpx.TransportError:
            if attempt == 2:
                raise
        else:
            if response.status_code not in (429, 500, 502, 503, 504) or attempt == 2:
                return response.raise_for_status().json()
            retry = response.headers.get("Retry-After", "")
            if retry:
                if not retry.isdecimal() or int(retry) > 5:
                    response.raise_for_status()
                delay = max(delay, int(retry))
        sleep(delay)


def batches(ids):
    chunk = []
    for cve in sorted(set(ids)):
        if len(chunk) == 100 or len(",".join(chunk + [cve])) > 2000:
            yield chunk
            chunk = []
        chunk.append(cve)
    if chunk:
        yield chunk


def fraction(value):
    if isinstance(value, bool) or not 0 <= float(value) <= 1:
        raise ValueError("Invalid probability or percentile")
    return float(value)


def epss(client, ids):
    scores = {}
    for chunk in batches(ids):
        try:
            page = get(client, FIRST, cve=",".join(chunk), limit=100)
            rows = page["data"]
            if (page["status"] != "OK" or not isinstance(rows, list)
                    or page["total"] != len(rows) or page.get("offset", 0) != 0):
                raise ValueError("Incomplete FIRST response")
            retrieved = datetime.now(UTC).isoformat()
            values = {}
            for record in rows:
                cve = record["cve"]
                if cve not in chunk or cve in values:
                    raise ValueError("Unexpected FIRST identifier")
                values[cve] = dict(status="AVAILABLE", probability=fraction(record["epss"]),
                                   percentile=fraction(record["percentile"]),
                                   date=date.fromisoformat(record["date"]).isoformat())
            for cve in chunk:
                scores[cve] = dict(values.get(cve, {"status": "NO_SCORE_AVAILABLE"}),
                                   retrieved=retrieved, source=FIRST)
        except ERRORS as exc:
            for cve in chunk:
                scores[cve] = dict(status="API_ERROR", source=FIRST, error=type(exc).__name__)
    return scores


def catalog(client):
    page = get(client, CISA)
    rows = page["vulnerabilities"]
    if not isinstance(rows, list) or not rows or page["count"] != len(rows):
        raise ValueError("Incomplete KEV catalog")
    entries = {}
    for row in rows:
        cve = row["cveID"]
        if not CVE.fullmatch(cve) or cve in entries:
            raise ValueError("Invalid KEV identifier")
        entries[cve] = {k:row.get(k) for k in ("vendorProject","product","vulnerabilityName",
                        "dateAdded","requiredAction","dueDate","knownRansomwareCampaignUse")}
    return dict(entries=entries, version=page["catalogVersion"],
                retrieved=datetime.now(UTC).isoformat(), source=CISA)


def fetch(db, ids, client, force):
    cache = {}
    now = datetime.now(UTC)
    if not force:
        with db() as conn:
            for key, value, expires in conn.execute(
                    "SELECT key,value,expires FROM intelligence_cache WHERE expires>?", (now.timestamp(),)):
                if key in ids or key == "kev":
                    cache[key] = json.loads(value)
    scores = epss(client, ids - cache.keys())
    updates = {k:v for k,v in scores.items() if v["status"] != "API_ERROR"}
    if "kev" not in cache:
        try:
            updates["kev"] = catalog(client)
        except ERRORS as exc:
            cache["kev"] = dict(error=type(exc).__name__, source=CISA)
    if updates:
        with db() as conn:
            conn.execute("DELETE FROM intelligence_cache WHERE expires<=?", (now.timestamp(),))
            for key, value in updates.items():
                setting = "CHAINTRACE_KEV_HOURS" if key == "kev" else "CHAINTRACE_EPSS_HOURS"
                hours = max(0, min(168, int(os.getenv(setting, "6"))))
                conn.execute("INSERT OR REPLACE INTO intelligence_cache VALUES(?,?,?)",
                             (key, json.dumps(value), now.timestamp()+3600*hours))
    return {**cache, **scores, **updates}


def enrich(rows, db, force=False, client=None):
    ids = {cve for row in rows for cve in identifiers(row)}
    if ids and client is None:
        with httpx.Client(timeout=8, trust_env=False) as session:
            return enrich(rows, db, force, session)
    data = fetch(db, ids, client, force) if ids else {}
    kev = data.get("kev", {})
    for row in rows:
        cves = identifiers(row)
        records = []
        for cve in cves:
            entry = kev.get("entries", {}).get(cve)
            state = "UNKNOWN" if "error" in kev else "LISTED" if entry else "NOT_LISTED"
            records.append(dict(cve=cve, epss=data[cve], kev=dict(
                {k:v for k,v in kev.items() if k != "entries"}, status=state, entry=entry)))
        best = max(records, key=lambda r:r["epss"].get("probability", -1), default=None)
        score = best["epss"] if best else {}
        listed = any(r["kev"]["status"] == "LISTED" for r in records)
        row["epss"] = score.get("probability")
        row["kev"] = listed if records and "error" not in kev else None
        row["intelligence"] = dict(canonical=cves[0] if len(cves)==1 else row["id"],
            cves=records, epssCve=best["cve"] if row["epss"] is not None else None,
            epssStatus=score.get("status", "NO_CVE_ASSIGNED"),
            kevStatus=("NO_CVE_ASSIGNED" if not records else "UNKNOWN" if row["kev"] is None
                       else "LISTED" if listed else "NOT_LISTED"))


def priority(row):
    """Review urgency only. Preserve the existing numeric model independently."""
    factors = []
    if row["status"] == "fixed":
        return dict(level="LOW", factors=["Recorded fixed verdict"])
    if row["status"] in ("exposed", "reachable"):
        factors.append((4 if row["status"] == "exposed" else 3, row["status"].title()))
    if row.get("kev") is True:
        factors.append((4, "Listed in CISA KEV"))
    cvss = row.get("cvss")
    if cvss is not None:
        factors.append((4 if cvss >= 9 else 3 if cvss >= 7 else 2 if cvss >= 4 else 1,
                        f"CVSS {cvss:g}"))
    if row.get("epss") is not None:
        prob = row["epss"]
        factors.append((3 if prob >= .5 else 2 if prob >= .1 else 1, f"EPSS {prob:.3%}"))
    level = max((n for n,_ in factors), default=0)
    return dict(level=["UNASSESSED","LOW","MEDIUM","HIGH","CRITICAL"][level],
                factors=[text for _,text in factors] or ["Insufficient priority data"])

