"""Read declared dependencies without installing anything or running project code."""

import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
import re
import tomllib
from time import sleep

import cvss
from collections import defaultdict
from urllib.parse import quote

import httpx
import networkx as nx
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version


def parse_manifest(filename, text):
    packages = []
    direct = []
    local_roots = []
    notes = []
    filename = filename.lower()
    text = text.lstrip("\ufeff")
    if filename=="pyproject.toml":
        project=tomllib.loads(text)
        requirements=project.get("project",{}).get("dependencies",[])
        if not isinstance(requirements,list) or not all(isinstance(line,str) for line in requirements):
            raise ValueError("Expected an array of package requirements under project.dependencies.")
        if not requirements:
            poetry=project.get("tool",{}).get("poetry",{}).get("dependencies",{})
            requirements=[name for name in poetry if name.lower()!="python"]
            if requirements:
                notes.append("Poetry declarations are shown by name. Use poetry.lock for resolved versions.")
        if not requirements:
            raise ValueError("No runtime dependencies in pyproject.toml. Select the project's lockfile or requirements file.")
        text="\n".join(requirements)
        notes.append("Only declared runtime dependencies are included. Optional groups and build tools are excluded.")
    if filename.endswith(".lock"):
        lock = tomllib.loads(text)
        if not isinstance(lock.get("package"),list):
            raise ValueError("Choose a uv.lock or poetry.lock file with package records.")
        for p in lock["package"]:
            deps = p.get("dependencies", [])
            if isinstance(deps, dict):
                deps = [{"name": k} for k in deps if k != "python"]
            packages.append((p["name"], p.get("version"), deps))
            source = p.get("source")
            if isinstance(source, dict) and (source.get("editable") == "." or source.get("virtual") == "."):
                local_roots.append(len(packages) - 1)
        notes.append(
            "Lockfile includes all recorded environments. Conditional dependencies may differ at runtime."
        )
    elif filename.endswith(".json"):
        bom = json.loads(text)
        if bom.get("bomFormat") != "CycloneDX":
            raise ValueError("Expected CycloneDX JSON")
        refs = {c["bom-ref"]: c for c in bom["components"] if "bom-ref" in c}
        edges = {e["ref"]: e.get("dependsOn", []) for e in bom.get("dependencies", [])}
        project_ref = (bom.get("metadata") or {}).get("component", {}).get("bom-ref")
        if project_ref and project_ref not in refs:
            direct = [refs[k] for k in edges.get(project_ref, []) if k in refs
                      and refs[k].get("purl", "").startswith("pkg:pypi/")]
        for c in bom["components"]:
            if not c.get("purl", "").startswith("pkg:pypi/"):
                notes.append("Skipped components without PyPI package URLs.")
                continue
            deps = [
                refs[x]
                for x in edges.get(c.get("bom-ref"), [])
                if x in refs and refs[x].get("purl", "").startswith("pkg:pypi/")
            ]
            packages.append((c["name"], c.get("version"), deps))
        notes.append("Only declared links between PyPI components are included.")
    else:
        for number, line in enumerate(text.splitlines(), 1):
            line = line.partition("#")[0].strip()
            if not line:
                continue
            if line.startswith(("-r ", "-c ", "--requirement ", "--constraint ")):
                notes.append("Referenced files were not read. Select each referenced requirements file separately.")
                continue
            try:
                req = Requirement(line)
            except InvalidRequirement as exc:
                raise ValueError(
                    f"Cannot parse requirements line {number}. Provide one Python package per line or use a lockfile."
                ) from exc
            specs = list(req.specifier)
            pinned = (
                len(specs) == 1
                and specs[0].operator == "=="
                and "*" not in specs[0].version
            )
            packages.append((req.name, specs[0].version if pinned else None, []))
            if req.marker:
                notes.append(
                    "Conditional packages included without evaluating environment markers."
                )
        notes.append("Requirements do not describe transitive relationships.")
    if not 0 < len(packages) <= 2500:
        raise ValueError("Provide 1 to 2500 packages. If this file only references other files, select a referenced file instead.")
    by_name = defaultdict(list)
    components = {}
    graph = nx.DiGraph()
    for raw, version, deps in packages:
        name = canonicalize_name(raw, validate=True)
        v = str(Version(version)) if version else None
        ref = f"pkg:pypi/{name}" + ("@" + quote(v, safe="") if v else "")
        if ref not in components:
            by_name[name].append((v, ref))
        components[ref] = {
            "type": "library",
            "name": name,
            **({"version": v} if v else {}),
            "purl": ref,
            "bom-ref": ref,
        }
        graph.add_node(ref)
    ambiguous_count = 0
    for raw, version, deps in packages:
        source = next(
            r
            for v, r in by_name[canonicalize_name(raw)]
            if v == (str(Version(version)) if version else None)
        )
        for dep in deps:
            possible = [
                r
                for v, r in by_name[canonicalize_name(dep["name"])]
                if not dep.get("version") or v == str(Version(dep["version"]))
            ]
            if len(possible) == 1:
                graph.add_edge(source, possible[0])
            else:
                ambiguous_count += 1
                notes.append("Some ambiguous or unresolved dependencies were omitted.")
    project_links = set(components) if filename == "pyproject.toml" else set()
    for dep in direct:
        version = str(Version(dep["version"])) if dep.get("version") else None
        matches = [ref for v, ref in by_name[canonicalize_name(dep["name"])] if v == version]
        if len(matches) == 1:
            project_links.add(matches[0])
    for index in local_roots:
        name, version, _ = packages[index]
        for v, ref in by_name[canonicalize_name(name)]:
            if v == (str(Version(version)) if version else None):
                project_links.update(graph[ref])
    missing = sum("version" not in c for c in components.values())
    if ambiguous_count:
        notes.append(f"{ambiguous_count} links omitted: ambiguous or unresolved.")
    if missing:
        notes.append(
            f"{missing} packages have no exact version. They are included in ChainMap and skipped for OSV. Import a lockfile or pinned requirements to check them."
        )
    return {
        **({"projectDependencies": sorted(project_links)} if project_links else {}),
        "bom": {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": list(components.values()),
            "dependencies": [{"ref": k, "dependsOn": list(graph[k])} for k in graph],
        },
        "notes": list(dict.fromkeys(notes)),
        "cycles": sum(len(c) > 1 for c in nx.strongly_connected_components(graph)),
    }


def osv_request(client, method, endpoint, **kwargs):
    for attempt in range(3):
        delay = 0.25 * 2**attempt
        try:
            response = client.request(method, "https://api.osv.dev/v1/" + endpoint, **kwargs)
            if response.status_code not in (429, 500, 502, 503, 504) or attempt == 2:
                data = response.raise_for_status().json()
                if not isinstance(data, dict) or "error" in data:
                    raise ValueError("Invalid OSV response")
                return data
        except httpx.TransportError:
            if attempt == 2:
                raise
        else:
            retry = response.headers.get("Retry-After", "")
            if retry.isdecimal():
                if int(retry) > 30:
                    response.raise_for_status()
                delay = max(delay, int(retry))
        sleep(delay)


def enrich(row, record):
    for item in record.get("severity", []):
        vector = item.get("score", "")
        parser = {"CVSS_V4": cvss.CVSS4, "CVSS_V3": cvss.CVSS3, "CVSS_V2": cvss.CVSS2}.get(item.get("type"))
        if not parser or row.get("cvss") is not None:
            continue
        try:
            metric = parser(vector)
            row.update(cvss=float(metric.scores()[0]), severity=metric.severities()[0], vector=vector)
        except cvss.CVSSError:
            continue
    if not row.get("severity"):
        row["severity"] = record.get("database_specific", {}).get("severity")
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != "PyPI" or canonicalize_name(pkg["name"]) != row["name"]:
            continue
        for span in affected.get("ranges", []):
            if span.get("type") != "ECOSYSTEM" or span in row["ranges"]:
                continue
            row["ranges"].append(span)
            active = False
            version = Version(row["version"])
            for event in span["events"]:
                if "introduced" in event:
                    active = Version(event["introduced"]) <= version
                elif "fixed" in event:
                    fix = Version(event["fixed"])
                    if active and fix > version and (not row["upgrade"] or fix < Version(row["upgrade"])):
                        row["upgrade"] = str(fix)
                    active = False
                else:
                    active = False


def normalize_id(value):
    value = value.strip()
    prefix, sep, suffix = value.partition("-")
    if prefix.upper() in ("CVE", "PYSEC", "GHSA") and sep:
        return prefix.upper() + "-" + (suffix.lower() if prefix.upper() == "GHSA" else suffix)
    return value


def osv_records(client, component, records):
    """Fetch complete records for an exact PyPI coordinate, following OSV cursors."""
    query = {"package": {"ecosystem": "PyPI", "name": component["name"]},
             "version": component["version"]}
    tokens = set()
    while True:
        if len(tokens) >= 100:
            raise ValueError("OSV pagination limit exceeded")
        page = osv_request(client, "POST", "query", json=query)
        if "results" in page or not isinstance(page.get("vulns", []), list):
            raise ValueError("Unexpected OSV query response")
        for record in page.get("vulns", []):
            aid = normalize_id(record["id"])
            if not re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]*", aid):
                raise ValueError("Unexpected advisory ID from OSV")
            if record.get("withdrawn"):
                continue
            if not any(
                a.get("package", {}).get("ecosystem") == "PyPI"
                and canonicalize_name(a["package"]["name"]) == component["name"]
                for a in record.get("affected", [])
            ):
                raise ValueError("Incomplete or mismatched OSV record")
            aliases = record.get("aliases", [])
            if not isinstance(aliases, list):
                raise ValueError("Invalid OSV aliases")
            if not all(isinstance(x, str) for x in aliases):
                raise ValueError("Invalid OSV alias")
            records[aid] = record
        token = page.get("next_page_token")
        if not token:
            return
        if not isinstance(token, str) or token in tokens:
            raise ValueError("Invalid OSV pagination cursor")
        tokens.add(token)
        query = dict(query, page_token=token)


def component_rows(c, records):
    rows, groups = [], []
    for aid, record in records.items():
        ids = {aid} | {normalize_id(x) for x in record.get("aliases", []) if x.strip()}
        members = {aid}
        for known, others in groups.copy():
            if ids & known:
                groups.remove((known, others))
                ids.update(known)
                members.update(others)
        groups.append((ids, members))
    for ids, members in groups:
        aid = min(members)
        row = dict(id=aid, aliases=sorted(ids - {aid}), name=c["name"], version=c["version"],
                   status="unknown", source="OSV", ranges=[], upgrade=None,
                   path=["OSV package match", records[aid].get("summary") or aid])
        for key in sorted(members):
            try:
                enrich(row, records[key])
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                row["reasonCode"] = "ADVISORY_NOT_ENRICHED"
                row["enrichmentError"] = f"{key}: {type(exc).__name__}"
        rows.append(row)
    return rows


def advisories(bom, client=None, progress=None):
    """Fetch in bounded batches. Cache only within a scan so rescans are fresh."""
    if client is None:
        with httpx.Client(timeout=10, trust_env=False) as session:
            return advisories(bom, session, progress)

    def lookup(component):
        records = {}
        error = None
        try:
            osv_records(client, component, records)
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
            error = exc
        try:
            items = component_rows(component, records)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            return [], len(records), exc
        if not error and any(row.get("enrichmentError") for row in items):
            return items, len(records), ValueError("Malformed OSV details")
        if error:
            for row in items:
                row["reasonCode"] = "ADVISORY_NOT_ENRICHED"
        return items, len(records), error

    unique = {(c["name"], c["version"]): c for c in bom["components"]}
    components = list(unique.values())
    batch = max(1, min(8, int(os.getenv("CHAINTRACE_OSV_BATCH_SIZE", "4"))))
    rows, failures = [], []
    raw_count = 0
    with ThreadPoolExecutor(max_workers=batch) as pool:
        for start in range(0, len(components), batch):
            chunk = components[start:start + batch]
            for c, (items, count, error) in zip(chunk, pool.map(lookup, chunk)):
                if error:
                    if not items and len(components) == 1 and isinstance(error, ValueError):
                        raise error
                    reason = str(error)[:120] if isinstance(error, ValueError) else type(error).__name__
                    if isinstance(error, httpx.HTTPStatusError):
                        reason = f"HTTP {error.response.status_code}"
                    failures.append(dict(name=c["name"], version=c["version"],
                                         code="ADVISORY_NOT_ENRICHED", reason=reason))
                rows.extend(items)
                raw_count += count
            counters = dict(processed=start + len(chunk), total=len(components),
                            failures=len(failures), records=raw_count, findings=len(rows))
            logging.info("osv_batch %s", json.dumps(counters))
            if progress:
                progress(**counters)
    return dict(rows=rows, truncated=bool(failures), recordCount=raw_count, failures=failures)
