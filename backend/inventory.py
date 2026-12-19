"""Read declared dependencies without installing anything or running project code."""

import json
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
        notes.append(
            "Lockfile includes all recorded environments. Conditional dependencies may differ at runtime."
        )
    elif filename.endswith(".json"):
        bom = json.loads(text)
        if bom.get("bomFormat") != "CycloneDX":
            raise ValueError("Expected CycloneDX JSON")
        refs = {c["bom-ref"]: c for c in bom["components"] if "bom-ref" in c}
        edges = {e["ref"]: e.get("dependsOn", []) for e in bom.get("dependencies", [])}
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
    missing = sum("version" not in c for c in components.values())
    if ambiguous_count:
        notes.append(f"{ambiguous_count} links omitted: ambiguous or unresolved.")
    if missing:
        notes.append(
            f"{missing} packages have no exact version. They are included in ChainMap and skipped for OSV. Import a lockfile or pinned requirements to check them."
        )
    return {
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
        sleep(0.25 * 2**attempt)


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


def advisories(bom, client=None):
    """OSV matches exact versions. Merge overlapping alias sets per component."""
    if len(bom["components"]) > 60:
        raise ValueError("Online review supports up to 60 packages per manifest")
    if client is None:
        with httpx.Client(timeout=10, trust_env=False) as session:
            return advisories(bom, session)
    cache, rows = {}, []
    truncated = False
    for c in bom["components"]:
        query = {"package": {"name": c["name"], "ecosystem": "PyPI"}, "version": c["version"]}
        data = osv_request(client, "POST", "querybatch", json={"queries": [query]})
        results = data.get("results")
        if not isinstance(results, list) or len(results) != 1:
            raise ValueError("Incomplete OSV response")
        result = results[0]
        if result.get("next_page_token") or "error" in result:
            raise ValueError("Incomplete OSV response")
        groups = []
        for entry in result.get("vulns", []):
            aid = entry["id"]
            if not re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]*", aid):
                raise ValueError("Unexpected advisory ID from OSV")
            if aid not in cache and len(cache) < 50:
                detail = osv_request(client, "GET", "vulns/" + aid)
                if detail.get("id", aid) != aid or not (detail.get("affected") or detail.get("withdrawn")):
                    raise ValueError("Incomplete OSV details")
                cache[aid] = detail
            if aid not in cache:
                truncated = True
            record = cache.get(aid, {})
            if record.get("withdrawn"):
                continue
            ids = {aid, *record.get("aliases", [])}
            records = {aid: record}
            for known, details in groups.copy():
                if ids & known:
                    groups.remove((known, details))
                    ids.update(known)
                    records.update(details)
            groups.append((ids, records))
        for ids, records in groups:
            aid = min(records)
            row = dict(id=aid, aliases=sorted(ids - {aid}), name=c["name"], version=c["version"],
                       status="unknown", source="OSV", ranges=[], upgrade=None,
                       path=["OSV package match", records[aid].get("summary") or aid])
            for key in sorted(records):
                enrich(row, records[key])
            rows.append(row)
    return {"rows": rows, "truncated": truncated}
