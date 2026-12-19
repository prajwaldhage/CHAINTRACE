"""Read declared dependencies without installing anything or running project code."""

import json
import re
import tomllib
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


def advisories(bom, client=None):
    """Match published advisories only. No application exposure is inferred."""
    rows = []
    truncated = False
    if len(bom["components"]) > 60:
        raise ValueError("Online review supports up to 60 packages per manifest")
    if client is None:
        with httpx.Client(timeout=10, trust_env=False) as session:
            result, t = advisories(bom, session)
            return {"rows": result, "truncated": t}
    cache = {}
    for c in bom["components"]:
        queries = [
            {"package": {"name": c["name"], "ecosystem": "PyPI"}, "version": c["version"]}
        ]
        data = (
            client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            .raise_for_status()
            .json()
        )
        if not data.get("results"):
            continue
        result = data["results"][0]
        if result.get("next_page_token") or result.get("error"):
            raise ValueError("Incomplete response from OSV")
        for entry in result.get("vulns", []):
            aid = entry["id"]
            # Validate the advisory ID format
            if not re.fullmatch("[A-Za-z0-9._-]+", aid):
                raise ValueError("Unexpected advisory ID from OSV")
            # Fetch details only if not cached and under the cap
            if aid not in cache:
                if len(cache) >= 50:
                    # Beyond the cap: emit row with status unknown, no details
                    truncated = True
                    rows.append(
                        {
                            "id": aid,
                            "name": c["name"],
                            "version": c["version"],
                            "status": "unknown",
                            "path": ["OSV package match", aid],
                            "upgrade": None,
                        }
                    )
                    continue
                cache[aid] = (
                    client.get("https://api.osv.dev/v1/vulns/" + aid)
                    .raise_for_status()
                    .json()
                )
            record = cache[aid]
            if record.get("withdrawn"):
                continue
            fixes = []
            for affected in record.get("affected", []):
                pkg = affected.get("package", {})
                if (
                    pkg.get("ecosystem") != "PyPI"
                    or canonicalize_name(pkg["name"]) != c["name"]
                ):
                    continue
                for span in affected.get("ranges", []):
                    if span["type"] != "ECOSYSTEM":
                        continue
                    active = False
                    for ev in span["events"]:
                        if "introduced" in ev:
                            active = Version(ev["introduced"]) <= Version(c["version"])
                        elif "fixed" in ev:
                            if active and Version(ev["fixed"]) > Version(c["version"]):
                                fixes.append(Version(ev["fixed"]))
                            active = False
                        else:
                            active = False
            rows.append(
                {
                    "id": aid,
                    "name": c["name"],
                    "version": c["version"],
                    "status": "unknown",
                    "path": ["OSV package match", record.get("summary") or aid],
                    "upgrade": str(min(fixes)) if fixes else None,
                }
            )
    return {"rows": rows, "truncated": truncated}
