import json

from .intelligence import priority

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version


def inventory(text):
    components = []
    for line in text.splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        req = Requirement(line)
        specs = list(req.specifier)
        if req.marker or len(specs) != 1 or specs[0].operator != "==":
            raise ValueError("Use exact pins without environment markers")
        version = str(Version(specs[0].version))
        name = canonicalize_name(req.name)
        components.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:pypi/{name}@{version}",
            }
        )
    if not components:
        raise ValueError("Empty inventory")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }


def review(base, head):
    def index(snapshot):
        if not all(
            isinstance(snapshot[k], str) and snapshot[k].strip()
            for k in ("project", "commit")
        ):
            raise ValueError("Missing revision")
        rows = {}
        for f in snapshot["findings"]:
            name = canonicalize_name(f["name"], validate=True)
            Version(f["version"])
            key = name, f["id"], f["version"]
            if key in rows or not isinstance(key[1], str) or not key[1]:
                raise ValueError("Duplicate or invalid advisory")
            if f["status"] not in (
                "exposed",
                "reachable",
                "unknown",
                "dormant",
                "fixed",
            ):
                raise ValueError("Invalid verdict")
            if not isinstance(f["path"], list) or not all(
                isinstance(x, str) for x in f["path"]
            ):
                raise ValueError("Invalid evidence")
            if not any(x.strip() for x in f["path"]):
                f["status"] = "unknown"
            for field, maximum in [("cvss", 10), ("epss", 1)]:
                if f.get(field) is not None and not 0 <= f[field] <= maximum:
                    raise ValueError("Invalid severity or probability")
            if f.get("kev") is not None and type(f["kev"]) is not bool:
                raise ValueError("Invalid KEV")
            if f.get("upgrade") and Version(f["upgrade"]) <= Version(f["version"]):
                raise ValueError("Upgrade must increase version")
            rows[key] = f
        return rows

    old, new = index(base), index(head)
    if base["project"] != head["project"]:
        raise ValueError("Projects differ")
    results = []
    for key, f in new.items():
        prev = old.get(key, {})
        status = f["status"]
        prior = prev.get("status", "absent")
        awake = (
            prior == "dormant"
            and status in ("exposed", "reachable")
            and prev["version"] == f["version"]
        )
        score = None
        if status == "fixed":
            score = 0
        elif status != "unknown" and all(
            f.get(k) is not None for k in ("cvss", "epss", "kev")
        ):
            score = round(
                35 * (status != "dormant")
                + 25 * (status == "exposed")
                + 1.5 * f["cvss"]
                + 15 * f["epss"]
                + 10 * f["kev"],
                1,
            )
        results.append(
            dict(
                **{
                    k: f.get(k)
                    for k in (
                        "name",
                        "version",
                        "id",
                        "status",
                        "path",
                        "symbol",
                        "rationale",
                        "dimensions",
                        "reasonCode",
                        "analysisStatus",
                        "reachability",
                        "dataFlow",
                        "analyzedAt",
                        "upgrade",
                        "aliases",
                        "severity",
                        "source",
                        "ranges",
                        "vector",
                        "cvss",
                        "intelligence",
                        "epss",
                        "kev",
                    )
                },
                previous=prior,
                awake=awake,
                score=score,
                priority=priority(f) if f.get("source") == "OSV" else None,
            )
        )
    ranks = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNASSESSED": 0}
    results.sort(key=lambda f: (f["awake"], ranks[f["priority"]["level"]] if f["priority"] else 0,
                                f["score"] or 0), reverse=True)
    missing = sorted(old.keys() - new.keys())
    gate = (
        "block"
        if any(f["status"] == "exposed" or f["awake"] for f in results)
        else (
            "review"
            if missing
            or not results
            or any(
                f["status"] in ("unknown", "reachable") or f["score"] is None
                or f.get("analysisStatus") == "reviewed"
                for f in results
            )
            else "pass"
        )
    )
    return {
        "project": head["project"],
        "base": base["commit"],
        "head": head["commit"],
        "rows": results,
        "missing": missing,
        "gate": gate,
    }


if __name__ == "__main__":
    import sys
    from pathlib import Path

    report = review(*(json.loads(Path(p).read_text("utf-8-sig")) for p in sys.argv[1:]))
    print(json.dumps(report, indent=2))
    sys.exit({"pass": 0, "review": 2, "block": 1}[report["gate"]])
