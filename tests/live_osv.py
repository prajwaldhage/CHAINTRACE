"""Opt-in check: python -m tests.live_osv sends only the fixture pins to OSV."""
from backend.inventory import advisories, parse_manifest

CHECKS = {
    "flask==2.2.5": "CVE-2026-27205",
    "jinja2==3.1.2": "CVE-2024-56326",
    "requests==2.31.0": "CVE-2024-35195",
    "pyyaml==5.3.1": "CVE-2020-14343",
    "urllib3==1.26.5": "CVE-2023-43804",
    "idna==3.7": "CVE-2026-45409",
}


def verify():
    bom = parse_manifest("requirements.txt", "\n".join(CHECKS))["bom"]
    result = advisories(bom)
    assert not result["truncated"], "Incomplete advisory details"
    for pin, expected in CHECKS.items():
        name, version = pin.split("==")
        rows = [r for r in result["rows"] if (r["name"], r["version"]) == (name, version)]
        seen = set()
        for row in rows:
            ids = {row["id"], *row["aliases"]}
            assert not seen.intersection(ids), pin
            seen.update(ids)
            assert row["status"] == "unknown"
        assert expected in seen, pin
        print(pin, len(rows), expected)


if __name__ == "__main__":
    verify()
