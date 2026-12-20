"""Build a portable, entirely data-only acceptance test for ChainTrace."""

import json
import tomllib
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
links = {
    "studio-shop": ["studio-orders", "studio-views"],
    "studio-orders": ["studio-reader", "studio-cache"],
    "studio-views": ["studio-cache", "studio-layout"],
    "studio-reader": ["studio-codec"],
    "studio-cache": ["studio-store"],
    "studio-layout": ["studio-codec"],
    "studio-codec": [],
    "studio-store": [],
}
versions = {name: f"1.{i}.0" for i, name in enumerate(links)}
readme = """# ChainTrace workshop

These are fictional snapshots and sample metadata. No software installation is needed.

1. Repositories > Project ZIP > ChainTrace-Workshop.zip. Select uv.lock.
2. Choose Compare bundled revisions. This reads the supplied base and head reports. Build inventory alone only imports the manifest.
3. Overview should show one same-version awakening and a blocked gate. Risk Court should contain six findings. The studio-reader score is 90.7.
4. ChainMap should show eight packages and nine solid arrows. Select studio-store, then Show path. The route is studio-shop -> studio-orders -> studio-cache -> studio-store, or an equally short route through studio-views. Required by for studio-cache includes both parents.
5. Select studio-reader in Risk Court. Switch Base and Head in Evidence paths to see the fictional change. Compare the projected upgrade in Digital Twin with the unchanged saved gate in MergeGuard. The remaining reachable and unknown evidence still requires review.
6. Download the FixGuide. Extract this archive and import before.xml, after.xml and coverage.json in FixGuide. Expect one new failure and three recorded lines. Mark and reset the checklist.
7. Ask Copilot about the score. Download a signed passport in Evidence vault and verify it in the same workspace. Try SARIF, draft OpenVEX and CycloneDX. Confirm the saved review in WatchTower.
8. Optional live OSV lookup is separate. Choose the ZIP again, select public-example/requirements.txt, opt into OSV and click Build inventory. The project sends the public example package name and version to OSV. Do not install the package. Live results may change. Matches are unknown for application exposure. Dashed lines mean inventory membership.

This fixture does not demonstrate GitHub Actions, Docker deployment, a live language model or source-code vulnerability discovery.
"""


def build():
    lock = "version = 1\n"
    for name, deps in links.items():
        entries = ", ".join('{name = "' + dep + '"}' for dep in deps)
        lock += f'[[package]]\nname = "{name}"\nversion = "{versions[name]}"\ndependencies = [{entries}]\n'
    assert sum(len(p["dependencies"]) for p in tomllib.loads(lock)["package"]) == 9
    paths = [
        ["Order form", "Order preview", "studio-reader"],
        ["Receipt view", "studio-views"],
        ["Incomplete runtime record"],
        ["No recorded use in this configuration"],
        ["Feature disabled in this fixture"],
        ["Fictional revision report marks this resolved"],
    ]
    names = [
        "studio-reader",
        "studio-views",
        "studio-cache",
        "studio-layout",
        "studio-codec",
        "studio-store",
    ]

    def snapshot(head):
        rows = []
        for i, (name, status) in enumerate(
            zip(
                names,
                ["exposed", "reachable", "unknown", "dormant", "dormant", "fixed"],
                strict=True,
            )
        ):
            previous = i == 0 and not head
            rows.append(
                {
                    "name": name,
                    "version": versions[name],
                    "id": f"DEMO-{i + 1:02}",
                    "status": "dormant" if previous else status,
                    "path": ["Order preview disabled"] if previous else paths[i],
                    "cvss": round(9.8 - i, 1),
                    "epss": 0.4,
                    "kev": i == 0,
                    **(
                        {"upgrade": versions[name][:-1] + "2"}
                        if status != "fixed"
                        else {}
                    ),
                }
            )
        return json.dumps(
            {
                "project": "Fictional studio workshop",
                "commit": "preview-on" if head else "preview-off",
                "findings": rows,
            },
            indent=2,
        )

    files = {
        "uv.lock": lock,
        "base.json": snapshot(False),
        "head.json": snapshot(True),
        "README.md": readme,
        "public-example/requirements.txt": "requests==2.31.0\n",
        "coverage.json": json.dumps(
            {
                "files": {
                    "preview.py": {"executed_lines": [1, 3, 4], "missing_lines": [2]}
                }
            }
        ),
    }
    for filename in ("before.xml", "after.xml"):
        files[filename] = (ROOT / "examples" / filename).read_text(encoding="utf8")
        ElementTree.fromstring(files[filename])
    path = ROOT / "ChainTrace-Workshop.zip"
    with ZipFile(path, "w", ZIP_DEFLATED) as z:
        for name, body in files.items():
            z.writestr("workshop/" + name, body)
    with ZipFile(path) as z:
        assert z.testzip() is None
    return path


if __name__ == "__main__":
    print(build())
