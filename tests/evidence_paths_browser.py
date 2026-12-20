"""Run with python -m tests.evidence_paths_browser after building frontend/out."""
from pathlib import Path
from urllib.parse import unquote, urlsplit

from playwright.sync_api import expect, sync_playwright


def check(page):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(6000)
    output = Path(__file__).resolve().parents[1] / "frontend" / "out"

    def finding(name, version, path, status="reachable"):
        return dict(name=name, version=version, id="test-id", status=status,
                    path=path, source="OSV",
                    reachability="static_path" if status == "reachable" else "inconclusive")

    head = [
        finding("sample-lib", "2", ["start", "new", "end"]),
        finding("other", "3", ["Package match", "Summary"], "unknown"),
        finding("multiple", "3", ["first", "last"]),
        finding("gap", "1", ["start", "", "end"]),
    ]
    base = [
        finding("SAMPLE_lib", "1", ["start", "old", "end"]),
        finding("removed", "2", ["old", "end"]),
        finding("multiple", "1", ["a", "b"]),
        finding("multiple", "2", ["c", "d"]),
    ]
    parent, target = "pkg:pypi/parent@1", "pkg:pypi/sample-lib@2"
    data = dict(id="current", source="OSV", head=dict(findings=head),
                base=dict(findings=base), projectDependencies=[parent],
                report=dict(project="test", head="new", base="old", rows=head),
                bom=dict(components=[dict(name="parent", version="1", purl=parent),
                                     dict(name="sample-lib", version="2", purl=target)],
                         dependencies=[dict(ref=parent, dependsOn=[target])]))
    responses = {
        "/api/revisions": [dict(id="current", project="test", revisionId=2),
                           dict(id="earlier", project="test", revisionId=1, commit="older")],
        "/api/live": dict(jobs=[]),
        "/api/scans/current": data,
        "/api/scans/earlier": dict(data, id="earlier", report=dict(data["report"], head="older")),
    }

    def serve(route):
        path = unquote(urlsplit(route.request.url).path)
        assert route.request.method == "GET"
        if path.startswith("/api/"):
            return route.fulfill(json=responses[path])
        file = (output / (path.lstrip("/") or "index.html")).resolve()
        if file.is_relative_to(output) and file.is_file():
            return route.fulfill(path=file)
        route.fulfill(status=404)

    page.route("**/*", serve)
    page.goto("http://localhost/#Evidence%20paths")

    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    picker = page.get_by_label("Finding", exact=True)
    steps = page.locator(".epStep code")
    expect(picker.locator("option")).to_have_count(7)
    expect(steps).to_have_text(["start", "new", "end"])
    click("Base")
    expect(steps).to_have_text(["start", "old", "end"])
    click("Compare")
    expect(page.get_by_text("First difference at step 2.")).to_be_visible()
    expect(page.locator(".epStep[data-difference=true] code")).to_have_text(["old", "new"])
    expect(page.locator(".epLegend")).to_contain_text("6 nodes / 4 links")
    expect(page.locator(".epCanvas canvas").first).to_be_visible()
    click("Package links")
    expect(steps).to_have_text(["SAMPLE_lib@1", "test-id", "test", "parent@1",
                                "sample-lib@2", "test-id"])
    click("Head")
    click("Zoom in")
    page.locator(".epStep").nth(1).click()
    expect(page.locator(".epFocus")).to_contain_text("Incoming")
    click("Fit graph")
    expect(page.locator(".epFocus")).to_have_count(0)
    click("Switch layout")
    with page.expect_download() as result:
        click("Download graph")
    assert result.value.path().read_bytes().startswith(b"\x89PNG")
    picker.select_option("1")
    expect(steps).to_have_text(["other@3", "test-id"])
    expect(page.locator(".epDetails")).to_contain_text("Package match")
    picker.select_option("2")
    click("Base")
    expect(page.locator(".epGraph")).to_have_count(0)
    picker.select_option("3")
    expect(steps).to_have_text(["gap@1", "test-id"])
    picker.select_option("4")
    expect(steps).to_have_text(["old", "end"])
    click("Head")
    expect(page.locator(".epGraph")).to_have_count(0)
    picker.select_option("0")
    page.get_by_label("Base revision").select_option("earlier")
    expect(page.get_by_text("Same recorded sequence.")).to_be_visible()
    page.set_viewport_size(dict(width=390, height=844))
    expect(page.locator(".epCanvas canvas").first).to_be_visible()
    assert page.evaluate("document.body.scrollWidth <= innerWidth")
    assert not errors, errors


if __name__ == "__main__":
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="msedge", headless=True)
        try:
            check(browser.new_page(viewport=dict(width=1440, height=960)))
            print("Evidence revision matching, graph controls, comparisons and mobile passed")
        finally:
            browser.close()
