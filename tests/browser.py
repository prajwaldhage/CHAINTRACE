from unittest.mock import patch
import json
import tempfile
import threading
import time
from pathlib import Path
from uuid import uuid4

import uvicorn
from playwright.sync_api import sync_playwright

from backend import main


def check(page, url):
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.set_default_timeout(9000)
    page.goto(url)

    def click(label):
        page.get_by_role("button", name=label, exact=True).click()

    def visible(text):
        page.get_by_text(text, exact=False).first.wait_for()

    visible("Start your first review")
    click("Import project")
    visible("Repository inventory")
    assert page.locator(".hero").count() == 0
    if page.get_by_role("button",name="Project folder",exact=True).count():
        page.evaluate("""() => {
          window.showDirectoryPicker=async()=>({name:"large-project",async *values(){
            yield {kind:"directory",name:"node_modules",values(){throw Error("visited ignored directory")}}
            for(let i=0;i<20000;i++) yield {kind:"file",name:"asset"+i+".js"}
            yield {kind:"file",name:"requirements.txt",getFile:async()=>new File(["sample==1.0"],"requirements.txt")}
          }})
        }""")
        click("Project folder")
        click("Cancel")
        click("Project folder")
        visible("20002 entries checked")
        click("Clear")
        print("Simulated 20,002 entries, skipped node_modules and verified cancellation")
        page.evaluate("""async () => {
          const root=await navigator.storage.getDirectory()
          const project=await root.getDirectoryHandle("workspace",{create:true})
          const sub=await project.getDirectoryHandle("service",{create:true})
          const file=await sub.getFileHandle("requirements.txt",{create:true})
          const writer=await file.createWritable()
          await writer.write("sample-package==1.2")
          await writer.close()
          window.showDirectoryPicker=async()=>project
        }""")
        click("Project folder")
        visible("workspace/service/requirements.txt")
        click("Clear")
    page.get_by_label("Project ZIP").set_input_files("ChainTrace-Workshop.zip")
    click("Compare bundled revisions")
    visible("Fictional studio workshop")
    visible("1 same-version risk change")
    visible("90.7")
    click("ChainMap")
    visible("9 declared links")
    page.wait_for_selector(".canvas canvas")
    page.get_by_role("button",name="Fit graph").click()
    page.screenshot(path="workshop-map.png",full_page=True)
    page.locator(".packageList button").filter(has_text="studio-store").click()
    visible("Shortest recorded path")
    assert "studio-cache" in page.locator(".depPath").inner_text()
    click("Repositories")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "shop"
        root.mkdir()
        (root / "package.json").write_text("{}")
        page.get_by_label("Alternate folder picker").wait_for(state="attached")
        folder = page.locator("input[webkitdirectory]")
        folder.set_input_files(root)
        visible("No supported Python manifest found")
        (root / "api").mkdir()
        (root / "api" / "requirements.txt").write_text("sample-lib==1.0")
        (root / "api" / "uv.lock").write_text(
            '[[package]]\nname="test-lib"\nversion="1.0"'
        )
        folder.set_input_files(root)
        page.get_by_label("Choose manifest").wait_for()
        assert page.get_by_label("Project", exact=True).input_value() == "shop"
        assert (
            page.get_by_label("Revision", exact=True).input_value().startswith("local-")
        )
        page.get_by_label("Choose manifest").select_option(value="1")
        visible("Ready to import")
        assert (
            page.locator(".selection [role=status]")
            .inner_text()
            .startswith("shop/api/requirements.txt")
        )
        click("Overview")
        click("Repositories")
        visible("Ready to import")
        visible("Inventory saved")
        click("Overview")
        page.reload()
        visible("No known vulnerabilities found")
        click("ChainMap")
        page.locator("summary").click()
        visible("pkg:pypi/sample-lib@1.0")
    click("Repositories")
    visible("SAVED INVENTORY")
    visible("requirements.txt")
    import zipfile

    with tempfile.TemporaryDirectory() as tmp:
        unsafe = Path(tmp) / "unsafe.zip"
        with zipfile.ZipFile(unsafe, "w") as z:
            z.writestr("shop/../outside.py", "pass")
            z.writestr("shop/requirements.txt", "sample==1")
        page.get_by_label("Project ZIP").set_input_files(unsafe)
        visible("Cannot read this ZIP")
        archive = Path(tmp) / "shop.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("shop/image.bin", bytes(6_000_000))
            z.writestr("shop/src/sub/module.py", "pass")
            z.writestr("shop/tests/check.py", "pass")
            z.writestr("shop/vendor/example.py", "pass")
            z.writestr("other/foreign.py", "pass")
            link = zipfile.ZipInfo("shop/symlink.py")
            link.create_system = 3
            link.external_attr = 0o120777 << 16
            z.writestr(link, "outside.py")
            z.writestr(
                "shop/requirements.txt",
                "flask\nrequests>=2",
                compress_type=zipfile.ZIP_DEFLATED,
            )
        with page.expect_response(lambda r: r.url.endswith("/api/scan")) as pending:
            page.get_by_label("Project ZIP").set_input_files(archive)
        snapshot = pending.value.json()["snapshot"]
        assert [f["path"] for f in snapshot["files"]] == ["src/sub/module.py"]
        assert snapshot["excluded"] == {"test": 1, "vendor": 1}
        assert snapshot["archiveHash"]
        visible("shop/requirements.txt")
        visible("OSV skipped")
        visible("2 packages imported")
        click("ReachEngine")
        visible("Recorded analysis")
        visible("No findings match this selection.")
        visible("Source ANALYZED")
        click("ChainMap")
        visible("2 inventory lines")
        page.wait_for_selector(".canvas canvas")
        page.get_by_role("button",name="Fit graph").click()
        page.screenshot(path="membership-map.png",full_page=True)
    # A new folder and package names every run ensure links come from the upload.
    with tempfile.TemporaryDirectory() as tmp:
        slug = uuid4().hex[:7]
        root = Path(tmp) / ("project-" + slug)
        root.mkdir()
        first, mid, last = [f"{prefix}-{slug}" for prefix in ["store", "cart", "price"]]
        manifest = ""
        for name, child in [(first, mid), (mid, last), (last, None)]:
            manifest += f'[[package]]\nname="{name}"\nversion="1.0"\n'
            if child:
                manifest += f'dependencies=[{{name="{child}"}}]\n'
        (root / "uv.lock").write_text(manifest)
        (root / "src/sub").mkdir(parents=True)
        (root / "src/sub/module.py").write_text("pass")
        click("Repositories")
        with page.expect_response(lambda r: r.url.endswith("/api/scan")) as pending:
            page.get_by_label("Alternate folder picker").set_input_files(root)
        assert pending.value.json()["snapshot"]["sourceDigest"] == snapshot["sourceDigest"]
        visible("3 packages imported")
        page.screenshot(path="import-check.png", full_page=True)
        click("ChainMap")
        page.locator(".packageList button").filter(has_text=last).click()
        expected = f"{first} → {mid} → {last}"
        assert page.locator(".depPath p").inner_text() == expected
        page.locator(".neighbors button").filter(has_text=mid).click()
        assert first in page.locator(".neighbors").first.inner_text()
        click("Focus on neighbors")
        page.get_by_label("Filter packages").select_option("unversioned")
        visible("No packages match")
        click("Reset map")
        visible("3 of 3 packages")
    click("Load fictional demo")
    visible("1 same-version risk change")
    assert page.locator(".stats button").evaluate_all(
        "(bs)=>bs.every((b,i)=>!i||b.getBoundingClientRect().left>=bs[i-1].getBoundingClientRect().right)"
    )
    page.screenshot(path="overview.png", full_page=True)
    click("ChainMap")
    page.wait_for_selector(".canvas canvas")
    click("Zoom in")
    click("Fit graph")
    page.get_by_label("Search packages").fill("atlas-kit")
    visible("Showing 1 of 1")
    page.locator(".packageList button").first.click()
    visible("Shortest recorded path")
    click("Show path")
    visible("3 of 3 packages")
    page.locator(".neighbors button").first.click()
    visible("orbit-parser has 1 recorded parent")
    click("Show full map")
    page.get_by_label("Graph layout").select_option("circle")
    with page.expect_download() as graph:
        click("Download graph")
    assert graph.value.path().read_bytes().startswith(b"\x89PNG")
    click("Reset map")
    page.locator(".packageList button").filter(has_text="ember-view").click()
    visible("2 direct dependencies")
    page.screenshot(path="chainmap-check.png", full_page=True)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.body.scrollWidth<=innerWidth")
    page.set_viewport_size({"width": 1440, "height": 900})
    click("Risk Court")
    page.get_by_label("Filter").select_option("unknown")
    assert page.locator(".queue button.row").count() == 1
    page.get_by_label("Filter").select_option("exposed")
    page.locator("nav").get_by_text("Evidence paths").click()
    click("Base")
    visible("pending")
    click("Head")
    visible("return orbit.parse")
    click("Digital Twin")
    click("Simulate")
    visible("Projected gate")
    visible("Selected verdict fixed")
    click("FixGuide")
    visible("Candidate 1.0.2")
    visible("pkg:pypi/demo-store@0.1.0")
    page.get_by_label("Confirmed package").check()
    visible("1 of 4 reviewed")
    with page.expect_download() as guide:
        click("Download guide")
    content = guide.value.path().read_text(encoding="utf-8")
    assert (
        "orbit.parse" in content and "[x] Confirmed" in content and "DEMO-01" in content
    )
    page.get_by_label("Finding", exact=True).select_option(index=1)
    visible("0 of 4 reviewed")
    page.reload()
    click("Load fictional demo")
    click("Open guide")
    visible("1 of 4 reviewed")
    click("Reset checklist")
    click("View reported path")
    visible("return orbit.parse")
    click("Overview")
    assert page.locator(".hero .tag").inner_text().lower() == "block"
    click("Open guide")
    page.get_by_label("Coverage JSON").set_input_files(
        {
            "name": "coverage.json",
            "mimeType": "application/json",
            "buffer": b'{"files":{"main.py":{"executed_lines":[1,4]}}}',
        }
    )
    visible("2 lines executed")
    for label, body in [("Before XML", ""), ("After XML", "<failure/>")]:
        page.get_by_label(label).set_input_files(
            {
                "name": "result.xml",
                "mimeType": "application/xml",
                "buffer": f'<testsuite><testcase name="ok">{body}</testcase></testsuite>'.encode(),
            }
        )
    click("Compare tests")
    visible('"failures": 1')
    click("Copilot")
    page.get_by_label("Question").fill("recommend upgrade")
    visible("Candidate 1.0.2")
    click("Send")
    response = page.locator(".response")
    assert "Candidate 1.0.2" in response.last.inner_text()
    assert "pip install" not in response.last.inner_text()
    page.get_by_label("Question").fill("What is the verdict for ember-view?")
    page.get_by_label("Question").press("Enter")
    assert "ember-view" in response.last.inner_text()
    page.get_by_label("Question").fill("and its CVSS?")
    click("Send")
    assert "ember-view" in response.last.inner_text() and "CVSS 8.8" in response.last.inner_text()
    assert response.count() == 3
    for question in ("what is meant by unknown finds", "Unknown ka matlab kya hai?"):
        page.get_by_label("Question").fill(question)
        click("Send")
        assert "Unknown means" in response.last.inner_text()
        assert "Showing 12" not in response.last.inner_text()
    page.get_by_label("Question").fill("List unknown findings")
    click("Send")
    assert "Verdict counts" in response.last.inner_text()
    click("Clear chat")
    assert response.count() == 0
    click("MergeGuard")
    visible("Exposed findings")
    click("Evidence vault")
    for name in ["Signed passport", "SARIF", "Draft OpenVEX", "CycloneDX", "Findings"]:
        with page.expect_download() as download:
            click(name)
        path = download.value.path()
        assert json.loads(path.read_text())
        if name == "Signed passport":
            page.get_by_label("Verify passport").set_input_files(path)
            visible("Signature verified")
    click("Repositories")
    page.get_by_label("Base JSON").set_input_files("base.json")
    page.get_by_label("Head JSON").set_input_files("head.json")
    click("Compare revisions")
    visible("Imported evidence")
    click("FixGuide")
    manager = page.get_by_label("Package manager")
    commands = page.locator(".terminalGuide")
    manager.select_option("pip")
    assert 'pip install --dry-run --upgrade "orbit-parser==1.0.2"' in commands.inner_text()
    manager.select_option("uv")
    assert 'uv lock --upgrade-package "orbit-parser==1.0.2"' in commands.inner_text()
    manager.select_option("poetry")
    assert "poetry update orbit-parser --dry-run" in commands.inner_text()
    with page.expect_download() as guide:
        click("Download guide")
    assert "poetry update orbit-parser" in guide.value.path().read_text(encoding="utf-8")
    click("New review")
    page.get_by_label("Project", exact=True).fill("Sample")
    page.get_by_label("Revision", exact=True).fill("build-10")
    page.get_by_label("Or uv.lock").set_input_files("examples/uv.lock")
    visible("Inventory saved")
    click("Copilot")
    assert page.locator(".response").count() == 0
    click("List dependencies")
    assert "inventory packages" in page.locator(".response").inner_text()
    click("Repositories")
    page.get_by_label("Revision", exact=True).fill("build-11")
    # Hold the request so the pending state can be tested without timing races.
    page.evaluate("""() => {
      const original = window.fetch.bind(window);
      window.scanCalls = 0;
      const gate = new Promise(resolve => window.finishScan = resolve);
      window.fetch = async (...args) => {
        if (String(args[0]).endsWith("/api/scan")) {
          window.scanCalls++;
          await gate;
        }
        return original(...args);
      };
    }""")
    apply = page.get_by_role("button", name="Apply revision settings", exact=True)
    apply.evaluate("button => { button.click(); button.click(); }")
    page.wait_for_url("**/#Overview")
    progress = page.locator(".revisionProgress")
    visible("OSV scan in progress")
    assert progress.locator("svg").is_visible()
    assert "build-11" in progress.inner_text()
    assert not page.locator(".stats").count()
    click("Repositories")
    assert apply.is_disabled()
    click("Overview")
    assert page.evaluate("window.scanCalls") == 1
    page.evaluate("window.finishScan()")
    progress.wait_for(state="detached")
    visible("Inventory saved")
    assert page.locator("header code").inner_text() == "build-11"
    click("WatchTower")
    visible("Sample · build-10")
    page.locator("button.history").filter(has_text="storefront").first.click()
    visible("Imported evidence")
    page.set_viewport_size({"width": 390, "height": 844})
    page.screenshot(path="mobile.png", full_page=True)
    assert page.evaluate("document.body.scrollWidth <= innerWidth")
    click("Menu")
    click("Risk Court")
    assert not errors, errors


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main.DATA = Path(tmp)
        server = uvicorn.Server(
            uvicorn.Config(main.app, host="127.0.0.1", port=0, log_level="error")
        )
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.1)
        assert server.started
        port = server.servers[0].sockets[0].getsockname()[1]
        try:
            with patch.object(main, "advisories", return_value={"rows": [], "truncated": False}), sync_playwright() as p:
                browser = p.chromium.launch(channel="msedge", headless=True)
                check(
                    browser.new_page(viewport={"width": 1440, "height": 900}),
                    f"http://127.0.0.1:{port}/",
                )
                browser.close()
                print("All views passed")
        finally:
            server.should_exit = True
            thread.join(5)
