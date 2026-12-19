"""Run with python -m tests.chainmap_browser after building the frontend."""
import json
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

import uvicorn
from playwright.sync_api import sync_playwright

from backend import main


def inspect_graph(page, url, saved):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(6000)
    # Observe actual canvas labels, geometry and alpha without changing rendering.
    page.add_init_script("""
        const ctx = CanvasRenderingContext2D.prototype;
        const text = ctx.fillText, arc = ctx.arc;
        window.points = {};
        ctx.arc = function(x,y,r,...args) {
          if(this.canvas.closest('.cm')) {
            if(!window.circles) window.circles = {};
            window.circles[x] = {x,y,r};
          }
          return arc.call(this,x,y,r,...args);
        };
        ctx.fillText = function(name,x,y,...args) {
          if(this.canvas.closest('.cm'))
            window.points[name] = {...window.circles[x],alpha:this.globalAlpha};
          return text.call(this,name,x,y,...args);
        };
    """)

    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    def point(name):
        return page.evaluate("name=>window.points[name]", name)

    def open_graph():
        page.goto(url + "/#ChainMap")
        page.locator(".cm canvas").wait_for()
        page.wait_for_timeout(1500)

    if saved:
        with main.db() as db:
            main.database.store(db, saved)
        open_graph()
        assert page.locator(".cmIndex button").count() == 6
        assert "21" in page.locator(".cmNumbers").inner_text()
        assert "0 declared links" in page.locator(".cmCaption").inner_text()
        assert "6 inventory lines" in page.locator(".cmFooter").inner_text()
        for component in saved["bom"]["components"]:
            assert component["version"] in page.locator(".cmIndex").inner_text()
        page.locator(".cm").screenshot(path=str(main.DATA / "six.png"))
        box = page.locator(".cm canvas").bounding_box()
        p = point("flask")
        x, y = box["x"] + p["x"], box["y"] + p["y"]
        page.mouse.move(x,y)
        page.wait_for_timeout(350)
        assert "flask 2.2.5" in page.locator(".cmTip").inner_text()
        assert point("requests")["alpha"] < .21 and point("flask")["alpha"] == 1
        page.mouse.click(x,y)
        page.mouse.move(0,0)
        page.wait_for_timeout(300)
        assert point("requests")["alpha"] < .21
        assert "CVE-2026-27205" in page.locator(".cmSide").inner_text()
        page.keyboard.press("Escape")
        page.wait_for_timeout(350)
        assert point("requests")["alpha"] == 1
        page.mouse.move(x,y)
        page.mouse.down()
        page.mouse.move(x+45,y+25,steps=10)
        page.wait_for_timeout(100)
        assert point("flask")["x"] > p["x"] + 30
        page.mouse.up()
        page.wait_for_timeout(1100)
        start = point("requests")["x"]
        page.mouse.move(box["x"]+24,box["y"]+90)
        page.mouse.down()
        page.mouse.move(box["x"]+90,box["y"]+90,steps=5)
        page.mouse.up()
        page.wait_for_timeout(150)
        assert point("requests")["x"] > start + 50
        click("Fit graph")
        page.wait_for_timeout(500)
        old = point("flask")["r"]
        click("Zoom in")
        page.wait_for_timeout(500)
        assert point("flask")["r"] > old
        page.get_by_label("Search packages").fill("CVE-2026-27205")
        assert page.locator(".packageList button").count() == 1
        page.locator(".packageList button").first.click()
        click("Pin package")
        for value in ["tree","circle","risk","force"]:
            page.get_by_label("Graph layout").select_option(value)
            page.wait_for_timeout(750)
            assert page.locator(".cmSide h2").inner_text()=="flask"
        click("Unpin package")
        click("Light theme")
        assert page.locator(".cm").get_attribute("data-theme")=="light"
        click("Dark theme")
        click("Pause physics")
        click("Resume physics")
        click("Fullscreen")
        page.wait_for_function("!!document.fullscreenElement")
        with page.expect_download() as download:
            click("Download graph")
        assert download.value.path().read_bytes().startswith(bytes.fromhex("89504e47"))
        click("Exit fullscreen")
        click("Open FixGuide")
        page.wait_for_url("**/#FixGuide")
        print("Six packages, 21 findings, hover, focus, drag, pan, zoom, search, layouts, pin, themes, fullscreen, PNG and navigation passed")
    else:
        print("Skipped local chaintrace-test scan: missing six-package revision")

    # Explicit CycloneDX root, shared child, a back edge and two package versions.
    bom = dict(bomFormat="CycloneDX", metadata={"component":{"bom-ref":"project"}},
               components=[{"bom-ref":key, "name":key.split("@")[0], "version":ver,
                            "purl":"pkg:pypi/"+key.split("@")[0]+"@"+ver}
                           for key,ver in [("alpha","1"),("beta","2"),("shared","3"),("leaf","1"),("leaf@2","2")]],
               dependencies=[{"ref":k,"dependsOn":v} for k,v in
                             {"project":["alpha","beta"],"alpha":["shared"],"beta":["shared"],
                              "shared":["leaf"],"leaf":["shared"]}.items()])
    main.scan(dict(filename="bom.json", project="Fixture", commit="1", text=json.dumps(bom), online=False))
    page.goto("about:blank")
    open_graph()
    page.get_by_label("Filter packages").select_option("Direct")
    assert page.locator(".packageList button").count()==2
    page.get_by_label("Filter packages").select_option("Transitive")
    assert page.locator(".packageList button").count()==2
    page.locator(".packageList button").filter(has_text="leaf").first.click()
    assert page.locator(".depPath p").inner_text()=="Fixture → alpha → shared → leaf"
    click("Show path")
    page.locator(".neighbors button").first.click()
    assert "3 recorded parents" in page.locator(".cmSide").inner_text()
    assert not errors, errors
    print("Direct, transitive, version identity, shortest path, multiple parents and cycle passed")


if __name__ == "__main__":
    saved = next((main.load(r["id"]) for r in main.history()
                  if r["project"]=="chaintrace-test" and r["total"]==21 and r["componentCount"]==6), None)
    with tempfile.TemporaryDirectory() as tmp, patch.object(main,"DATA",Path(tmp)):
        server = uvicorn.Server(uvicorn.Config(main.app,host="127.0.0.1",port=0,lifespan="off",log_level="error"))
        worker = threading.Thread(target=server.run, daemon=True)
        worker.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.1)
            port = server.servers[0].sockets[0].getsockname()[1]
            with sync_playwright() as pw:
                browser = pw.chromium.launch(channel="msedge",headless=True)
                inspect_graph(browser.new_page(viewport={"width":1440,"height":950}),f"http://127.0.0.1:{port}",saved)
                browser.close()
        finally:
            server.should_exit = True
            worker.join(5)
