import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from backend import main
from backend.evidence import ROOT, compare_tests, demo
from backend.inventory import advisories, parse_manifest


class Service(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        change = patch.object(main, "DATA", Path(work.name))
        change.start()
        self.addCleanup(change.stop)
        self.client = TestClient(main.app)

    def post(self, url, **data):
        return self.client.post("/api/" + url, json=data)

    def test_lan_hosts(self):
        for host in ("192.168.137.1:8795", "10.1.2.3", "172.31.0.1", "169.254.1.2"):
            result = self.client.get("/api/scans", headers={"host": host})
            self.assertEqual(result.status_code, 200, host)
        for host in ("172.32.0.1", "8.8.8.8", "192.168.1.1.example.org", "localhost:bad"):
            result = self.client.get("/", headers={"host": host})
            self.assertEqual(result.status_code, 400, host)

    def test_unversioned(self):
        with patch("backend.main.advisories", return_value={"rows": [], "truncated": False}) as lookup:
            data = self.post(
                "scan",
                project="example",
                commit="v1",
                filename="requirements.txt",
                text="requests\nflask>=2",
                online=True,
            ).json()
            lookup.assert_not_called()
            self.assertEqual(data["report"]["gate"], "review")
            self.assertEqual(data["bom"]["components"][0]["purl"], "pkg:pypi/requests")
            self.post(
                "scan",
                project="example",
                commit="v2",
                filename="requirements.txt",
                text="requests\nflask==3.1.3",
                online=True,
            )
            self.assertEqual(len(lookup.call_args.args[0]["components"]), 1)

    def test_pyproject(self):
        result = self.post(
            "scan",
            project="generated", online=False,
            commit="dev",
            filename="pyproject.toml",
            text='[project]\ndependencies=["lib-x==2.1","lib-y>=1"]',
        )
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["manifestName"], "pyproject.toml")
        self.assertEqual(
            [c["purl"] for c in result.json()["bom"]["components"]],
            ["pkg:pypi/lib-x@2.1", "pkg:pypi/lib-y"],
        )

    def test_review(self):
        response = self.post("compare-commits", **demo())
        self.assertEqual(response.status_code, 200, response.text)
        sid = response.json()["id"]
        self.assertEqual(self.post("compare-commits", **demo()).json()["id"], sid)
        self.assertEqual(len(self.client.get("/api/scans").json()), 1)
        old = self.client.get("/api/scans/" + sid).json()
        self.assertEqual(old["report"]["gate"], "block")
        projected = self.post(
            "simulate",
            id=sid,
            changes=[{"name": "orbit-parser", "id": "DEMO-01", "action": "upgrade"}],
        ).json()
        self.assertEqual(projected["gate"], "review")
        self.assertEqual(self.client.get("/api/scans/" + sid).json(), old)

    def test_passport(self):
        bundle = self.client.get("/api/scans/demo/passport").json()
        self.assertTrue(self.post("verify", **bundle).json()["valid"])
        bundle["payload"]["report"]["gate"] = "pass"
        self.assertEqual(self.post("verify", **bundle).status_code, 422)

    def test_ai(self):
        with patch("backend.main.httpx.Client") as client:
            session = client.return_value.__enter__.return_value
            session.post.return_value.raise_for_status.return_value.json.return_value = {
                "response": "Fixture summary"
            }
            res = self.post(
                "summary",
                id="demo",
                name="orbit-parser",
                advisory="DEMO-01",
                question="Why?",
            )
            self.assertEqual(res.json()["text"], "Fixture summary")
            session.post.side_effect = httpx.ConnectError("offline")
            self.assertEqual(
                self.post(
                    "summary",
                    id="demo",
                    name="orbit-parser",
                    advisory="DEMO-01",
                    question="Why?",
                ).status_code,
                503,
            )

    def test_export(self):
        for key in ["vex", "sarif", "dependencies", "findings", "call-graph"]:
            self.assertTrue(self.client.get("/api/scans/demo/" + key).json())
        self.assertEqual(self.client.get("/api/scans/notreal").status_code, 404)

    def test_offline(self):
        response = self.post(
            "scan",
            project="one", online=False,
            commit="rev1",
            filename="uv.lock",
            text=(ROOT / "examples/uv.lock").read_text(),
        )
        self.assertEqual(response.json()["report"]["gate"], "review")
        self.assertEqual(len(response.json()["bom"]["components"]), 7)
        self.assertEqual(
            sum(len(d["dependsOn"]) for d in response.json()["bom"]["dependencies"]), 5
        )

    def test_cyclonedx(self):
        bom = demo()["bom"]
        self.assertEqual(parse_manifest("bom.json", json.dumps(bom))["bom"], bom)

    def test_bad_data(self):
        self.assertEqual(
            self.post("compare-commits", base={}, head={}).status_code, 422
        )
        self.assertEqual(
            self.post("scan", filename="uv.lock", text="broken").status_code, 422
        )
        self.assertEqual(
            self.post("remediate", before="bad", after="bad").status_code, 422
        )
        self.assertEqual(
            self.client.post(
                "/api/scan", headers={"origin": "https://example.org"}, json={}
            ).status_code,
            403,
        )

    def test_junit(self):
        a = '<testsuite><testcase name="ok"/><testcase name="gone"/></testsuite>'
        b = '<testsuite><testcase name="ok"><failure/></testcase></testsuite>'
        result = compare_tests(a, b)
        self.assertEqual(len(result["regressions"]), 1)
        self.assertEqual(len(result["missing"]), 1)

    def test_full_advisory_pages(self):
        def respond(req):
            self.assertEqual(req.url.path, "/v1/query")
            query = json.loads(req.content)
            self.assertEqual(query["version"], "1.2")
            package = query["package"]
            def record(index):
                return dict(id=f"TEST-{index}", affected=[dict(package=package, ranges=[
                    dict(type="ECOSYSTEM", events=[{"introduced": "0"}, {"fixed": "1.2.1"}])
                ])])
            if query.get("page_token") == "more":
                data = dict(vulns=[record(i) for i in range(49, 60)] +
                            [dict(id="TEST-old", withdrawn="2025-01-01")])
            else:
                data = dict(vulns=[record(i) for i in range(50)], next_page_token="more")
            return httpx.Response(200, json=data)

        with httpx.Client(transport=httpx.MockTransport(respond)) as session:
            result = advisories(parse_manifest("requirements.txt", "orbit==1.2")["bom"], session)
        self.assertEqual(result["recordCount"], 60)
        self.assertEqual(len(result["rows"]), 60)
        self.assertFalse(result["truncated"])
        self.assertTrue(all(r["upgrade"] == "1.2.1" and r["status"] == "unknown" for r in result["rows"]))

    def test_osv_cap_repeat_id(self):
        def respond(req):
            package = json.loads(req.content)["package"]
            return httpx.Response(200, json={"vulns": [
                {"id": "TEST-1", "affected": [{"package": package}]}
            ]})

        with httpx.Client(transport=httpx.MockTransport(respond)) as session:
            bom = parse_manifest("requirements.txt", "pkg==1.0.0\nother==2.0.0")["bom"]
            self.assertEqual(len(advisories(bom, session)["rows"]), 2)

    def test_osv_invalid_id(self):
        transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"vulns": [{"id": "../bad"}]}))
        with httpx.Client(transport=transport) as session:
            with self.assertRaisesRegex(ValueError, "Unexpected advisory ID"):
                advisories(parse_manifest("requirements.txt", "pkg==1")["bom"], session)
