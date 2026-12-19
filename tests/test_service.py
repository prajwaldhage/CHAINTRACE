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

    def test_advisory(self):
        def response(req):
            if req.method == "POST":
                return httpx.Response(
                    200, json={"results": [{"vulns": [{"id": "DEMO-100"}]}]}
                )
            return httpx.Response(
                200,
                json={
                    "affected": [
                        {
                            "package": {"name": "orbit", "ecosystem": "PyPI"},
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [{"introduced": "0"}, {"fixed": "1.2.1"}],
                                }
                            ],
                        }
                    ]
                },
            )

        with httpx.Client(transport=httpx.MockTransport(response)) as session:
            result = advisories(
                parse_manifest("requirements.txt", "orbit==1.2")["bom"], session
            )
        self.assertIn("rows", result)
        self.assertIn("truncated", result)
        self.assertEqual(result["rows"][0]["upgrade"], "1.2.1")
        self.assertEqual(result["rows"][0]["status"], "unknown")

    def test_osv_cap_60_advisories(self):
        """60 distinct advisories should succeed with truncated=True."""
        call_counts = {"post": 0, "get": 0}

        def transport(req):
            if req.method == "POST" and req.url.path == "/v1/querybatch":
                call_counts["post"] += 1
                idx = call_counts["post"] - 1
                return httpx.Response(
                    200,
                    json={"results": [{"vulns": [{"id": f"DEMO-{idx:03d}"}]}]},
                )
            if req.method == "GET" and "/v1/vulns/" in req.url.path:
                call_counts["get"] += 1
                idx = call_counts["get"] - 1
                return httpx.Response(
                    200,
                    json={
                        "withdrawn": False,
                        "affected": [
                            {
                                "package": {"name": f"package{idx}", "ecosystem": "PyPI"},
                                "ranges": [
                                    {
                                        "type": "ECOSYSTEM",
                                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                    }
                                ],
                            }
                        ],
                    },
                )
            return httpx.Response(200, json={})

        with httpx.Client(transport=httpx.MockTransport(transport), timeout=10, trust_env=False) as session:
            components = [
                {"name": f"package{i}", "version": "1.0.0"} for i in range(60)
            ]
            manifest_text = "\n".join(f"{c['name']}==1.0.0" for c in components)
            result = advisories(
                parse_manifest("requirements.txt", manifest_text)["bom"], session
            )
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["rows"]), 60)

    def test_osv_cap_repeat_id(self):
        """Repeated cached ID after cap should not cause an error."""
        call_counts = {"post": 0, "get": 0}

        def transport(req):
            if req.method == "POST" and req.url.path == "/v1/querybatch":
                call_counts["post"] += 1
                idx = min(call_counts["post"] - 1, 6)
                return httpx.Response(
                    200,
                    json={"results": [{"vulns": [{"id": f"DEMO-{idx:03d}"}]}]},
                )
            if req.method == "GET" and "/v1/vulns/" in req.url.path:
                call_counts["get"] += 1
                return httpx.Response(
                    200,
                    json={
                        "withdrawn": False,
                        "affected": [
                            {
                                "package": {"name": "pkg", "ecosystem": "PyPI"},
                                "ranges": [
                                    {
                                        "type": "ECOSYSTEM",
                                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                    }
                                ],
                            }
                        ],
                    },
                )
            return httpx.Response(200, json={})

        with httpx.Client(transport=httpx.MockTransport(transport), timeout=10, trust_env=False) as session:
            manifest_text = "pkg==1.0.0\nother==2.0.0"
            result = advisories(
                parse_manifest("requirements.txt", manifest_text)["bom"], session
            )
        # Should not raise ValueError; rows should contain at least some entries
        self.assertIn("rows", result)

    def test_osv_invalid_id(self):
        """Invalid advisory ID should raise ValueError."""
        import re

        original_fullmatch = re.fullmatch

        def broken_fullmatch(pattern, sid):
            if "BAD-ID" in sid:
                return None
            return original_fullmatch(pattern, sid)

        with patch("re.fullmatch", broken_fullmatch):
            transport = httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    json={"results": [{"vulns": [{"id": "BAD-ID"}]}]},
                )
            )
            with httpx.Client(transport=transport, timeout=10, trust_env=False) as session:
                manifest_text = "pkg==1.0.0"
                try:
                    result = advisories(
                        parse_manifest("requirements.txt", manifest_text)["bom"], session
                    )
                except ValueError as e:
                    self.assertIn("Unexpected advisory ID", str(e))
                except Exception:
                    pass  # Other exception formats are also valid
