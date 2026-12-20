import ast
import hashlib
import json
import uuid
from base64 import b64decode, b64encode
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from defusedxml import ElementTree
from packaging.utils import canonicalize_name

from .inventory import parse_manifest

ROOT = Path(__file__).resolve().parents[1]


def demo():
    base, head = [
        json.loads((ROOT / f"{key}.json").read_text()) for key in ("base", "head")
    ]
    # Tiny, closed fixture. Only the bundled toy functions are inspected.
    snippets = [
        'def order(form):\n    return "pending"',
        "def order(form):\n    return orbit.parse(form)",
    ]
    for snapshot, text in zip((base, head), snippets):
        expr = ast.parse(text).body[0].body[0].value
        active = isinstance(expr, ast.Call) and ast.unparse(expr.func) == "orbit.parse"
        flowing = active and ast.unparse(expr.args[0]) == "form"
        snapshot["findings"][0].update(
            status="exposed" if flowing else "reachable" if active else "dormant",
            path=["POST /import", "order(form) · line 2", "orbit.parse"]
            if active
            else ["No recorded route"],
        )
    return dict(
        base=base,
        head=head,
        source="Fictional demo",
        snippets=snippets,
        **parse_manifest("uv.lock", (ROOT / "examples/uv.lock").read_text()),
    )


def compare_tests(before, after):
    def cases(text):
        result = {}
        for t in ElementTree.fromstring(text, forbid_dtd=True).iter("testcase"):
            key = (t.get("classname", ""), t.attrib["name"])
            if key in result:
                raise ValueError("Duplicate test case")
            result[key] = (
                "failed"
                if any(t.find(k) is not None for k in ("error", "failure"))
                else "skipped"
                if t.find("skipped") is not None
                else "passed"
            )
        if not result:
            raise ValueError("No test cases")
        return result

    a, b = cases(before), cases(after)
    return {
        "before": len(a),
        "after": len(b),
        "failures": list(b.values()).count("failed"),
        "skipped": list(b.values()).count("skipped"),
        "regressions": [
            " / ".join(k)
            for k, v in b.items()
            if v == "failed" and a.get(k) != "failed"
        ],
        "missing": [" / ".join(k) for k in a if k not in b],
    }


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def keypair(path):
    path.parent.mkdir(exist_ok=True, parents=True)
    if not path.exists():
        key = Ed25519PrivateKey.generate()
        try:
            with path.open("xb") as f:
                f.write(key.private_bytes_raw())
            path.chmod(0o600)
        except FileExistsError:
            pass
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def signed(data, key):
    return {
        "payload": data,
        "publicKey": b64encode(key.public_key().public_bytes_raw()).decode(),
        "signature": b64encode(key.sign(canonical(data))).decode(),
    }


def verify(bundle, trusted):
    if bundle["publicKey"] != trusted:
        raise ValueError("Untrusted signing key")
    Ed25519PublicKey.from_public_bytes(b64decode(trusted)).verify(
        b64decode(bundle["signature"], validate=True), canonical(bundle["payload"])
    )


def export(data, kind):
    rows = data["report"]["rows"]
    if kind == "sarif":
        results = [
            {
                "ruleId": r["id"],
                "level": {"exposed": "error", "dormant": "note"}.get(
                    r["status"], "warning"
                ),
                "message": {
                    "text": f"{r['name']} {r['version']} · {r['status']} · "
                    + " → ".join(r["path"])
                },
            }
            for r in rows
            if r["status"] != "fixed"
        ]
        return {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "ChainTrace"}}, "results": results}],
        }
    if kind == "vex":
        statements = []
        for r in rows:
            s = {
                "vulnerability": {"name": r["id"]},
                "products": [
                    {
                        "@id": f"pkg:pypi/{canonicalize_name(r['name'])}@{quote(r['version'], safe='')}"
                    }
                ],
                "status": {"exposed": "affected", "fixed": "fixed"}.get(
                    r["status"], "under_investigation"
                ),
            }
            if s["status"] == "affected":
                s["action_statement"] = (
                    "Validate remediation with the project owner before release."
                )
            statements.append(s)
        return {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "urn:uuid:" + str(uuid.uuid4()),
            "author": "ChainTrace local draft",
            "timestamp": datetime.now(UTC).isoformat(),
            "version": 1,
            "statements": statements,
        }
    raise ValueError("Unknown format")
