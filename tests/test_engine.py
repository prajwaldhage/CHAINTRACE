import unittest

from backend.evidence import demo
from backend.engine import inventory, review


class Tests(unittest.TestCase):
    def setUp(self):
        fixture = demo()
        self.data = {name: fixture[name] for name in ("base", "head")}
        self.row = self.data["head"]["findings"][0]

    def test_awake(self):
        r = review(**self.data)
        self.assertEqual(r["gate"], "block")
        self.assertTrue(r["rows"][0]["awake"])
        self.assertEqual(r["rows"][0]["score"], 90.7)

    def test_version(self):
        self.row["version"] = "1.0.1"
        self.assertFalse(any(f["awake"] for f in review(**self.data)["rows"]))

    def test_missing(self):
        self.data["head"]["findings"] = []
        self.assertEqual(review(**self.data)["gate"], "review")

    def test_unknown(self):
        self.row["path"] = []
        self.assertEqual(review(**self.data)["gate"], "review")

    def test_fixed(self):
        for f in self.data["head"]["findings"]:
            f["status"] = "fixed"
        self.assertEqual(review(**self.data)["gate"], "pass")

    def test_inventory(self):
        self.assertEqual(
            inventory("My_pkg==1.0")["components"][0]["purl"], "pkg:pypi/my-pkg@1.0"
        )
        with self.assertRaises(ValueError):
            inventory("example>=1")

    def test_invalid(self):
        self.row["epss"] = 3
        with self.assertRaises(ValueError):
            review(**self.data)
