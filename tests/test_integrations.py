from unittest import TestCase
from unittest.mock import patch

from backend.evidence import ROOT
from backend.watch import watch


class Integrations(TestCase):
    def test_watch(self):
        with patch(
            "backend.watch.persist",
            return_value={"id": "example", "report": {"gate": "block"}},
        ) as store:
            watch(ROOT / "base.json", ROOT / "head.json", once=True)
            self.assertEqual(store.call_args.args[0]["source"], "WatchTower")
