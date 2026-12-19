"""Monitor a local evidence file. No source or credentials are loaded."""

import argparse
import json
import time
from pathlib import Path

from .evidence import digest
from .main import persist


def snapshot(path):
    if path.stat().st_size > 2_000_000:
        raise ValueError("Evidence exceeds 2 MB")
    return json.loads(path.read_text("utf-8-sig"))


def watch(base, head, interval=30, once=False):
    previous = snapshot(base)
    last = None
    while True:
        try:
            current = snapshot(head)
            fingerprint = digest(current)
            if last != fingerprint:
                data = persist(
                    {"base": previous, "head": current, "source": "WatchTower"}
                )
                print(data["report"]["gate"], current["commit"], data["id"], flush=True)
                previous = current
                last = fingerprint
        except (OSError, ValueError, KeyError, TypeError) as error:
            if once:
                raise
            print("Snapshot incomplete:", error, flush=True)
        if once:
            return data
        time.sleep(max(interval, 3))


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("base", type=Path)
    cli.add_argument("head", type=Path)
    cli.add_argument("--interval", type=int, default=30)
    cli.add_argument("--once", action="store_true")
    watch(**vars(cli.parse_args()))
