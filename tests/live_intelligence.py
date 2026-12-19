"""Opt-in integration check using public identifiers only."""
import httpx
from backend.intelligence import catalog, epss

if __name__ == "__main__":
    with httpx.Client(timeout=10) as client:
        results = epss(client, ["CVE-2024-47081"])
        assert results["CVE-2024-47081"]["status"] == "AVAILABLE", results
        kev = catalog(client)
        print(results, kev["version"], len(kev["entries"]))

