"""Start a few demo scans on the running app so the Grafana dashboard has something to show.

  python scripts/demo_traffic.py                 (app on http://localhost:8000)
  python scripts/demo_traffic.py --url http://localhost:8000 --rounds 2

Each round runs: a normal scan, a scan whose report is broken once (recovers), and one broken every time (fails closed).
If you set API_KEY in .env, the same key is sent.
"""
from __future__ import annotations

import argparse
import os
import time

import httpx


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--rounds", type=int, default=2)
    args = ap.parse_args()
    headers = {"X-API-Key": os.getenv("API_KEY", "")} if os.getenv("API_KEY") else {}
    with httpx.Client(base_url=args.url, timeout=60, headers=headers) as c:
        for r in range(1, args.rounds + 1):
            for corrupt in (None, "once", "always"):
                sid = c.post("/scans", json={"repo": "demo", "corrupt_report": corrupt}).raise_for_status().json()["scan_id"]
                status = "queued"
                for _ in range(600):
                    status = c.get(f"/scans/{sid}").json()["run"]["status"]
                    if status in ("completed", "failed"):
                        break
                    time.sleep(1)
                print(f"round {r}: {corrupt or 'normal':<7} -> {status}", flush=True)
    print("Done - look at Grafana (http://localhost:3000).")


if __name__ == "__main__":
    main()
