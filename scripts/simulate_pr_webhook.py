"""Send a correctly signed GitHub pull_request webhook to the orchestrator (for testing without a public URL).

    python scripts/simulate_pr_webhook.py --repo your-user/codeguardian-test --pr 1 --sha <head commit sha>

Uses WEBHOOK_SECRET from .env. The orchestrator then fetches the PR from GitHub (needs GITHUB_TOKEN or a GitHub App).
"""
import argparse
import json
import os
import sys
import uuid
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.config import get_settings  # noqa: E402
from services.orchestrator.webhook import sign  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://localhost:8000/webhooks/github")
ap.add_argument("--repo", required=True)
ap.add_argument("--pr", type=int, required=True)
ap.add_argument("--sha", required=True)
ap.add_argument("--branch", default="feature")
a = ap.parse_args()
body = json.dumps({"action": "opened", "number": a.pr, "repository": {"full_name": a.repo},
                   "pull_request": {"number": a.pr, "head": {"sha": a.sha, "ref": a.branch}}}).encode()
secret = get_settings().webhook_secret or os.environ["WEBHOOK_SECRET"]
r = httpx.post(a.url, content=body, headers={"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": str(uuid.uuid4()),
                                              "X-Hub-Signature-256": sign(secret, body), "Content-Type": "application/json"})
print(r.status_code, r.text)
