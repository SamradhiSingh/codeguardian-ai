"""GitHub webhook signature check (Phase 10): verify X-Hub-Signature-256 before doing anything else."""
from __future__ import annotations

import hashlib
import hmac


def verify_signature(secret: str, body: bytes, signature: str) -> bool:
    if not secret or not signature:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def sign(secret: str, body: bytes) -> str:
    """Used by tests and scripts/simulate_pr_webhook.py to create a valid signature."""
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


PR_ACTIONS = {"opened", "synchronize", "reopened"}
