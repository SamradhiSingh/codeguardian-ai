"""Long-term memory (section 4.5 / Phase 7).

Stores, per repository:
  * runs        - every scan or PR run, its status, decision and report links
  * findings    - findings history with a stable fingerprint (new / existing / fixed tagging)
  * feedback    - developer decisions: false_positive, accepted_risk, fixed (suppressions)
  * overrides   - human approvals of blocked PRs (audit trail)
  * deliveries  - GitHub webhook delivery ids (deduplication)

Backend: Azure Cosmos DB (NoSQL) when COSMOS_ENDPOINT is set, otherwise a local SQLite file.
Both backends expose the same methods, so agents never know which one is used.
"""
from __future__ import annotations

import json
import math
import re
import sqlite3
import threading
from collections import Counter
from datetime import datetime, timezone

from .config import get_settings
from .log import get_logger

log = get_logger("memory")
SUPPRESS_DECISIONS = {"false_positive", "accepted_risk"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z_][a-z0-9_]{2,}", (text or "").lower())


class _SqliteBackend:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, repo TEXT, data TEXT, updated TEXT);
            CREATE TABLE IF NOT EXISTS findings (scan_id TEXT, repo TEXT, fingerprint TEXT, data TEXT, created TEXT);
            CREATE INDEX IF NOT EXISTS ix_findings_repo ON findings(repo, scan_id);
            CREATE TABLE IF NOT EXISTS feedback (repo TEXT, fingerprint TEXT, decision TEXT, user TEXT, reason TEXT,
                                                 finding TEXT, created TEXT, PRIMARY KEY (repo, fingerprint));
            CREATE TABLE IF NOT EXISTS overrides (scan_id TEXT, repo TEXT, pr INTEGER, user TEXT, reason TEXT, created TEXT);
            CREATE TABLE IF NOT EXISTS deliveries (id TEXT PRIMARY KEY, created TEXT);
            """
        )

    def q(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return [dict(r) for r in cur.fetchall()]


class _CosmosBackend:
    """Cosmos DB NoSQL. Containers are created on first use (partition keys as in Phase 7)."""

    def __init__(self, s):
        from azure.cosmos import CosmosClient, PartitionKey

        if s.cosmos_key:
            client = CosmosClient(s.cosmos_endpoint, credential=s.cosmos_key)
        else:
            from azure.identity import DefaultAzureCredential

            client = CosmosClient(s.cosmos_endpoint, credential=DefaultAzureCredential())
        db = client.create_database_if_not_exists(s.cosmos_db)
        self.c = {
            name: db.create_container_if_not_exists(id=name, partition_key=PartitionKey(path=pk))
            for name, pk in [("runs", "/id"), ("findings", "/repo"), ("feedback", "/repo"),
                             ("overrides", "/repo"), ("deliveries", "/id")]
        }


class MemoryStore:
    def __init__(self):
        s = get_settings()
        if s.cosmos_endpoint:
            self.kind = "cosmos"
            self.cosmos = _CosmosBackend(s)
            log.info("Long-term memory: Azure Cosmos DB (%s)", s.cosmos_db)
        else:
            self.kind = "sqlite"
            self.sql = _SqliteBackend(s.data_dir / "memory.db")

    # ---------------- runs ----------------
    def save_run(self, run: dict) -> None:
        run = {**run, "updated": now()}
        if self.kind == "cosmos":
            self.cosmos.c["runs"].upsert_item(run)
        else:
            self.sql.q("INSERT OR REPLACE INTO runs (id, repo, data, updated) VALUES (?,?,?,?)",
                       (run["id"], run.get("repo", ""), json.dumps(run, default=str), run["updated"]))

    def get_run(self, scan_id: str) -> dict | None:
        if self.kind == "cosmos":
            try:
                return self.cosmos.c["runs"].read_item(scan_id, partition_key=scan_id)
            except Exception:
                return None
        rows = self.sql.q("SELECT data FROM runs WHERE id=?", (scan_id,))
        return json.loads(rows[0]["data"]) if rows else None

    def update_run(self, scan_id: str, **fields) -> dict:
        run = self.get_run(scan_id) or {"id": scan_id}
        run.update(fields)
        self.save_run(run)
        return run

    def list_runs(self, limit: int = 50) -> list[dict]:
        if self.kind == "cosmos":
            items = self.cosmos.c["runs"].query_items(
                f"SELECT TOP {int(limit)} * FROM c ORDER BY c.updated DESC", enable_cross_partition_query=True)
            return list(items)
        return [json.loads(r["data"]) for r in self.sql.q("SELECT data FROM runs ORDER BY updated DESC LIMIT ?", (limit,))]

    # ---------------- findings history ----------------
    def save_findings(self, repo: str, scan_id: str, findings: list[dict]) -> None:
        if self.kind == "cosmos":
            for f in findings:
                self.cosmos.c["findings"].upsert_item(
                    {"id": f"{scan_id}-{f['fingerprint']}", "repo": repo, "scan_id": scan_id,
                     "fingerprint": f["fingerprint"], "finding": f, "created": now()})
            return
        for f in findings:
            self.sql.q("INSERT INTO findings (scan_id, repo, fingerprint, data, created) VALUES (?,?,?,?,?)",
                       (scan_id, repo, f["fingerprint"], json.dumps(f), now()))

    def previous_findings(self, repo: str, exclude_scan: str | None = None) -> dict[str, dict]:
        """Findings of the most recent earlier *repository* scan of this repo: fingerprint -> finding."""
        runs = [r for r in self.list_runs(500)
                if r.get("repo") == repo and r.get("id") != exclude_scan and r.get("mode") == "repo"
                and r.get("status") in ("completed", "blocked", "approved")]
        if not runs:
            return {}
        last = runs[0]["id"]
        if self.kind == "cosmos":
            items = self.cosmos.c["findings"].query_items(
                "SELECT * FROM c WHERE c.repo=@r AND c.scan_id=@s",
                parameters=[{"name": "@r", "value": repo}, {"name": "@s", "value": last}], partition_key=repo)
            return {i["fingerprint"]: i["finding"] for i in items}
        rows = self.sql.q("SELECT fingerprint, data FROM findings WHERE repo=? AND scan_id=?", (repo, last))
        return {r["fingerprint"]: json.loads(r["data"]) for r in rows}

    def similar_findings(self, repo: str, text: str, k: int = 3) -> list[dict]:
        """Semantic memory (simple local version): past confirmed findings that look most like `text` (BM25 ranking).
        On Azure this would be a vector query on the separate memory index in Azure AI Search."""
        if self.kind == "cosmos":
            items = list(self.cosmos.c["findings"].query_items(
                "SELECT TOP 300 * FROM c WHERE c.repo=@r", parameters=[{"name": "@r", "value": repo}], partition_key=repo))
            docs = [i["finding"] for i in items]
        else:
            docs = [json.loads(r["data"]) for r in self.sql.q(
                "SELECT data FROM findings WHERE repo=? ORDER BY created DESC LIMIT 300", (repo,))]
        if not docs:
            return []
        q = _tokens(text)
        toks = [_tokens(f"{d.get('title')} {d.get('evidence')} {d.get('rule_id')}") for d in docs]
        avg = sum(map(len, toks)) / len(toks) or 1
        df = Counter(t for ts in toks for t in set(ts))
        scored = []
        for d, ts in zip(docs, toks):
            tf = Counter(ts)
            score = sum(math.log(1 + len(docs) / df[t]) * tf[t] * 2.2 / (tf[t] + 1.2 * (0.25 + 0.75 * len(ts) / avg))
                        for t in q if t in tf)
            if score > 0:
                scored.append((score, d))
        seen, out = set(), []
        for _, d in sorted(scored, key=lambda x: -x[0]):
            if d.get("fingerprint") not in seen:
                seen.add(d.get("fingerprint"))
                out.append(d)
            if len(out) == k:
                break
        return out

    # ---------------- feedback (false positives, accepted risk) ----------------
    def add_feedback(self, repo: str, fingerprint: str, decision: str, user: str, reason: str, finding: dict | None = None) -> dict:
        rec = {"repo": repo, "fingerprint": fingerprint, "decision": decision, "user": user,
               "reason": reason, "finding": finding or {}, "created": now()}
        if self.kind == "cosmos":
            self.cosmos.c["feedback"].upsert_item({"id": f"{abs(hash(repo))}-{fingerprint}", **rec})
        else:
            self.sql.q("INSERT OR REPLACE INTO feedback (repo, fingerprint, decision, user, reason, finding, created) "
                       "VALUES (?,?,?,?,?,?,?)", (repo, fingerprint, decision, user, reason, json.dumps(rec["finding"]), rec["created"]))
        return rec

    def get_feedback(self, repo: str) -> dict[str, dict]:
        if self.kind == "cosmos":
            items = self.cosmos.c["feedback"].query_items(
                "SELECT * FROM c WHERE c.repo=@r", parameters=[{"name": "@r", "value": repo}], partition_key=repo)
            return {i["fingerprint"]: i for i in items}
        return {r["fingerprint"]: r for r in self.sql.q("SELECT * FROM feedback WHERE repo=?", (repo,))}

    # ---------------- human overrides (audit) ----------------
    def add_override(self, scan_id: str, repo: str, pr: int | None, user: str, reason: str) -> dict:
        rec = {"scan_id": scan_id, "repo": repo, "pr": pr, "user": user, "reason": reason, "created": now()}
        if self.kind == "cosmos":
            self.cosmos.c["overrides"].upsert_item({"id": f"{scan_id}-{rec['created']}", **rec})
        else:
            self.sql.q("INSERT INTO overrides (scan_id, repo, pr, user, reason, created) VALUES (?,?,?,?,?,?)",
                       (scan_id, repo, pr, user, reason, rec["created"]))
        return rec

    def list_overrides(self, limit: int = 50) -> list[dict]:
        if self.kind == "cosmos":
            return list(self.cosmos.c["overrides"].query_items(
                f"SELECT TOP {int(limit)} * FROM c ORDER BY c.created DESC", enable_cross_partition_query=True))
        return self.sql.q("SELECT * FROM overrides ORDER BY created DESC LIMIT ?", (limit,))

    # ---------------- webhook delivery de-duplication ----------------
    def seen_delivery(self, delivery_id: str) -> bool:
        """True if this GitHub delivery id was already processed; records it otherwise."""
        if not delivery_id:
            return False
        if self.kind == "cosmos":
            try:
                self.cosmos.c["deliveries"].create_item({"id": delivery_id, "created": now()})
                return False
            except Exception:
                return True
        if self.sql.q("SELECT id FROM deliveries WHERE id=?", (delivery_id,)):
            return True
        self.sql.q("INSERT INTO deliveries (id, created) VALUES (?,?)", (delivery_id, now()))
        return False


_store: MemoryStore | None = None


def get_memory() -> MemoryStore:
    global _store
    if _store is None:
        _store = MemoryStore()
    return _store
