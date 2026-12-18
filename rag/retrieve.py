"""RAG retrieval (Phase 4): hybrid search (keyword + vector) over the security knowledge base.

retrieve(query, language, k) returns passages with their sources so agents can cite them.
Azure AI Search is used when SEARCH_ENDPOINT is set; otherwise a local index built by rag/ingest.py
(BM25 keyword scoring, plus cosine similarity when embeddings are available).
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from functools import lru_cache

from common.config import get_settings
from common.llm import get_embeddings
from common.log import get_logger

log = get_logger("rag")
STOP = {"the", "and", "for", "with", "that", "this", "from", "are", "use", "using", "not", "how", "should", "what", "into", "when"}


def _tok(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9_]+(?:-[0-9]+)?", text.lower()) if t not in STOP and len(t) > 1]


@lru_cache
def _local_index() -> dict:
    path = get_settings().data_dir / "knowledge_index.json"
    if not path.exists() or not json.loads(path.read_text(encoding="utf-8")).get("chunks"):
        from rag.ingest import ingest_local, load_chunks

        chunks = load_chunks()
        if not chunks:
            log.warning("knowledge base is empty: rag/data/*.md files are missing")
        ingest_local(chunks)
    data = json.loads(path.read_text(encoding="utf-8"))
    docs = data["chunks"]
    toks = [_tok(f"{c['title']} {c['title']} {c['content']} {c['cwe_id']} {c['owasp_id']} {c['topic']}") for c in docs]
    df = Counter(t for ts in toks for t in set(ts))
    return {"docs": docs, "toks": toks, "df": df, "avg": sum(map(len, toks)) / max(1, len(toks)), "vectors": data["vectors"]}


def _bm25(idx: dict, query: list[str]) -> list[float]:
    n, out = len(idx["docs"]), []
    for ts in idx["toks"]:
        tf = Counter(ts)
        out.append(sum(math.log(1 + (n - idx["df"][t] + 0.5) / (idx["df"][t] + 0.5)) * tf[t] * 2.2 /
                       (tf[t] + 1.2 * (0.25 + 0.75 * len(ts) / idx["avg"])) for t in query if t in tf))
    return out


def _cos(a, b) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)) or 1)


def _local(query: str, language: str | None, k: int, cwe: str | None) -> list[dict]:
    idx = _local_index()
    kw = _bm25(idx, _tok(query + (f" {cwe}" if cwe else "")))
    top = max(kw, default=0) or 1
    scores = [s / top for s in kw]
    if idx["vectors"]:
        try:
            qv = get_embeddings().embed_query(query)
            scores = [0.5 * s + 0.5 * max(0.0, _cos(qv, d["content_vector"])) for s, d in zip(scores, idx["docs"])]
        except Exception as e:
            log.warning("vector part of hybrid search skipped: %s", e)
    ranked = []
    for s, d in zip(scores, idx["docs"]):
        if language and d["language"] not in ("any", language, ""):
            s *= 0.5
        if cwe and d["cwe_id"] == cwe:
            s += 0.5
        ranked.append((s, d))
    ranked.sort(key=lambda x: -x[0])
    return [_out(d, s) for s, d in ranked[:k] if s > 0]


def _azure(query: str, language: str | None, k: int, cwe: str | None) -> list[dict]:
    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents import SearchClient
    from azure.search.documents.models import VectorizedQuery

    s = get_settings()
    cred = AzureKeyCredential(s.search_api_key) if s.search_api_key else __import__("azure.identity", fromlist=["x"]).DefaultAzureCredential()
    client = SearchClient(s.search_endpoint, s.search_index, cred)
    vq = [VectorizedQuery(vector=get_embeddings().embed_query(query), k_nearest_neighbors=k * 2, fields="content_vector")] \
        if get_embeddings() else None
    flt = f"language eq '{language}' or language eq 'any'" if language else None
    results = client.search(search_text=f"{query} {cwe or ''}".strip(), vector_queries=vq, filter=flt, top=k,
                            select=["title", "content", "source", "url", "cwe_id", "owasp_id", "rule_id", "mandatory", "topic"])
    return [_out(r, r.get("@search.score", 0)) for r in results]


def _out(d: dict, score: float) -> dict:
    return {"title": d["title"], "content": d["content"], "source": d["source"], "url": d.get("url", ""),
            "cwe_id": d.get("cwe_id", ""), "owasp_id": d.get("owasp_id", ""), "rule_id": d.get("rule_id", ""),
            "mandatory": d.get("mandatory", False), "score": round(float(score), 3)}


def retrieve(query: str, language: str | None = "python", k: int = 4, cwe: str | None = None) -> list[dict]:
    """Hybrid search; returns up to k passages with source metadata."""
    if get_settings().search_endpoint:
        try:
            return _azure(query, language, k, cwe)
        except Exception as e:
            log.warning("Azure AI Search failed (%s); using local index", e)
    return _local(query, language, k, cwe)


def citation(p: dict) -> str:
    return f"{p['source']} - {p['title']}"


def make_langchain_tool():
    """retrieve() wrapped as a LangChain tool named security_knowledge_search."""
    from langchain_core.tools import tool

    @tool
    def security_knowledge_search(query: str, language: str = "python") -> str:
        """Search OWASP, CWE, secure-coding guides and the organisation's coding standards.
        Returns passages with their source so findings can cite CWE/OWASP ids and fixes."""
        hits = retrieve(query, language, k=4)
        return "\n\n".join(f"[{i}] {citation(h)}\n{h['content']}" for i, h in enumerate(hits, 1)) or "No guidance found."

    return security_knowledge_search
