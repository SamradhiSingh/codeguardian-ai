"""RAG ingestion (Phase 4): split the knowledge documents into chunks with metadata and index them.

  python -m rag.ingest            # builds the index (Azure AI Search if SEARCH_ENDPOINT is set, else local)

Chunks are section-level (one per '## ' heading: one OWASP category, one CWE, one rule ...).
Long sections are split into ~700-token pieces with ~12% overlap. Each chunk keeps its source title/URL
so every explanation can cite where the guidance came from.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import get_settings  # noqa: E402
from common.llm import get_embeddings  # noqa: E402
from common.log import get_logger  # noqa: E402

log = get_logger("rag.ingest")
DATA = Path(__file__).resolve().parent / "data"
MAX_CHARS, OVERLAP = 2800, 340  # ~700 tokens, ~12% overlap


def _meta(comment: str) -> dict:
    out = {}
    for part in comment.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def load_chunks() -> list[dict]:
    chunks = []
    for doc in sorted(DATA.glob("*.md")):
        text = doc.read_text(encoding="utf-8")
        head = re.search(r"<!--\s*source:\s*(.*?)\s*\|\s*url:\s*(.*?)\s*-->", text)
        source, url = (head.group(1), head.group(2)) if head else (doc.stem, "")
        for sec in re.split(r"\n(?=## )", text)[1:]:
            title = sec.splitlines()[0].lstrip("# ").strip()
            m = re.search(r"<!--\s*meta:(.*?)-->", sec)
            meta = _meta(m.group(1)) if m else {}
            body = re.sub(r"<!--.*?-->", "", sec).strip()
            pieces = [body[i:i + MAX_CHARS] for i in range(0, len(body), MAX_CHARS - OVERLAP)] if len(body) > MAX_CHARS else [body]
            for n, piece in enumerate(pieces):
                chunks.append({
                    "id": hashlib.md5(f"{doc.name}|{title}|{n}".encode()).hexdigest(),
                    "title": title, "content": piece, "source": source, "url": url,
                    "topic": meta.get("topic", ""), "language": meta.get("language", "any"),
                    "cwe_id": meta.get("cwe_id", ""), "owasp_id": meta.get("owasp_id", ""),
                    "rule_id": meta.get("rule_id", ""), "mandatory": meta.get("mandatory", "false") == "true",
                    "severity_hint": meta.get("severity", ""),
                })
    return chunks


def _embed(chunks: list[dict]) -> bool:
    emb = get_embeddings()
    if not emb:
        return False
    vectors = []
    for i in range(0, len(chunks), 16):  # batches
        vectors += emb.embed_documents([f"{c['title']}\n{c['content']}" for c in chunks[i:i + 16]])
    for c, v in zip(chunks, vectors):
        c["content_vector"] = v
    return True


def ingest_local(chunks: list[dict]) -> Path:
    try:
        has_vectors = _embed(chunks)
    except Exception as e:  # quota or network problems must not break the local index
        log.warning("Embeddings unavailable (%s); local index uses keyword search only", e)
        has_vectors = False
    path = get_settings().data_dir / "knowledge_index.json"
    path.write_text(json.dumps({"vectors": has_vectors, "chunks": chunks}), encoding="utf-8")
    log.info("Local knowledge index: %d chunks (vectors: %s) -> %s", len(chunks), has_vectors, path)
    return path


def ingest_azure(chunks: list[dict]) -> None:
    """Create the Azure AI Search index (vector + keyword + filterable metadata) and upload the chunks."""
    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents import SearchClient
    from azure.search.documents.indexes import SearchIndexClient
    from azure.search.documents.indexes.models import (HnswAlgorithmConfiguration, SearchableField, SearchField,
                                                       SearchFieldDataType, SearchIndex, SimpleField, VectorSearch,
                                                       VectorSearchProfile)

    s = get_settings()
    if not _embed(chunks):
        raise SystemExit("EMBED_DEPLOYMENT is required for Azure AI Search vector indexing")
    dims = len(chunks[0]["content_vector"])
    cred = AzureKeyCredential(s.search_api_key) if s.search_api_key else __import__("azure.identity", fromlist=["x"]).DefaultAzureCredential()
    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True, vector_search_dimensions=dims, vector_search_profile_name="default"),
        SimpleField(name="source", type=SearchFieldDataType.String),
        SimpleField(name="url", type=SearchFieldDataType.String),
        SimpleField(name="topic", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="language", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="owasp_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="rule_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
        SimpleField(name="severity_hint", type=SearchFieldDataType.String),
    ]
    index = SearchIndex(name=s.search_index, fields=fields, vector_search=VectorSearch(
        algorithms=[HnswAlgorithmConfiguration(name="hnsw")],
        profiles=[VectorSearchProfile(name="default", algorithm_configuration_name="hnsw")]))
    SearchIndexClient(s.search_endpoint, cred).create_or_update_index(index)
    client = SearchClient(s.search_endpoint, s.search_index, cred)
    for i in range(0, len(chunks), 100):
        client.upload_documents(chunks[i:i + 100])
    log.info("Uploaded %d chunks to Azure AI Search index '%s'", len(chunks), s.search_index)


def main() -> None:
    chunks = load_chunks()
    if get_settings().search_endpoint:
        ingest_azure(chunks)
    ingest_local([dict(c) for c in chunks])  # local copy is always kept as a fallback


if __name__ == "__main__":
    main()
