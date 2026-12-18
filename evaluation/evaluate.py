"""Evaluation (section 8): precision, recall and F1 against the seeded repository's ground truth.

  python -m evaluation.evaluate                       # runs a scan in-process and scores it
  python -m evaluation.evaluate --api http://localhost:8000      # scores a scan on the running system
  python -m evaluation.evaluate --label "prompt v2, top-k 6"     # label rows for the experiment table

A finding matches a ground-truth defect when it is in the same file and its line range overlaps the
defect's lines (2 lines tolerance). Results are appended to evaluation/results.md.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOL = 2


def load_truth() -> list[dict]:
    with open(HERE / "ground_truth.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    for r in rows:
        r["start_line"], r["end_line"] = int(r["start_line"]), int(r["end_line"])
    return rows


def _hits(f: dict, g: dict) -> bool:
    return f["file_path"] == g["file_path"] and f["start_line"] <= g["end_line"] + TOL and g["start_line"] <= f["end_line"] + TOL


def score(findings: list[dict], truth: list[dict]) -> dict:
    matched_truth: dict[str, dict] = {}
    true_findings, false_findings = [], []
    # best match first: same category, then closest start line
    for f in sorted(findings, key=lambda x: (x["file_path"], x["start_line"])):
        cands = [g for g in truth if _hits(f, g)]
        if not cands:
            false_findings.append(f)
            continue
        cands.sort(key=lambda g: (g["id"] in matched_truth, g["category"] != f["category"], abs(g["start_line"] - f["start_line"])))
        matched_truth.setdefault(cands[0]["id"], f)
        true_findings.append(f)
    tp_truth = len(matched_truth)
    recall = tp_truth / len(truth) if truth else 0
    precision = len(true_findings) / len(findings) if findings else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    by_cat = {}
    for cat in sorted({g["category"] for g in truth}):
        gs = [g for g in truth if g["category"] == cat]
        by_cat[cat] = round(sum(1 for g in gs if g["id"] in matched_truth) / len(gs), 2)
    return {
        "findings": len(findings), "true_findings": len(true_findings), "false_positives": len(false_findings),
        "defects": len(truth), "defects_found": tp_truth, "precision": round(precision, 3), "recall": round(recall, 3),
        "f1": round(f1, 3), "recall_by_category": by_cat,
        "severity_agreement": round(sum(1 for gid, f in matched_truth.items()
                                        if f["severity"] == next(g["severity"] for g in truth if g["id"] == gid)) / tp_truth, 2) if tp_truth else 0,
        "missed": [f"{g['id']} {g['file_path']}:{g['start_line']} {g['title']}" for g in truth if g["id"] not in matched_truth],
        "false_positive_list": [f"{f['file_path']}:{f['start_line']} {f['title']}" for f in false_findings],
    }


async def run_inprocess() -> tuple[list[dict], dict]:
    from common.memory import get_memory
    from common.models import ScanRequest
    from services.orchestrator.service import ScanService

    svc = ScanService()
    await svc.start()
    sid = await svc.start_scan(ScanRequest(repo="demo"))
    while sid in svc.tasks:
        await asyncio.sleep(0.5)
    run = get_memory().get_run(sid)
    findings = await svc.findings(sid)
    await svc.stop()
    return findings, run


def run_api(api: str, key: str) -> tuple[list[dict], dict]:
    import httpx

    headers = {"X-API-Key": key} if key else {}
    sid = httpx.post(f"{api}/scans", json={"repo": "demo"}, headers=headers, timeout=30).json()["scan_id"]
    while True:
        d = httpx.get(f"{api}/scans/{sid}", timeout=30).json()
        if d["run"]["status"] in ("completed", "failed"):
            return d["findings"], d["run"]
        time.sleep(3)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="")
    ap.add_argument("--key", default="")
    ap.add_argument("--label", default="")
    args = ap.parse_args()
    findings, run = run_api(args.api, args.key) if args.api else asyncio.run(run_inprocess())
    if run.get("status") == "failed":
        raise SystemExit(f"scan failed: {run.get('error')}")
    from common.llm import model_name

    res = score(findings, load_truth())
    from common.config import get_settings

    cfg = get_settings()
    setting = f"prompt {cfg.prompt_version}, " + (f"RAG top-k {cfg.rag_top_k}" if cfg.rag_enabled else "no RAG")
    llm = model_name() if cfg.llm_enabled else "rules only, no LLM"
    label = f"{args.label} ({llm}; {setting})" if args.label else f"{llm}; {setting}"
    print(json.dumps(res, indent=2))
    out = HERE / "results.md"
    if not out.exists():
        out.write_text("# Evaluation results (seeded repository)\n\n| Date | Configuration | Findings | Precision | Recall | F1 | "
                       "Vuln recall | Bug recall | Error recall | Smell recall | FP | Severity agreement |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n")
    rc = res["recall_by_category"]
    with out.open("a") as fh:
        fh.write(f"| {time.strftime('%Y-%m-%d %H:%M')} | {label} | {res['findings']} | {res['precision']} | {res['recall']} | {res['f1']} | "
                 f"{rc.get('vulnerability', '-')} | {rc.get('bug', '-')} | {rc.get('error', '-')} | {rc.get('code_smell', '-')} | "
                 f"{res['false_positives']} | {res['severity_agreement']} |\n")
    (HERE / "last_result.json").write_text(json.dumps(res, indent=2))
    ok = res["recall"] >= 0.8 and res["precision"] >= 0.8
    print(f"\nSuccess criteria (recall >= 0.8, precision >= 0.8): {'MET' if ok else 'NOT MET'}")


if __name__ == "__main__":
    main()
