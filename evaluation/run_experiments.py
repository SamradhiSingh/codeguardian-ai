"""Experiments (section 8.3): compare two prompt versions and two retrieval settings on the same seeded repo.

  python -m evaluation.run_experiments

Runs evaluation.evaluate once per setting below (each in a fresh process with its own data folder, so memory
from one run cannot affect the next). Every run adds a row to evaluation/results.md; a summary table is printed
at the end so you can pick the best setting and write down why.

Needs Azure OpenAI in .env (AOAI_ENDPOINT, AOAI_API_KEY, CHAT_DEPLOYMENT): without an LLM only the fixed rules run,
so every setting would give the same numbers.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

EXPERIMENTS = [
    # name,                       env overrides
    ("A  prompt v1 + RAG top-k 3", {"PROMPT_VERSION": "v1", "RAG_ENABLED": "true", "RAG_TOP_K": "3"}),
    ("B  prompt v1 + RAG top-k 6", {"PROMPT_VERSION": "v1", "RAG_ENABLED": "true", "RAG_TOP_K": "6"}),
    ("C  prompt v1, no RAG", {"PROMPT_VERSION": "v1", "RAG_ENABLED": "false"}),
    ("D  prompt v2 + RAG top-k 6", {"PROMPT_VERSION": "v2", "RAG_ENABLED": "true", "RAG_TOP_K": "6"}),
]


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from common.config import get_settings

    if not get_settings().llm_enabled:
        print("WARNING: no Azure OpenAI settings in .env - only the fixed rules will run, so all rows will be the same.\n")
    rows = []
    for name, env in EXPERIMENTS:
        print(f"=== {name} ===", flush=True)
        with tempfile.TemporaryDirectory() as data:
            run_env = {**os.environ, **env, "DATA_DIR": data, "WORK_DIR": str(Path(data) / "work"), "GITHUB_TOKEN": ""}
            done = subprocess.run([sys.executable, "-m", "evaluation.evaluate", "--label", name.split()[0]],
                                  cwd=ROOT, env=run_env, capture_output=True, text=True)
        if done.returncode != 0:
            print(done.stdout[-1500:], done.stderr[-1500:])
            rows.append((name, None))
            continue
        res = json.loads((HERE / "last_result.json").read_text())
        rows.append((name, res))
        print(f"precision {res['precision']}  recall {res['recall']}  false positives {res['false_positives']}\n", flush=True)

    print("\n| Setting | Precision | Recall | F1 | False positives |\n|---|---|---|---|---|")
    for name, r in rows:
        print(f"| {name} | " + (f"{r['precision']} | {r['recall']} | {r['f1']} | {r['false_positives']} |" if r else "failed | | | |"))
    good = [(n, r) for n, r in rows if r]
    if good:
        best = max(good, key=lambda x: (x[1]["f1"], -x[1]["false_positives"]))
        print(f"\nBest F1: {best[0]}. Rows were also added to evaluation/results.md - add one line there on why you chose it.")


if __name__ == "__main__":
    main()
