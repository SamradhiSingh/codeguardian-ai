"""PR decision accuracy (section 8.2): run the PR gate on the 10 test pull requests in evaluation/test_prs.

  python -m evaluation.pr_eval

No GitHub needed. For each folder, the "pull request" is the seeded repository with that folder's files added
on top, and the changed files are the files in the folder. GitHub calls are simulated (dry-run outbox), and a
fresh data folder is used so feedback from your own scans cannot change the result.
Prints decision accuracy (target 100%) and latency, and appends a table to evaluation/pr_results.md.
"""
from __future__ import annotations

import asyncio
import csv
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PRS = HERE / "test_prs"

_TMP = tempfile.mkdtemp(prefix="cg-pr-eval-")
os.environ.update({"DATA_DIR": _TMP, "WORK_DIR": str(Path(_TMP) / "work"), "GITHUB_TOKEN": "", "GITHUB_APP_ID": "",
                   "REPO_MCP_URL": "", "ANALYSIS_MCP_URL": "", "GITHUB_MCP_URL": ""})
sys.path.insert(0, str(ROOT))

from common.memory import get_memory  # noqa: E402
from common.models import ScanMode, ScanRequest  # noqa: E402
from mcp_servers.github_mcp import server as gh  # noqa: E402
from mcp_servers.repo_mcp import server as repo_srv  # noqa: E402
from services.orchestrator.service import ScanService  # noqa: E402

_real_prepare = repo_srv.prepare_repo


def _pr_files(folder: Path) -> list[str]:
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())


def _use_pr(folder: Path, number: int) -> list[str]:
    """Point the (simulated) GitHub and repo tools at this test PR."""
    files = _pr_files(folder)
    gh.get_pull_request = lambda repo, number=number, installation_id="", **_: {
        "number": number, "title": folder.name, "author": "tester", "head_sha": f"sha-{folder.name}",
        "head_ref": folder.name, "head_repo": repo, "base_ref": "main", "url": "", "state": "open"}
    gh.list_pr_files = lambda repo, number, installation_id="", **_: [
        {"filename": f, "status": "added", "additions": 1, "deletions": 0} for f in files]

    def prepare(repo: str = "", ref: str = "main", sha: str = "", **_) -> dict:
        out = _real_prepare("demo")
        target = repo_srv._safe(out["repo_id"])
        for f in files:                      # put the PR's files on top of the seeded repo
            dest = target / f
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(folder / f, dest)
        return {**out, "commit": f"sha-{folder.name}"}

    repo_srv.prepare_repo = prepare
    return files


async def main() -> None:
    with open(PRS / "expected.csv", newline="") as fh:
        cases = list(csv.DictReader(fh))
    svc = ScanService()
    await svc.start()
    rows = []
    try:
        for number, case in enumerate(cases, start=1):
            folder = PRS / case["pr"]
            files = _use_pr(folder, number)
            started = time.perf_counter()
            sid = await svc.start_scan(ScanRequest(repo="test/codeguardian-prs", mode=ScanMode.PR, pr_number=number))
            while sid in svc.tasks:
                await asyncio.sleep(0.3)
            seconds = time.perf_counter() - started
            run = get_memory().get_run(sid)
            got = run.get("decision") or "none"
            gate = (await svc.state(sid)).get("decision") or {}
            found = [f for f in await svc.findings(sid) if f["file_path"] in files]
            why = "; ".join(sorted({f"{f['severity']}: {f['title']}" for f in found}))[:300] or gate.get("reason", "")
            ok = got == case["expected"]
            rows.append((case["pr"], case["expected"], got, ok, seconds, ", ".join(files), why))
            print(f"{'PASS' if ok else 'FAIL'}  {case['pr']:<28} expected {case['expected']:<22} got {got:<22} {seconds:5.1f}s",
                  flush=True)
            print(f"      found: {why}", flush=True)
    finally:
        await svc.stop()

    correct = sum(1 for r in rows if r[3])
    avg = sum(r[4] for r in rows) / len(rows)
    print(f"\nPR decision accuracy: {correct}/{len(rows)} = {correct / len(rows):.0%} (target 100%)")
    print(f"Average time per PR: {avg:.1f}s, slowest {max(r[4] for r in rows):.1f}s (target under 5 minutes)")
    out = HERE / "pr_results.md"
    with out.open("a") as fh:
        fh.write(f"\n## PR gate test set - {time.strftime('%Y-%m-%d %H:%M')}\n\n"
                 f"Accuracy {correct}/{len(rows)} ({correct / len(rows):.0%}), average {avg:.1f}s per PR\n\n"
                 "| Test PR | Changed files | Expected | Got | Result | Time (s) | What was found |\n|---|---|---|---|---|---|---|\n")
        for pr, exp, got, ok, sec, files, why in rows:
            fh.write(f"| {pr} | {files} | {exp} | {got} | {'PASS' if ok else 'FAIL'} | {sec:.1f} | {why.replace('|', '/')} |\n")
    print(f"Saved to {out.relative_to(ROOT)}")
    shutil.rmtree(_TMP, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
