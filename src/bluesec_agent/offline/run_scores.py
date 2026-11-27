"""Per-task scores of a run: from the closed arena's run page (PDF/CSV) or, on the
practice arena, from the trajectories themselves."""

from __future__ import annotations

import csv
import re
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path

from bluesec_agent.offline.trajectories import iter_episodes

UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _pdf_text(path: Path) -> str:
    try:
        from pypdf import PdfReader  # type: ignore

        return "\n".join(page.extract_text() or "" for page in PdfReader(str(path)).pages)
    except ImportError:
        pass
    if shutil.which("pdftotext"):
        return subprocess.run(
            ["pdftotext", "-layout", str(path), "-"], capture_output=True, text=True, check=True
        ).stdout
    raise SystemExit("PDF parsing needs `pip install pypdf` (or poppler pdftotext)")


def parse_scores_text(text: str) -> dict[str, dict[str, float]]:
    """Parse a bluesec.team run page (ru/en) printed to PDF.

    Page headers/footers repeat the run id; task ids are every other UUID.
    For each task the first four numbers after its id are
    quality, efficiency, score and tool calls.
    """
    lines = [
        ln for ln in text.splitlines() if "bluesec.team/runs/" not in ln and not re.match(r"^\s*\d\d\.\d\d\.\d{4},", ln)
    ]
    body = "\n".join(lines)
    ids = re.findall(UUID, body)
    run_ids = set(re.findall(r"runs/(" + UUID + ")", text))
    if not run_ids and ids:
        run_ids = {ids[0]}  # the run id is printed first, in the header
    marks = [(m.start(), m.group(0)) for m in re.finditer(UUID, body) if m.group(0) not in run_ids]
    out: dict[str, dict[str, float]] = {}
    for i, (pos, tid) in enumerate(marks):
        end = marks[i + 1][0] if i + 1 < len(marks) else len(body)
        chunk = body[pos + len(tid) : end]
        floats = re.findall(r"(?<![\d.])(\d+\.\d+)(?![\d.])", chunk)
        if len(floats) < 3:
            continue
        calls = re.search(r"(?:Вызовы инструментов|Tool calls)\D*?(\d+)", chunk)
        out[tid] = {
            "quality": float(floats[0]),
            "efficiency": float(floats[1]),
            "score": float(floats[2]),
            "tool_calls": float(calls.group(1)) if calls else float("nan"),
        }
    return out


def parse_scores(path: str | Path) -> dict[str, dict[str, float]]:
    """PDF of a run page, or CSV with columns task_id,quality[,efficiency]."""
    p = Path(path)
    if p.suffix.lower() == ".pdf":
        return parse_scores_text(_pdf_text(p))
    out = {}
    with p.open(encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            tid = (row.get("task_id") or "").strip()
            if tid:
                out[tid] = {"quality": float(row["quality"]), "efficiency": float(row.get("efficiency") or "nan")}
    return out


def scores_from_trajectories(paths: list[str]) -> dict:
    """Practice arena: Q and E are in task_result. Runs where every task has Q = 0 are
    graded runs with hidden scores and are skipped."""
    by_run: dict[str, dict] = defaultdict(dict)
    for src, data in iter_episodes(paths):
        m = re.search(r"([0-9a-f-]{36})[\\/]([0-9a-f-]{36})\.json", src.replace(":", "/"))
        tr = data.get("task_result") or {}
        if not m or "in_progress" in src or tr.get("quality_score") is None:
            continue
        by_run[m.group(1)][m.group(2)] = {"quality": tr.get("quality_score"), "efficiency": tr.get("efficiency_score")}
    scores: dict = {}
    for run in by_run.values():
        if any(float(v["quality"] or 0) > 0 for v in run.values()):
            scores.update(run)
    return scores


def load_scores(score_files: list[str], trajectory_paths: list[str], *, practice: bool) -> dict:
    scores = scores_from_trajectories(trajectory_paths) if practice else {}
    for path in score_files:
        scores.update(parse_scores(path))
    return scores
