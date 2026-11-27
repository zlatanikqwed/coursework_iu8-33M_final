"""Build the scenario memory (knowledge base) from graded runs.

    python tools/build_memory.py RUN_DIR [RUN_DIR ...] --scores RUN.pdf [--scores ...] --out data/kb/kb.json
    python tools/build_memory.py RUN_DIR [...] --practice --out data/kb/kb_practice.json

Closed arena: per-task Q comes from the run pages saved as PDF (``--scores``),
matched to trajectories by task id. Practice arena (``--practice``): Q is in
the trajectories. Run folders and zip archives of runs are both accepted.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tool_args import expand

from bluesec_agent.offline.memory_builder import build_memory, load_graded_tasks
from bluesec_agent.offline.run_scores import load_scores


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="run folders, zips or globs")
    ap.add_argument("--scores", action="append", default=[], help="run page PDF/CSV (closed arena)")
    ap.add_argument("--practice", action="store_true", help="practice arena: Q from the trajectories")
    ap.add_argument("--census", type=int, default=6, help="extra lookups for known-malicious templates")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    paths = expand(args.paths)
    scores = load_scores(expand(args.scores), paths, practice=args.practice)
    if not scores:
        sys.exit("no scores: pass --scores RUN.pdf (closed arena) or --practice")
    rows = load_graded_tasks(paths, scores)
    memory = build_memory(rows, census=args.census)
    memory["benign_citations"] = bool(args.practice)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(memory, indent=1, ensure_ascii=False), encoding="utf-8")
    t = memory["templates"]
    print(
        f"tasks {len(rows)}  templates {len(t)}  labelled {sum(1 for e in t.values() if e['label'])}  "
        f"feature-labelled {sum(1 for e in t.values() if e.get('features'))}  "
        f"sub-scenarios with reports {len(memory['recipes'])}  -> {args.out}"
    )


if __name__ == "__main__":
    main()
