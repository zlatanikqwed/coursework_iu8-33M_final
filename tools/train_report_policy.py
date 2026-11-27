"""Train the learned report policy (role|kind weights) and print its leave-template-out quality.

    python tools/train_report_policy.py RUN_DIR [...] --scores RUN.pdf [...] --out data/kb/report_policy.json
    python tools/train_report_policy.py RUN_DIR [...] --practice --out data/kb/report_policy_practice.json

The printed metrics (pair accuracy, regret, Q of the built report) are the honest
estimate for scenarios never seen in training.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tool_args import expand

from bluesec_agent.offline.memory_builder import load_graded_tasks
from bluesec_agent.offline.policy_training import cross_validate, policy_from, prepare, support
from bluesec_agent.offline.run_scores import load_scores


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="run folders, zips or globs")
    ap.add_argument("--scores", action="append", default=[], help="run page PDF/CSV (closed arena)")
    ap.add_argument("--practice", action="store_true", help="practice arena: Q from the trajectories")
    ap.add_argument("--alphas", default="5,20,50", help="ridge penalties to compare")
    ap.add_argument("--min-support", type=int, default=10)
    ap.add_argument("--margin", type=float, default=0.0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    paths = expand(args.paths)
    scores = load_scores(expand(args.scores), paths, practice=args.practice)
    if not scores:
        sys.exit("no scores: pass --scores RUN.pdf (closed arena) or --practice")
    rows = prepare(load_graded_tasks(paths, scores))
    print(
        f"malicious tasks with a correct verdict: {len(rows)}; "
        f"templates {len({r['template'] for r in rows})}; scenarios {len({r['fe'] for r in rows})}"
    )
    results = [cross_validate(rows, float(a), args.min_support, args.margin) for a in args.alphas.split(",")]
    for r in results:
        print("leave-template-out:", json.dumps(r, ensure_ascii=False))
    best = max(results, key=lambda r: (r["pair_accuracy"], -(r["regret"] or 1)))
    n, nsubs = support(rows)
    pol = policy_from(rows, best["alpha"], args.min_support, args.margin)
    data = {
        "weights": {k: round(v, 5) for k, v in sorted(pol.weights.items())},
        "support": dict(n),
        "support_scenarios": dict(nsubs),
        "min_support": args.min_support,
        "margin": args.margin,
        "max_items": 10,
        "cv": results,
        "chosen_alpha": best["alpha"],
        "tasks": len(rows),
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"\nweights (support >= {args.min_support}):")
    for k, v in sorted(pol.weights.items(), key=lambda t: -t[1]):
        if n[k] >= args.min_support:
            print(f"  {v:+.4f}  n={n[k]:4d} scenarios={nsubs[k]:3d}  {k}")
    print(f"-> {args.out}")


if __name__ == "__main__":
    main()
