"""Journal of an exploration run: which report hypotheses "took off".

    python tools/explore_journal.py RUN_DIR --scores RUN.pdf --kb data/kb/kb.json

For every task: the scenario, what was tried (the AI hypothesis or the memory's
variant), the best Q memorized before the run, the Q obtained and the gain.
"""

from __future__ import annotations

import argparse

from tool_args import expand

from bluesec_agent.knowledge_base.scenario_memory import ScenarioMemory
from bluesec_agent.offline.run_scores import load_scores
from bluesec_agent.offline.trajectories import audit_records, iter_episodes, rebuild_graph, task_id_of


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--scores", action="append", default=[])
    ap.add_argument("--practice", action="store_true", help="practice arena: scores from the trajectories")
    ap.add_argument("--kb", required=True, help="the memory file the run used")
    args = ap.parse_args()
    paths = expand(args.paths)
    scores = load_scores(expand(args.scores), paths, practice=args.practice)
    kb = ScenarioMemory.load(args.kb)
    rows = []
    for src, data in iter_episodes(paths):
        task = task_id_of(src)
        if task is None or task not in scores:
            continue
        graph = rebuild_graph(data)
        if graph is None:
            continue
        kind, hypothesis, verdict = "pipeline", "", None
        for record in audit_records(data):
            if "memory_proposal" in record and record["memory_proposal"].get("used"):
                kind, hypothesis = "AI", record["memory_proposal"].get("hypothesis", "")
            elif "memory_report" in record:
                a = record["memory_report"]
                if a.get("explore") and kind != "AI":
                    kind, hypothesis = "KB-variant", a["explore"]
                elif a.get("report") and kind == "pipeline":
                    kind = "KB-best"
            elif "finish_info" in record:
                verdict = record["finish_info"]["tool_args"]["submission"].get("verdict")
        q = float(scores[task].get("quality") or 0)
        rec = kb.recipes.get(kb.subkey(graph)) or {}
        before = rec.get("best_q") if verdict == "malicious" else rec.get("benign_best_q")
        gain = q - before if before is not None and verdict in {"malicious", "benign"} else None
        rows.append((gain, q, before, kind, verdict, kb.subkey(graph)[:70], str(hypothesis)[:160]))
    up = [r for r in rows if r[0] is not None and r[0] > 0.005]
    down = [r for r in rows if r[0] is not None and r[0] < -0.005]
    print(
        f"tasks {len(rows)}  wrong verdicts {sum(1 for r in rows if r[1] <= 0)}  "
        f"took off {len(up)}  fell {len(down)}  total Q {sum(r[1] for r in rows):.3f}"
    )
    for title, part in (("TOOK OFF", sorted(up, key=lambda r: -r[0])), ("FELL", sorted(down, key=lambda r: r[0]))):
        print(f"\n== {title}")
        for d, q, b, kind, _, sk, hyp in part:
            print(f"{d:+.3f}  Q={q:.3f} (best {b:.3f})  {kind:10} {sk}\n          {hyp}")
    print("\n== wrong verdicts")
    for _, q, _, _, v, sk, _ in rows:
        if q <= 0:
            print(f"   {v}  {sk}")


if __name__ == "__main__":
    main()
