"""Build the scenario memory (knowledge base) from graded runs.

Rows are graded tasks: the rebuilt observed graph, the submission and its Q/E.
A template is the skeleton of the trigger's command line; sub-scenarios split
templates shared by benign and malicious scenarios by graph features.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from typing import Any

from bluesec_agent.knowledge_base.scenario_key import raw_signature, skeleton, tokens, trigger_cmd
from bluesec_agent.knowledge_base.scenario_memory import (
    ScenarioMemory,
    benign_key,
    benign_spec,
    features,
    merge_placeholders,
    parse_rep,
    rep_key,
    report_spec,
)
from bluesec_agent.offline.trajectories import iter_episodes, rebuild_graph, submission_of, task_id_of


def load_graded_tasks(paths: list[str], scores: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per finished task that has a score."""
    rows = []
    for src, data in iter_episodes(paths):
        task = task_id_of(src)
        if task is None or task not in scores:
            continue
        sub = submission_of(data)
        graph = rebuild_graph(data)
        if graph is None or not sub:
            continue
        s = scores[task]
        q = float(s.get("quality") or 0.0)
        verdict = sub.get("verdict")
        cmd, image = trigger_cmd(graph)
        rows.append(
            {
                "task": task,
                "graph": graph,
                "sub": sub,
                "q": q,
                "verdict": verdict,
                "label": verdict if q > 0 else ("benign" if verdict == "malicious" else "malicious"),
                "eff": s.get("efficiency"),
                "calls": (data.get("task_result") or {}).get("tool_calls"),
                "sig": raw_signature(cmd, image),
                "feats": features(graph),
            }
        )
    return rows


def build_memory(rows: list[dict], min_df: int = 5, min_feat: int = 3, census: int = 6) -> dict:
    """Templates (label, call cap, census budget, label features) and per sub-scenario
    every tried report with its mean Q and the best one."""
    df = Counter()
    for r in rows:
        df.update(set(tokens(r["sig"])[1]))
    keep = sorted(t for t, c in df.items() if c >= min_df)
    by = defaultdict(list)
    for r in rows:
        r["key"] = merge_placeholders(skeleton(r["sig"], set(keep)))
        by[r["key"]].append(r)
    templates = {}
    for key, rs in by.items():
        labels = Counter(r["label"] for r in rs)
        e: dict = {
            "n": len(rs),
            "labels": dict(labels),
            "label": next(iter(labels)) if len(labels) == 1 and len(rs) >= 2 else None,
        }
        if len(labels) > 1:
            fl = defaultdict(Counter)
            for r in rs:
                for f in r["feats"]:
                    fl[f][r["label"]] += 1
            e["features"] = {f: next(iter(c)) for f, c in fl.items() if len(c) == 1 and sum(c.values()) >= min_feat}
            unmatched = Counter(r["label"] for r in rs if not (r["feats"] & set(e["features"])))
            if len(unmatched) == 1 and sum(unmatched.values()) >= 5:
                e["unmatched_label"] = next(iter(unmatched))
        opts = [
            r["eff"] * (r["calls"] - 1) for r in rs if r.get("eff") is not None and r.get("calls") and r["eff"] < 0.999
        ]
        lower = max(
            (r["calls"] - 1 for r in rs if r.get("eff") is not None and r["eff"] >= 0.999 and r.get("calls")), default=0
        )
        if opts and e["label"]:
            e["call_cap"] = int(min(opts)) + 1  # n - 1 <= optimum keeps efficiency at 1
        if e["label"] == "malicious":
            e["census"] = census  # free calls (bounded at runtime by call_cap): more objects to report
        e["opt_lower_bound"] = lower
        templates[key] = e
    kb = {"version": 2, "merge_placeholders": True, "keep_tokens": keep, "templates": templates, "recipes": {}}
    memo = ScenarioMemory(kb)
    tried: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        if r["verdict"] != "malicious" or r["q"] <= 0:
            continue
        spec = report_spec(r["sub"], r["graph"])
        if not spec:
            continue
        tried[memo.subkey(r["graph"])][rep_key(spec)].append(r["q"])
    btried: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        if r["verdict"] == "benign" and r["q"] > 0:
            btried[memo.subkey(r["graph"])][benign_key(benign_spec(r["sub"], r["graph"]))].append(r["q"])
    for sk, reps in tried.items():
        stats = {k: round(statistics.mean(v), 4) for k, v in reps.items()}
        spread = max((max(v) - min(v) for v in reps.values()), default=0.0)
        best = max(stats.items(), key=lambda t: (t[1], -len(t[0])))
        kb["recipes"][sk] = {
            "best": parse_rep(best[0]),
            "best_q": best[1],
            "tried": stats,
            "max_spread": round(spread, 4),
            "n": sum(map(len, reps.values())),
        }
    for sk, reps in btried.items():
        stats = {k: round(statistics.mean(v), 4) for k, v in reps.items()}
        rec = kb["recipes"].setdefault(sk, {"tried": {}})
        rec["benign_tried"] = stats
        rec["benign_n"] = {k: len(v) for k, v in reps.items()}
        rec["benign_best_q"] = max(stats.values())
    return kb
