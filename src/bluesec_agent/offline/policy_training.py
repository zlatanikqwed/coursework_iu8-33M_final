"""Fit the learned report policy: one value per role|kind for ALL scenarios.

    Q(task) = scenario effect + sum_items w[role|kind]

The scenario effect is removed by demeaning inside each scenario (fixed effects),
so only differences between reports of the SAME scenario teach the weights; the
weights carry no scenario key and apply to unseen scenarios. Quality is measured
by leave-template-out cross-validation: weights fitted without a whole template
are tested on it.
"""

from __future__ import annotations

import itertools
import statistics
import zlib
from collections import Counter, defaultdict

import numpy as np

from bluesec_agent.knowledge_base.scenario_memory import ScenarioMemory
from bluesec_agent.offline.memory_builder import build_memory
from bluesec_agent.report.learned_policy import ReportPolicy, policy_roles, report_features


def prepare(rows: list[dict]) -> list[dict]:
    """Malicious tasks with a correct verdict (Q > 0): only their reports carry signal."""
    memo = ScenarioMemory(build_memory([dict(r) for r in rows], census=6))  # grouping only
    out = []
    for r in rows:
        if r["verdict"] != "malicious" or r["q"] <= 0:
            continue
        roles = policy_roles(r["graph"])
        out.append(
            {
                **r,
                "roles": roles,
                "f": report_features(r["sub"], r["graph"], roles),
                "template": memo.key(r["graph"]),
                "fe": (r.get("arena", ""), memo.subkey(r["graph"])),
            }
        )
    return out


def fit(rows: list[dict], alpha: float) -> dict[str, float]:
    vocab = sorted({k for r in rows for k in r["f"]})
    idx = {k: i for i, k in enumerate(vocab)}
    X = np.zeros((len(rows), len(vocab)))
    y = np.array([r["q"] for r in rows], dtype=float)
    for i, r in enumerate(rows):
        for k, v in r["f"].items():
            X[i, idx[k]] = v
    groups: dict = defaultdict(list)
    for i, r in enumerate(rows):
        groups[r["fe"]].append(i)
    for ids in groups.values():  # within-scenario demeaning = fixed effects
        X[ids] -= X[ids].mean(0)
        y[ids] -= y[ids].mean()
    # ridge, closed form (no sklearn needed at run time)
    w = np.linalg.solve(X.T @ X + alpha * np.eye(len(vocab)), X.T @ y)
    return dict(zip(vocab, map(float, w), strict=False))


def support(rows: list[dict]) -> tuple[Counter, Counter]:
    n, subs = Counter(), defaultdict(set)
    for r in rows:
        for k in r["f"]:
            n[k] += 1
            subs[k].add(r["fe"])
    return n, Counter({k: len(v) for k, v in subs.items()})


def policy_from(rows: list[dict], alpha: float, min_support: int, margin: float) -> ReportPolicy:
    n, _ = support(rows)
    return ReportPolicy({"weights": fit(rows, alpha), "support": dict(n), "min_support": min_support, "margin": margin})


def evaluate(test: list[dict], pol: ReportPolicy) -> dict:
    """On held-out scenarios: (1) does the policy rank tried reports right, (2) what Q
    would the report it BUILDS get (known exactly when that report was tried before)."""
    by: dict = defaultdict(list)
    for r in test:
        by[r["fe"]].append(r)
    agree = tot = 0
    regrets, rand_regrets, built, built_vs_sub, matched = [], [], [], [], 0
    sc = lambda f: sum(pol.weights.get(k, 0.0) * v for k, v in f.items())  # noqa: E731
    for rs in by.values():
        reps: dict = defaultdict(list)
        for r in rs:
            reps[tuple(sorted(r["f"].items()))].append(r["q"])
        tried = {k: statistics.mean(v) for k, v in reps.items()}
        # built report
        arts, _ = pol.build(rs[0]["graph"])
        key = tuple(sorted(report_features({"ir_artifacts": arts}, rs[0]["graph"], rs[0]["roles"]).items()))
        if key in tried:
            matched += 1
            built.append(tried[key])
            built_vs_sub.append(tried[key] - statistics.mean(r["q"] for r in rs))
        if len(tried) < 2:
            continue
        items = list(tried.items())
        for (k1, q1), (k2, q2) in itertools.combinations(items, 2):
            if abs(q1 - q2) < 0.005:
                continue
            tot += 1
            agree += (sc(dict(k1)) - sc(dict(k2))) * (q1 - q2) > 0
        best = max(tried.values())
        regrets.append(best - max(items, key=lambda t: sc(dict(t[0])))[1])
        rand_regrets.append(best - statistics.mean(tried.values()))
    return {
        "pairs": tot,
        "agree": agree,
        "regret": regrets,
        "rand_regret": rand_regrets,
        "built_q": built,
        "built_minus_submitted": built_vs_sub,
        "matched": matched,
        "subs": len(by),
    }


def cross_validate(rows: list[dict], alpha: float, min_support: int, margin: float, k: int = 5) -> dict:
    templates = sorted({r["template"] for r in rows})
    fold_of = {t: i % k for i, t in enumerate(sorted(templates, key=lambda t: zlib.crc32(t.encode())))}
    acc: dict = defaultdict(list)
    pairs = agree = matched = subs = 0
    for f in range(k):
        train = [r for r in rows if fold_of[r["template"]] != f]
        test = [r for r in rows if fold_of[r["template"]] == f]
        if not train or not test:
            continue
        e = evaluate(test, policy_from(train, alpha, min_support, margin))
        pairs += e["pairs"]
        agree += e["agree"]
        matched += e["matched"]
        subs += e["subs"]
        for key in ("regret", "rand_regret", "built_q", "built_minus_submitted"):
            acc[key] += e[key]
    m = lambda v: round(statistics.mean(v), 4) if v else None  # noqa: E731
    return {
        "alpha": alpha,
        "pair_accuracy": round(agree / max(pairs, 1), 3),
        "pairs": pairs,
        "regret": m(acc["regret"]),
        "random_regret": m(acc["rand_regret"]),
        "built_report_matched": f"{matched}/{subs}",
        "built_report_q": m(acc["built_q"]),
        "built_minus_mean_submitted": m(acc["built_minus_submitted"]),
    }
