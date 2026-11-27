"""Rebuild every number and figure of analysis/REPORT.md from data/ (run archive).

python tools/download_data.py --url <archive>      # once
python analysis/make_figures.py                     # -> analysis/figures/*.png, analysis/results.json
"""

from __future__ import annotations

import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from loguru import logger  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src")]
logger.remove()

from bluesec_agent.offline.memory_builder import load_graded_tasks  # noqa: E402
from bluesec_agent.offline.run_scores import _pdf_text, parse_scores_text, scores_from_trajectories  # noqa: E402
from bluesec_agent.offline.trajectories import audit_records, iter_episodes, task_id_of  # noqa: E402

DATA, OUT = ROOT / "data", ROOT / "analysis" / "figures"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

# light chart theme (validated categorical order: blue, orange, aqua, yellow, magenta, green, violet)
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2"]
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
NEG, POS = "#ec4647", "#257de0"
plt.rcParams.update(
    {
        "font.size": 10,
        "axes.edgecolor": INK2,
        "axes.labelcolor": INK,
        "xtick.color": INK2,
        "ytick.color": INK2,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.color": GRID,
        "grid.linewidth": 0.8,
        "axes.axisbelow": True,
        "figure.dpi": 120,
        "savefig.bbox": "tight",
    }
)

STAGES = [  # (label, test on run folder name) in chronological order of the project
    ("ранние версии (до v33)", lambda n: n == "?"),
    ("v33", lambda n: n.startswith("runs_v33")),
    ("v33 + отчет/пивоты", lambda n: n.startswith(("runs_toggle", "runs_cite", "runs_pivot", "runs_closed_gen"))),
    ("census-зонды", lambda n: n.startswith("runs_cprobe")),
    ("память сценариев (KB)", lambda n: n.startswith("runs_kb")),
    ("v63: общая политика", lambda n: n.startswith("runs_v63")),
]


def stage_of(name: str) -> str:
    return next((label for label, test in STAGES if test(name)), "прочее")


def closed_runs() -> list[dict]:
    folder_of = {d.name: d.parent.name for d in (DATA / "runs").glob("*/*") if d.is_dir()}
    out = []
    for pdf in sorted((DATA / "run_pages").glob("*.pdf")):
        text = _pdf_text(pdf)
        scores = parse_scores_text(text)
        run_id = re.findall(UUID, text)[0]
        day, month, year, clock = re.search(r"(\d\d)\.(\d\d)\.(\d{4}), (\d\d:\d\d)", text).groups()
        stamp = f"{year}-{month}-{day} {clock}"  # print time of the run page: orders the runs
        name = folder_of.get(run_id, "?")
        out.append(
            {
                "page": pdf.stem,
                "run_id": run_id,
                "folder": name,
                "stage": stage_of(name),
                "printed": stamp,
                "scores": scores,
                "total": sum(v["score"] for v in scores.values()),
            }
        )
    return sorted(out, key=lambda r: r["printed"])


def fig_progress(runs: list[dict]) -> None:
    fig, ax = plt.subplots(figsize=(10, 4.2))
    labels = [s for s, _ in STAGES]
    for i, label in enumerate(labels):
        xs = [k for k, r in enumerate(runs) if r["stage"] == label]
        ax.scatter(
            xs,
            [runs[k]["total"] for k in xs],
            s=38,
            color=SERIES[i],
            label=label,
            edgecolor="white",
            linewidth=1.2,
            zorder=3,
        )
    best, cur = [], 0.0
    for r in runs:
        cur = max(cur, r["total"])
        best.append(cur)
    ax.step(range(len(runs)), best, where="post", color=INK2, linewidth=1.2, linestyle="--", label="лучший на момент")
    top = max(range(len(runs)), key=lambda k: runs[k]["total"])
    ax.annotate(
        f"{runs[top]['total']:.2f}", (top, runs[top]["total"]), xytext=(-28, 8), textcoords="offset points", color=INK
    )
    ax.set_xlabel("закрытые прогоны в порядке времени (40 задач каждый)")
    ax.set_ylabel("сумма Q×E, из 40")
    ax.set_ylim(0, 27)
    ax.legend(frameon=False, fontsize=8.5, loc="lower right")
    ax.set_title("Закрытая арена: итог прогона", loc="left", color=INK)
    fig.savefig(OUT / "01_closed_runs_progress.png")
    plt.close(fig)


def fig_verdict_errors(runs: list[dict], tasks: dict[str, dict]) -> dict:
    fp, fn, unknown = [], [], []
    for r in runs:
        wrong = [t for t, v in r["scores"].items() if v["quality"] == 0]
        verdicts = [tasks.get(t, {}).get("verdict") for t in wrong]
        fp.append(sum(v == "malicious" for v in verdicts))
        fn.append(sum(v == "benign" for v in verdicts))
        unknown.append(len(wrong) - fp[-1] - fn[-1])
        r["false_positive"], r["false_negative"], r["q_zero"] = fp[-1], fn[-1], len(wrong)
    fig, ax = plt.subplots(figsize=(10, 3.4))
    x = range(len(runs))
    ax.bar(x, fn, width=0.8, color=SERIES[1], label="пропуск атаки (ответ benign)", edgecolor="white", linewidth=1)
    ax.bar(
        x,
        fp,
        width=0.8,
        bottom=fn,
        color=SERIES[0],
        label="ложная тревога (ответ malicious)",
        edgecolor="white",
        linewidth=1,
    )
    ax.bar(
        x,
        unknown,
        width=0.8,
        bottom=[a + b for a, b in zip(fn, fp, strict=True)],
        color="#c3c3c3",
        label="нет траектории или отчета (ранние версии, сбой прогона)",
        edgecolor="white",
        linewidth=1,
    )
    ax.set_xlabel("закрытые прогоны в порядке времени")
    ax.set_ylabel("задач с Q = 0")
    ax.set_ylim(0, 40)
    ax.legend(frameon=False, fontsize=8.5)
    ax.set_title("Неверные вердикты по прогонам", loc="left", color=INK)
    fig.savefig(OUT / "02_verdict_errors.png")
    plt.close(fig)
    return {"false_positive": sum(fp), "false_negative": sum(fn), "unknown": sum(unknown)}


def fig_quality_efficiency(runs: list[dict]) -> dict:
    labels = [s for s, _ in STAGES]
    stats = {}
    for label in labels:
        vals = [v for r in runs if r["stage"] == label for v in r["scores"].values()]
        if vals:
            stats[label] = {
                "runs": sum(r["stage"] == label for r in runs),
                "mean_q": statistics.mean(v["quality"] for v in vals),
                "mean_e": statistics.mean(v["efficiency"] for v in vals),
                "mean_total": statistics.mean(r["total"] for r in runs if r["stage"] == label),
            }
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.6), sharey=True)
    names = list(stats)
    for ax, key, title in ((axes[0], "mean_q", "среднее качество Q"), (axes[1], "mean_e", "средняя эффективность E")):
        vals = [stats[n][key] for n in names]
        ax.barh(range(len(names)), vals, color=[SERIES[labels.index(n)] for n in names], height=0.6)
        for i, v in enumerate(vals):
            ax.text(v + 0.01, i, f"{v:.3f}", va="center", color=INK, fontsize=9)
        ax.set_xlim(0, 1.1)
        ax.set_title(f"{title} на задачу", loc="left", color=INK)
        ax.grid(axis="y", visible=False)
    axes[0].set_yticks(range(len(names)), names)
    axes[0].invert_yaxis()
    fig.savefig(OUT / "03_quality_vs_efficiency.png")
    plt.close(fig)
    return stats


def fig_policy_weights() -> dict:
    pol = json.loads((DATA / "kb" / "report_policy.json").read_text(encoding="utf-8"))
    items = [(k, w) for k, w in pol["weights"].items() if pol["support"].get(k, 0) >= pol["min_support"]]
    items.sort(key=lambda t: t[1])
    items = items[:8] + items[-12:] if len(items) > 20 else items
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.barh(range(len(items)), [w for _, w in items], color=[POS if w > 0 else NEG for _, w in items], height=0.65)
    ax.set_yticks(range(len(items)), [k for k, _ in items], fontsize=8.5)
    ax.axvline(0, color=INK2, linewidth=0.8)
    ax.set_xlabel("вклад в Q, если пункт включен в отчет (внутри сценария)")
    ax.set_title("Обученная политика отчета: роль|вид артефакта", loc="left", color=INK)
    ax.grid(axis="y", visible=False)
    fig.savefig(OUT / "04_policy_weights.png")
    plt.close(fig)
    return {
        "cv": pol["cv"],
        "chosen_alpha": pol["chosen_alpha"],
        "tasks": pol["tasks"],
        "positive": sum(w > 0 for _, w in pol["weights"].items()),
        "weights": len(pol["weights"]),
    }


def memory_ceiling(runs: list[dict], tasks: dict[str, dict]) -> list[dict]:
    """For each v63 run: what it would score if every scenario got the best result ever seen for it."""
    by_sig: dict[str, list[tuple[float, float]]] = defaultdict(list)
    for t in tasks.values():
        by_sig[t["sig"]].append((t["q"], t["eff"] or 0.0))
    out = []
    for r in runs:
        if r["stage"] != "v63: общая политика":
            continue
        got = ceiling = 0.0
        for tid, v in r["scores"].items():
            got += v["score"]
            sig = tasks.get(tid, {}).get("sig")
            ceiling += max([q * e for q, e in by_sig.get(sig, [])] + [v["score"]])
        out.append({"page": r["page"], "total": round(got, 3), "best_seen": round(ceiling, 3)})
    fig, ax = plt.subplots(figsize=(7, 3.2))
    x = range(len(out))
    ax.bar([i - 0.2 for i in x], [o["total"] for o in out], width=0.38, color=SERIES[0], label="прогон")
    ax.bar(
        [i + 0.2 for i in x],
        [o["best_seen"] for o in out],
        width=0.38,
        color=SERIES[2],
        label="лучший результат по каждому сценарию за всю историю",
    )
    for i, o in enumerate(out):
        ax.text(i - 0.2, o["total"] + 0.3, f"{o['total']:.2f}", ha="center", fontsize=8.5, color=INK)
        ax.text(i + 0.2, o["best_seen"] + 0.3, f"{o['best_seen']:.2f}", ha="center", fontsize=8.5, color=INK)
    ax.set_xticks(list(x), [o["page"] for o in out])
    ax.set_ylim(0, 30)
    ax.set_ylabel("сумма Q×E")
    ax.legend(frameon=False, fontsize=8.5, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=1)
    ax.set_title("Прогоны v63 и потолок «идеальной памяти»", loc="left", color=INK)
    ax.grid(axis="x", visible=False)
    fig.savefig(OUT / "05_v63_vs_memory_ceiling.png")
    plt.close(fig)
    return out


def intermediate_reward_vs_quality() -> dict:
    """Practice arena: does the per-call runtime reward predict the final Q?"""
    practice = scores_from_trajectories([str(p) for p in (DATA / "runs").iterdir()])
    xs, ys, nonzero = [], [], Counter()
    for src, data in iter_episodes([str(p) for p in (DATA / "runs").iterdir()]):
        task = task_id_of(src)
        if task not in practice:
            continue
        rewards = [
            float(a.get("runtime_reward") or 0)
            for a in audit_records(data)
            if "runtime_reward" in a and "finish_info" not in a
        ]
        if not rewards:
            continue
        xs.append(sum(rewards))
        ys.append(float(practice[task]["quality"] or 0))
        nonzero[sum(r > 0 for r in rewards) > 0] += 1
    corr = statistics.correlation(xs, ys) if len(xs) > 2 else float("nan")
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.scatter(xs, ys, s=10, alpha=0.35, color=SERIES[0], edgecolor="none")
    ax.set_xlabel("сумма промежуточных наград за вызовы (без finish)")
    ax.set_ylabel("итоговое Q задачи")
    ax.set_title(f"Практика: промежуточная награда и Q (r = {corr:.2f}, n = {len(xs)})", loc="left", color=INK)
    fig.savefig(OUT / "06_intermediate_reward_vs_q.png")
    plt.close(fig)
    return {"tasks": len(xs), "pearson_r": round(corr, 3), "tasks_with_any_positive_reward": nonzero[True]}


def main() -> None:
    if not (DATA / "runs").exists():
        sys.exit("no data/runs: run `python tools/download_data.py` first")
    OUT.mkdir(parents=True, exist_ok=True)
    runs = closed_runs()
    all_scores = {t: v for r in runs for t, v in r["scores"].items()}
    tasks = {r["task"]: r for r in load_graded_tasks([str(p) for p in (DATA / "runs").iterdir()], all_scores)}
    fig_progress(runs)
    errors = fig_verdict_errors(runs, tasks)
    results = {
        "closed_runs": [
            {k: r[k] for k in ("printed", "page", "folder", "stage", "q_zero", "false_positive", "false_negative")}
            | {"total": round(r["total"], 3)}
            for r in runs
        ],
        "verdict_errors": errors,
        "stages": fig_quality_efficiency(runs),
        "policy": fig_policy_weights(),
        "v63_ceiling": memory_ceiling(runs, tasks),
        "intermediate_reward": intermediate_reward_vs_quality(),
    }
    (ROOT / "analysis" / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in results.items() if k != "closed_runs"}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
