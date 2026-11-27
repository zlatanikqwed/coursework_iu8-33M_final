"""Breadth-first exploration around the trigger after the harvest.

Used for scenarios the scenario memory marks as malicious: the verdict is then
fixed, so a few extra lookups can only add response targets to the report. It
opens unopened relation endpoints and runs one search per opened process, file
or script, nearest first, up to ``budget`` calls. Rewards are never read.
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Callable
from typing import Any

from bluesec_agent.graph.observed_graph import ObservedGraph

PROCESS_TYPES = {"windows_process", "linux_process", "process"}


def _distances(graph: ObservedGraph, seeds: list[str]) -> dict[str, int]:
    adj: dict[str, set[str]] = {}
    for rel in graph.relations.values():
        s, t = rel.get("source_id"), rel.get("target_id")
        if isinstance(s, str) and isinstance(t, str):
            adj.setdefault(s, set()).add(t)
            adj.setdefault(t, set()).add(s)
    dist = {s: 0 for s in seeds}
    q = deque(seeds)
    while q:
        cur = q.popleft()
        for nxt in adj.get(cur, ()):
            if nxt not in dist:
                dist[nxt] = dist[cur] + 1
                q.append(nxt)
    return dist


_SKIP_VIA = {"hosts", "logged_on_to"}
_VIA_PRIORITY = {
    "win_process_create": 0,
    "wrote_file": 0,
    "executed_file": 0,
    "contained_attachment": 0,
    "deleted_registry_key": 0,
    "runs_process": 1,
    "executed_script": 1,
    "deleted_file": 1,
    "read_file": 1,
    "opened_handle": 2,
    "msi_install_completed": 2,
    "accepted_connection_from": 2,
    "parent_of": 2,
}
_SEARCHABLE = PROCESS_TYPES | {
    "windows_file",
    "linux_file",
    "archive_file",
    "powershell_script",
    "email",
    "registry_key",
}


async def census(
    session: Any,
    graph: ObservedGraph,
    budget: int,
    available_tools: set[str],
    on_evidence: Callable[[str, dict[str, Any], Any], None],
    max_depth: int = 4,
) -> tuple[int, Any]:
    """Breadth-first exploration. Returns (calls made, terminal task_result or None)."""
    seeds = [t for t in graph.trigger_ids if isinstance(t, str)]
    done: set[tuple[str, str]] = set()
    calls = 0
    while calls < budget:
        dist = _distances(graph, seeds)
        cands: list[tuple[int, int, str, dict[str, Any]]] = []
        # 1. relation endpoints never opened (by productive relation types)
        for rel in graph.relations.values():
            via = str(rel.get("type"))
            if via in _SKIP_VIA or "get_entity" not in available_tools:
                continue
            for end in (rel.get("source_id"), rel.get("target_id")):
                if isinstance(end, str) and end not in graph.entities:
                    d = dist.get(end, 99)
                    if d <= max_depth:
                        cands.append(
                            (
                                d,
                                _VIA_PRIORITY.get(via, 3),
                                "get_entity",
                                {"entity_id": end, "reasoning": f"census d={d} open endpoint of {via}"},
                            )
                        )
        # 2. one search per opened process / file / script: its relations with
        #    endpoint ids in one call (instead of one get_relation per relation)
        for eid, ent in graph.entities.items():
            d = dist.get(eid, 99)
            if ent.get("type") in _SEARCHABLE and d <= max_depth - 1 and "search" in available_tools:
                cands.append(
                    (
                        d + 1,
                        4,
                        "search",
                        {"query": eid, "page_id": 1, "reasoning": f"census d={d} search {ent.get('type')}"},
                    )
                )
        cands = [c for c in cands if (c[2], json.dumps(c[3].get("entity_id") or c[3].get("query"))) not in done]
        if not cands:
            break
        cands.sort(key=lambda c: (c[0], c[1]))
        _d, _p, tool, args = cands[0]
        done.add((tool, json.dumps(args.get("entity_id") or args.get("query"))))
        response = await session.call_tool(tool, args)
        calls += 1
        on_evidence(tool, args, response)
        if getattr(response, "task_result", None) is not None:
            return calls, response.task_result
    return calls, None
