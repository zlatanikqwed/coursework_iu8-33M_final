"""Scoping calls after a malicious verdict: a few lookups around the attacker's processes,
so the response covers the blast radius."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.graph.queries import is_builtin_user, is_private_ip, process_tree

CRED_IN_CMDLINE = re.compile(
    r"(?:-u|/user:|-user|-credential|-username|/u:)\s*['\"]?([A-Za-z0-9_.-]+\\[A-Za-z0-9_.$-]+)",
    re.I,
)
WELL_KNOWN_LOGONS = {"0x3e7", "0x3e4", "0x3e5", "0x0"}
REMOTE_PARENTS = re.compile(r"wsmprovhost|psexesvc|wmiprvse|winrshost|sshd|w3wp|services\.exe", re.I)


def scoping_pivots(
    graph: ObservedGraph,
    seed_processes: Iterable[str],
    done: set[str],
    *,
    max_relations_per_process: int = 6,
) -> list[tuple[str, dict[str, Any], str]]:
    """Next calls that fill missing *response* categories of a malicious case.

    Every pivot is adjacent to an attacker-controlled process (or is a targeted
    search for an identity/host it already references), so it should be a
    relevant call for the efficiency metric rather than background enumeration.
    ``done`` holds keys of pivots already executed (``tool:arg``).
    """
    seeds = list(seed_processes) or list(graph.trigger_ids)
    procs = process_tree(graph, seeds)
    users = graph.users_by_name()
    host_ip = graph.hosts_by_ip()
    out: list[tuple[int, str, dict[str, Any], str]] = []

    def want(prio: int, tool: str, args: dict[str, Any], why: str) -> None:
        key = f"{tool}:{next(iter(args.values()))}"
        if key not in done and all(f"{t}:{next(iter(a.values()))}" != key for _, t, a, _ in out):
            out.append((prio, tool, args, why))

    resolved_users = {
        str(graph.props(pid).get("user", "")).lower() for pid in procs if any(graph.inc(pid, {"runs_process"}))
    } | set(users)
    for pid in sorted(procs):
        ent = graph.entities.get(pid) or {}
        p = ent.get("properties") or {}
        rel_ids = ent.get("relation_ids") or {}
        incoming, outgoing = rel_ids.get("incoming") or [], rel_ids.get("outgoing") or []
        # (1) who ran it: runs_process / parent edge is among the incoming relations.
        user = str(p.get("user") or "").lower()
        if not is_builtin_user(user) and user not in resolved_users and user.split("\\")[-1] not in resolved_users:
            resolved_users.add(user)  # one account lookup per identity, not per process
            for rid in incoming[:3]:
                if rid not in graph.relations:
                    want(1, "get_relation", {"relation_id": rid}, "identify actor account")
        # (2) consequences of attacker processes.
        for rid in outgoing[:max_relations_per_process]:
            if rid not in graph.relations:
                want(2, "get_relation", {"relation_id": rid}, "attacker process consequence")
        for rel in graph.out(pid):
            tid = rel["target_id"]
            if tid not in graph.entities and rel.get("type") not in {"hosts"}:
                want(2, "get_entity", {"entity_id": tid}, f"inspect {rel.get('type')} target")
        # (3) credentials typed on the command line.
        for match in CRED_IN_CMDLINE.finditer(str(p.get("cmdline") or "")):
            name = match.group(1).lower()
            if name not in users and name.split("\\")[-1] not in users:
                want(
                    3,
                    "search",
                    {
                        "query": match.group(1).split("\\")[-1],
                        "scope": {"kind": "entity", "type": "windows_user"},
                    },
                    "credential exposed on command line",
                )
        # (4) source of a remote session (WinRM/PsExec/WMI/web): follow the logon id.
        if REMOTE_PARENTS.search(str(p.get("parent_image") or "")) and p.get("logon_id"):
            if len(str(p["logon_id"])) >= 5 and str(p["logon_id"]).lower() not in WELL_KNOWN_LOGONS:
                want(4, "search", {"query": str(p["logon_id"])}, "remote session origin")
    # (5) internal peers of attacker connections that are not yet mapped to hosts.
    for pid in procs:
        for rel in list(graph.out(pid, {"connected_to", "accepted_connection_from"})):
            cp = graph.props(rel["target_id"])
            peer = cp.get("src_ip") if rel["type"] == "accepted_connection_from" else cp.get("dst_ip")
            if peer and is_private_ip(peer) and peer not in host_ip:
                want(
                    5,
                    "search",
                    {"query": peer, "scope": {"kind": "entity", "type": "host"}},
                    "map lateral-movement peer to a host",
                )
    out.sort(key=lambda item: item[0])
    return [(tool, args, why) for _, tool, args, why in out]


def pivot_key(tool: str, args: dict[str, Any]) -> str:
    return f"{tool}:{next(iter(args.values()))}"
