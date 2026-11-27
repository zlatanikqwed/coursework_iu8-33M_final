"""Reusable queries over the observed graph."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

from bluesec_agent.graph.observed_graph import PROCESS_TYPES, SPAWN_RELATIONS, ObservedGraph

BUILTIN_USERS = {
    "system",
    "local service",
    "network service",
    "localsystem",
    "root",
    "trustedinstaller",
}
SYSTEM_IMAGE = re.compile(
    r"\\windows\\(system32|syswow64|winsxs|servicing|explorer\.exe)|\\program files|"
    r"\\windows\\microsoft\.net\\|^/(usr/)?s?bin/",
    re.I,
)
SUSPICIOUS_PATH = re.compile(
    r"\\(windows\\temp|temp|tmp|users\\public|programdata|appdata|perflogs|"
    r"\$recycle\.bin|windows\\tasks)\\|^/(tmp|var/tmp|dev/shm)/",
    re.I,
)


def is_private_ip(ip: str | None) -> bool | None:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    # RFC 5737 TEST-NETs (192.0.2/24, 198.51.100/24, 203.0.113/24) are flagged as
    # "private" by ipaddress, but scenarios use them as internet addresses.
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        if addr in ipaddress.ip_network(net):
            return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def is_builtin_user(user: str | None) -> bool:
    if not user:
        return True
    name = user.split("\\")[-1].strip().lower()
    return name in BUILTIN_USERS or name.endswith("$")


def process_tree(graph: ObservedGraph, seeds: Iterable[str]) -> set[str]:
    """Seed processes plus every observed descendant (by edge or by parent pid)."""
    procs = {s for s in seeds if graph.etype(s) in PROCESS_TYPES}
    frontier = list(procs)
    while frontier:
        nid = frontier.pop()
        children = {r["target_id"] for r in graph.out(nid, SPAWN_RELATIONS)}
        p = graph.props(nid)
        for cid, ent in graph.entities.items():
            cp = ent.get("properties") or {}
            if (
                ent.get("type") in PROCESS_TYPES
                and p.get("pid") is not None
                and cp.get("parent_pid") == p.get("pid")
                and ent.get("host_id") == graph.entities.get(nid, {}).get("host_id")
                and str(cp.get("start_time", "")) >= str(p.get("start_time", ""))
            ):
                children.add(cid)
        for cid in children - procs:
            if graph.etype(cid) in PROCESS_TYPES:
                procs.add(cid)
                frontier.append(cid)
    return procs
