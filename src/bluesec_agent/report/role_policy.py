"""Role policy: deterministic report rules by entity role; the verdict is never changed.

Weights were learned from closed-arena runs with per-scenario fixed effects and
were consistent in sign across specifications. Roles are graph positions, never
scenario names, so the rules transfer to unseen scenarios.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from bluesec_agent.graph.observed_graph import USER_TYPES, ObservedGraph
from bluesec_agent.graph.queries import process_tree
from bluesec_agent.graph.roles import candidate_roles, ip_from
from bluesec_agent.report.report_completion import _unique_actions

_BENIGN_DROP_RELATIONS = frozenset({"win_process_create", "parent_of", "logged_on_to", "accepted_connection_from"})


def _chain_peer_ips(graph: ObservedGraph) -> set[str]:
    """IPs that causally touch the trigger chain: logon sources and connection peers."""
    procs = process_tree(graph, graph.trigger_ids) or set(graph.trigger_ids)
    ips: set[str] = set()
    for rel in graph.relations.values():
        if rel.get("type") == "logged_on_to":
            props = {**(rel.get("properties") or {}), **(rel.get("logon_properties") or {})}
            ip = ip_from(props, ("source_ip", "ip_address", "src_ip"))
            if ip:
                ips.add(ip)
        if rel.get("source_id") in procs and rel.get("type") in {
            "connected_to",
            "accepted_connection_from",
            "sent_data_to",
            "received_data_from",
        }:
            ip = ip_from(
                graph.props(str(rel.get("target_id"))),
                ("dst_ip", "destination_ip", "remote_ip", "src_ip", "source_ip"),
            )
            if ip:
                ips.add(ip)
    return ips


GENERIC_GROUPS = frozenset(
    {
        "administrators",
        "users",
        "domain users",
        "everyone",
        "authenticated users",
        "builtin\\administrators",
        "builtin\\users",
        "remote desktop users",
    }
)


def legitimising_groups(props: dict[str, Any]) -> list[str]:
    """Group memberships that describe an authorised role (not generic built-ins)."""
    raw = props.get("group_memberships")
    if isinstance(raw, str):
        raw = [g.strip(" '\"") for g in raw.strip("[]").split(",")]
    groups = [str(g) for g in raw or [] if str(g).strip()]
    meaningful = [g for g in groups if g.casefold() not in GENERIC_GROUPS]
    return meaningful


def apply_role_policy(submission: dict[str, Any], graph: ObservedGraph) -> dict[str, Any]:
    """Deterministic report rules by entity role; the verdict is never changed."""
    roles = candidate_roles(graph)
    role_of: dict[str, str] = {}
    for role, ids in roles.items():
        for nid in ids:
            role_of.setdefault(nid, role)
    result = deepcopy(submission)
    if result.get("verdict") == "malicious":
        drop = {
            ("script", "file_observed"),
            ("script", "artifact_observed"),
            ("written_file", "cleanup_to_verify"),
            ("external_conn", "network_block"),
        }
        arts = [
            a
            for a in result.get("ir_artifacts") or []
            if (role_of.get(a.get("entity_id")), a.get("kind")) not in drop
            and role_of.get(a.get("entity_id")) != "deleted_file"
        ]
        peer_ips = _chain_peer_ips(graph)
        for hid in roles.get("internal_peer_host", []):
            if ip_from(graph.props(hid), ("ip", "ip_address")) in peer_ips:
                arts.append({"entity_id": hid, "kind": "host_to_isolate"})
        for hid in roles.get("external_host", [])[:2]:
            arts.append({"entity_id": hid, "kind": "network_block"})
        result["ir_artifacts"] = _unique_actions(arts)[:8]
    elif result.get("verdict") == "benign":
        kept = []
        for ev in result.get("legitimacy_evidence") or []:
            if ev.get("anchor") == "relation":
                rel = graph.relations.get(str(ev.get("relation_id"))) or {}
                if rel.get("type") in _BENIGN_DROP_RELATIONS:
                    continue
                kept.append(ev)
                continue
            nid = str(ev.get("entity_id"))
            role = role_of.get(nid)
            etype = graph.etype(nid)
            fields = [f for f in ev.get("property_fields") or [] if f != "script_text"]
            # Host citations (-0.02..-0.04 each) and written/read files never
            # legitimise an operation; the actor user is re-added below.
            if etype in {"host", "windows_file", "archive_file"} or not fields:
                continue
            if role in {"trigger_host", "trigger_process", "trigger_user"}:
                continue
            if role == "child_process" and "cmdline" in fields:
                continue
            if etype in USER_TYPES and not legitimising_groups(graph.props(nid)):
                continue
            kept.append({**ev, "property_fields": fields})
        cited = {ev.get("entity_id") for ev in kept}
        for uid in roles.get("trigger_user", [])[:1]:
            # The actor's role (group membership) is the strongest single
            # citation (+0.12..+0.16).  Built-in/generic groups prove nothing
            # (local Administrator cited: -0.12), so such accounts are not cited.
            if legitimising_groups(graph.props(uid)):
                kept.insert(0, {"anchor": "entity", "entity_id": uid, "property_fields": ["group_memberships"]})
        for uid in roles.get("group_changed_user", [])[:2]:
            if uid not in cited and graph.props(uid).get("username"):
                kept.append({"anchor": "entity", "entity_id": uid, "property_fields": ["username"]})
        result["legitimacy_evidence"] = kept[:4]
    return result
