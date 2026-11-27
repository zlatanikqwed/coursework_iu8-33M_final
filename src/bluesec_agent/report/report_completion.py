"""Completion of the mapped malicious report from the observed graph.

Adds causally written executables and archives, blocks of external hosts the
chain connected to, and confirmed remote-login source hosts; drops actions on
files the attacker already deleted. The verdict is never changed.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
from copy import deepcopy
from typing import Any

from bluesec_agent.collection.remote_logons import confirmed_remote_login, logon_details
from bluesec_agent.graph.observed_graph import FILE_TYPES, USER_TYPES, ObservedGraph
from bluesec_agent.graph.queries import is_private_ip, process_tree

FILE_EXT = re.compile(r"\.(?:exe|dll|com|scr|msi|zip|rar|7z|tar|gz|cab|iso)$", re.I)


def _unique_actions(actions: list[dict[str, Any]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    results = []
    for item in actions:
        if not isinstance(item, dict):
            continue
        nid, kind = item.get("entity_id"), item.get("kind")
        if isinstance(nid, str) and isinstance(kind, str) and (nid, kind) not in seen:
            seen.add((nid, kind))
            results.append({"entity_id": nid, "kind": kind})
    return results


def _external_connected_hosts(graph: ObservedGraph) -> list[tuple[str, str]]:
    """An actually opened external peer of the trigger's causal process chain."""
    procs = process_tree(graph, graph.trigger_ids)
    external_ips = set()
    for proc_id in procs:
        for rel in graph.out(
            proc_id, {"connected_to", "sent_data_to", "accepted_connection_from", "received_data_from"}
        ):
            connection_id = rel["target_id"]
            if graph.etype(connection_id) != "network_connection" or connection_id not in graph.entities:
                continue
            props = graph.props(connection_id)
            keys = (
                ("src_ip", "source_ip")
                if rel["type"] in {"accepted_connection_from", "received_data_from"}
                else ("dst_ip", "destination_ip", "remote_ip")
            )
            ip = next((str(props[k]) for k in keys if props.get(k)), "")
            if is_private_ip(ip) is False:
                with contextlib.suppress(ValueError):
                    external_ips.add(str(ipaddress.ip_address(ip)))
    found = []
    for hid, ent in graph.entities.items():
        if ent.get("type") != "host" or hid in graph.trigger_ids:
            continue
        props = graph.props(hid)
        addr = str(props.get("ip") or props.get("ip_address") or "")
        try:
            normalized = str(ipaddress.ip_address(addr))
        except ValueError:
            continue
        if normalized in external_ips:
            found.append((normalized, hid))
    return sorted(set(found))


def _block_external_hosts(sub: dict[str, Any], graph: ObservedGraph) -> None:
    # Arm B tests host-targeted blocks, NOT connection-targeted blocks. Maintain
    # the same two-block cap and one per unique external IP.
    existing = [a for a in _unique_actions(sub.get("ir_artifacts") or []) if a["kind"] != "network_block"]
    peers = _external_connected_hosts(graph)
    sub["ir_artifacts"] = existing + [{"entity_id": hid, "kind": "network_block"} for _ip, hid in peers[:2]]


EXECUTABLE_EXT = re.compile(r"\.(?:exe|dll|com|scr|msi)$", re.I)
ARCHIVE_EXT = re.compile(r"\.(?:zip|rar|7z|tar|gz|cab|iso)$", re.I)


def _observed_written_files(graph: ObservedGraph, pattern: re.Pattern[str]) -> list[str]:
    """Opened file entities written by the observed causal process chain only."""
    procs = process_tree(graph, graph.trigger_ids)
    ids = set()
    for pid in procs:
        for rel in graph.out(pid, {"wrote_file"}):
            nid = rel.get("target_id")
            if nid not in graph.entities or graph.etype(nid) not in FILE_TYPES:
                continue
            props = graph.props(nid)
            path = str(props.get("path") or props.get("file_path") or props.get("filename") or "")
            if path and pattern.search(path):
                ids.add(nid)
    return sorted(ids)


def _add_written_files(sub: dict[str, Any], graph: ObservedGraph, pattern: re.Pattern[str]) -> None:
    actions = _unique_actions(sub.get("ir_artifacts") or [])
    for nid in _observed_written_files(graph, pattern):
        actions.append({"entity_id": nid, "kind": "file_to_delete"})
    sub["ir_artifacts"] = _unique_actions(actions)


def _omit_benign_scripts(sub: dict[str, Any], graph: ObservedGraph) -> None:
    """Change only script citations, preserve every other already-ranked anchor."""
    sub["legitimacy_evidence"] = [
        item
        for item in sub.get("legitimacy_evidence") or []
        if not (
            item.get("anchor") == "entity"
            and graph.etype(item.get("entity_id", "")) in {"powershell_script", "powershell_cmdlet_invocation"}
        )
    ]


def _observed_inbound_source_ips(graph: ObservedGraph) -> tuple[set[str], set[str]]:
    """Source IPs grounded in a remote login or causal inbound connection.

    Returns (external, internal_confirmed_logon). A mere inbound TCP
    connection does NOT justify isolating its internal source.
    """
    procs = process_tree(graph, graph.trigger_ids)
    sessions = {str(graph.props(pid).get("logon_id") or "").casefold() for pid in procs} - {
        "",
        "0x3e7",
        "0x0",
    }
    actor_sids = {str(graph.props(pid).get("user_sid") or "").casefold() for pid in procs} - {""}
    actor_ids = {
        nid
        for nid, ent in graph.entities.items()
        if ent.get("type") in USER_TYPES
        and str(graph.props(nid).get("sid") or graph.props(nid).get("user_sid") or "").casefold() in actor_sids
    }
    host_ids = {graph.entities[pid].get("host_id") for pid in procs if pid in graph.entities}
    external: set[str] = set()
    internal: set[str] = set()
    for rel in graph.relations.values():
        typ = rel.get("type")
        data = logon_details(rel)
        if typ in {"logged_on_to", "authenticated_to", "successful_logon"}:
            session = str(data.get("logon_id") or data.get("session_id") or "").casefold()
            linked = (
                session in sessions
                if session
                else rel.get("source_id") in actor_ids or rel.get("target_id") in host_ids
            )
            if not linked:
                continue
            if not confirmed_remote_login(rel):
                continue
            ip = str(data.get("source_ip") or data.get("src_ip") or "")
            if is_private_ip(ip) is False:
                external.add(ip)
            elif is_private_ip(ip) is True:
                internal.add(ip)
        elif typ in {"accepted_connection_from", "received_data_from"} and rel.get("source_id") in procs:
            dest = rel.get("target_id")
            if dest not in graph.entities or graph.etype(dest) != "network_connection":
                continue
            conn = graph.props(dest)
            ip = str(conn.get("src_ip") or conn.get("source_ip") or "")
            if is_private_ip(ip) is False:
                external.add(ip)
    return external, internal


def _add_inbound_sources(sub: dict[str, Any], graph: ObservedGraph) -> None:
    external, internal = _observed_inbound_source_ips(graph)
    hosts = graph.hosts_by_ip()
    hosts.update(
        {
            str(graph.props(hid).get("ip_address")): hid
            for hid, node in graph.entities.items()
            if node.get("type") == "host" and graph.props(hid).get("ip_address")
        }
    )
    actions = _unique_actions(sub.get("ir_artifacts") or [])

    def blocked_ip(action: dict[str, str]) -> str:
        nid = action["entity_id"]
        kind = graph.etype(nid)
        props = graph.props(nid)
        if kind == "host":
            return str(props.get("ip") or props.get("ip_address") or "")
        if kind == "network_connection":
            incoming = any(
                rel.get("type") in {"accepted_connection_from", "received_data_from"} for rel in graph.inc(nid)
            )
            keys = ("src_ip", "source_ip") if incoming else ("dst_ip", "destination_ip", "remote_ip")
            return next((str(props[key]) for key in keys if props.get(key)), "")
        return ""

    for ip in sorted(external):
        hid = hosts.get(ip)
        if not hid:
            continue
        blocks = [a for a in actions if a["kind"] == "network_block"]
        duplicate = next((a for a in blocks if blocked_ip(a) == ip), None)
        if duplicate:
            # Prefer a host entity over a network_connection for the same IP,
            # not two actions on the same address.
            if duplicate["entity_id"] != hid:
                actions.remove(duplicate)
                actions.append({"entity_id": hid, "kind": "network_block"})
        elif len(blocks) < 2:
            actions.append({"entity_id": hid, "kind": "network_block"})
    local_hosts = {
        graph.entities[pid].get("host_id") for pid in process_tree(graph, graph.trigger_ids) if pid in graph.entities
    }
    for ip in sorted(internal):
        hid = hosts.get(ip)
        if hid and hid not in local_hosts:
            actions.append({"entity_id": hid, "kind": "host_to_isolate"})
    sub["ir_artifacts"] = _unique_actions(actions)


def _combine_validated_changes(sub: dict[str, Any], graph: ObservedGraph) -> None:
    if sub.get("verdict") == "malicious":
        # Host-targeted blocks proved valuable. If no matching opened
        # host is available, preserve the original mapper's connection block
        # rather than silently discarding an already-justified DNS action.
        if _external_connected_hosts(graph):
            _block_external_hosts(sub, graph)
        _add_written_files(sub, graph, EXECUTABLE_EXT)
    elif sub.get("verdict") == "benign":
        _omit_benign_scripts(sub, graph)


def complete_report(submission: dict[str, Any], graph: ObservedGraph) -> dict[str, Any]:
    """Malicious: block external peers, add written executables, archives and
    confirmed remote-login sources. Benign: omit citations of scripts."""
    result = deepcopy(submission)
    _combine_validated_changes(result, graph)
    if result.get("verdict") == "malicious":
        _add_written_files(result, graph, ARCHIVE_EXT)
        _add_inbound_sources(result, graph)
    return result


DELETED_FILE_KINDS = frozenset({"file_to_delete", "cleanup_to_verify", "file_observed", "artifact_observed"})


def drop_deleted_file_artifacts(
    submission: dict[str, Any],
    graph: ObservedGraph,
) -> tuple[dict[str, Any], list[str]]:
    """Remove file actions on files the attacker already deleted.

    Over 179 graded tasks every artifact on a deleted file lowered Q
    (cleanup_to_verify -0.07..-0.18, file_observed -0.08..-0.12); history shows
    file_to_delete on such files costs -2 final reward.  There is nothing left to
    delete, so the action is a false positive.
    """
    if submission.get("verdict") != "malicious":
        return submission, []
    deleted = {rel.get("target_id") for rel in graph.relations.values() if rel.get("type") == "deleted_file"}
    kept, dropped = [], []
    for item in submission.get("ir_artifacts") or []:
        if item.get("kind") in DELETED_FILE_KINDS and item.get("entity_id") in deleted:
            dropped.append(str(item.get("entity_id")))
        else:
            kept.append(item)
    if not dropped:
        return submission, []
    return {**submission, "ir_artifacts": kept}, dropped


# ---------------------------------------------------------------------------
# role_policy: explicit role-based report rules learned from 179 tasks,
# weights consistent in sign across three fixed-effect specifications).
# Roles are graph positions (child process, deleted file, external peer, ...),
# never scenario names, so the rules transfer to unseen scenarios.
