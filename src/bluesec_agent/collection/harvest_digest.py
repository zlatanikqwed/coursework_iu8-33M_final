"""Compact, factual summary of the harvested chain for the investigator model."""

from __future__ import annotations

import json

from bluesec_agent.collection.remote_logons import scheduled_task_sources
from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.graph.queries import process_tree


def harvest_digest(graph: ObservedGraph, trigger: str, max_chars: int = 4800) -> str:
    """Summarize attributable findings; retain full evidence separately in memory."""
    tp = graph.props(trigger)
    logon = str(tp.get("logon_id") or "")
    sid = str(tp.get("user_sid") or "")
    host = graph.entities[trigger].get("host_id")
    participants = process_tree(graph, [trigger])
    relevant: list[str] = [trigger]
    relevant.extend(sorted(participants - {trigger}))
    # The parent may supply a decisive EncodedCommand even when it is not a
    # descendant. Include an actually opened parent in the LLM digest.
    for procid in list(participants):
        p = graph.props(procid)
        for parent_id, parent in graph.entities.items():
            parent_props = parent.get("properties") or {}
            if (
                parent.get("type") == "windows_process"
                and parent.get("host_id") == graph.entities.get(procid, {}).get("host_id")
                and p.get("parent_pid") is not None
                and parent_props.get("pid") == p.get("parent_pid")
            ):
                relevant.append(parent_id)
    for uid, ent in graph.entities.items():
        p = ent.get("properties") or {}
        if (
            (ent.get("type") == "windows_user" and sid and str(p.get("sid") or p.get("user_sid") or "") == sid)
            or ent.get("type") == "host"
            and uid != host
            or (
                ent.get("type") in {"powershell_script", "powershell_cmdlet_invocation", "windows_file"}
                and any(
                    r.get("target_id") == uid
                    and r.get("source_id") in participants
                    and r.get("type") == "executed_script"
                    for r in graph.relations.values()
                )
            )
        ):
            relevant.append(uid)
        elif ent.get("type") == "windows_file":
            path = str(p.get("path") or "").lower()
            cmds = [str(graph.props(cid).get("cmdline") or "").lower() for cid in participants]
            if path and (
                any(path in c for c in cmds)
                or any(
                    r.get("target_id") == uid and r.get("source_id") in participants for r in graph.relations.values()
                )
            ):
                relevant.append(uid)
        elif ent.get("type") in ("windows_service", "registry_key", "scheduled_task"):
            if uid in scheduled_task_sources(graph, trigger):
                relevant.append(uid)
            if any(r.get("target_id") == uid and r.get("source_id") in participants for r in graph.relations.values()):
                relevant.append(uid)
    fields = (
        "pid",
        "parent_pid",
        "logon_id",
        "user",
        "user_sid",
        "image_path",
        "cmdline",
        "cmdline_decoded",
        "command_line_decoded",
        "path",
        "hostname",
        "ip",
        "username",
        "group_memberships",
        "service_name",
        "task_name",
        "action_target",
        "name",
        "key_path",
        "value_data",
        "logon_type",
        "script_text",
        "script_text_decoded",
    )
    nodes = []
    for nid in dict.fromkeys(relevant):
        n = graph.entities.get(nid)
        if n is None:
            continue
        p = n.get("properties") or {}
        nodes.append(
            {
                "id": nid,
                "type": n.get("type"),
                "host_id": n.get("host_id"),
                "props": {k: str(p[k])[:190] for k in fields if k in p and p[k] is not None},
            }
        )
    edges = [
        {"type": r.get("type"), "from": r.get("source_id"), "to": r.get("target_id")}
        for r in graph.relations.values()
        if r.get("source_id") in participants or r.get("target_id") in participants
    ]
    summary = {
        "trigger": trigger,
        "host": host,
        "logon_id": logon,
        "session_processes": sorted(participants),
        "entities": nodes[:28],
        "causal_relations": edges[:18],
        "note": "Discovered entities are evidence, not proof of maliciousness.",
    }
    # Fit 8k context: preserve core process properties, not every entity.
    while len(json.dumps(summary, ensure_ascii=False)) > max_chars and len(summary["entities"]) > 1:
        summary["entities"].pop()
    while len(json.dumps(summary, ensure_ascii=False)) > max_chars and summary["causal_relations"]:
        summary["causal_relations"].pop()
    return json.dumps(summary, ensure_ascii=False, separators=(",", ":"))[:max_chars]
