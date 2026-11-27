"""Observed remote-login attributes and authorizing scheduled tasks."""

from __future__ import annotations

from typing import Any

from bluesec_agent.graph.observed_graph import ObservedGraph


def logon_details(relation: dict[str, Any]) -> dict[str, Any]:
    """Merge observed attributes, preferring specialised logon_properties."""
    plain = relation.get("properties")
    plain = plain if isinstance(plain, dict) else {}
    nested = plain.get("logon_properties")
    top = relation.get("logon_properties")
    result = {k: v for k, v in plain.items() if k != "logon_properties"}
    if isinstance(nested, dict):
        result.update(nested)
    if isinstance(top, dict):
        result.update(top)
    for key in (
        "logon_id",
        "session_id",
        "source_ip",
        "src_ip",
        "logon_type",
        "authentication_status",
        "status",
        "outcome",
        "success",
    ):
        if key not in result and key in relation:
            result[key] = relation[key]
    return result


def confirmed_remote_login(relation: dict[str, Any]) -> bool:
    """Confirmed login, never a failed attempt or an explicitly local session.

    The ``logged_on_to`` edge attests an established session; for that relation,
    missing status/logon_type is not interpreted as failed. A logon_type of 2
    (interactive/local) is not enough to claim a remote source.
    """
    data = logon_details(relation)
    status = (
        str(data.get("authentication_status") or data.get("status") or data.get("outcome") or "").strip().casefold()
    )
    if status in {"failed", "failure", "denied", "rejected"} or data.get("success") is False:
        return False
    typ = str(data.get("logon_type") or "").strip().casefold()
    if typ and typ not in {"3", "10", "network", "remoteinteractive", "remote_interactive"}:
        return False
    if status in {"success", "successful", "authenticated"} or data.get("success") is True:
        return True
    return relation.get("type") == "logged_on_to" and not status


def scheduled_task_sources(graph: ObservedGraph, trigger: str) -> list[str]:
    """Incoming ran_scheduled_task source is the authorizing task."""
    ids = []
    for rel in graph.inc(trigger, {"ran_scheduled_task"}):
        candidate = rel.get("source_id")
        if isinstance(candidate, str) and candidate != trigger:
            ids.append(candidate)
    # Alternative wire direction: only accept an already typed scheduled_task.
    for rel in graph.out(trigger, {"ran_scheduled_task"}):
        candidate = rel.get("target_id")
        if isinstance(candidate, str) and graph.etype(candidate) == "scheduled_task":
            ids.append(candidate)
    return list(dict.fromkeys(ids))
