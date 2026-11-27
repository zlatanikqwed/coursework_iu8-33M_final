"""Roles of observed entities in an attack: graph positions, never scenario names.

Every observed entity gets a role such as trigger_host, child_process,
written_exec, deleted_file or external_host. Roles are what both the report
policies and the scenario memory are written in, so they transfer to new
instances of a scenario and to unseen scenarios.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from bluesec_agent.graph.observed_graph import (
    FILE_TYPES,
    PERSISTENCE_TYPES,
    PROCESS_TYPES,
    USER_TYPES,
    ObservedGraph,
)
from bluesec_agent.graph.queries import is_private_ip, process_tree

EXEC_EXT = re.compile(r"\.(?:exe|dll|sys|scr|com|msi|ps1|bat|cmd|vbs|js|hta)$", re.I)
ARCHIVE_EXT = re.compile(r"\.(?:zip|rar|7z|tar|gz|cab|iso)$", re.I)

# Plausible response kinds per role.
MALICIOUS_ROLE_KINDS: dict[str, tuple[str, ...]] = {
    "trigger_host": ("host_to_isolate",),
    "trigger_user": ("identity_to_rotate", "identity_observed"),
    "trigger_process": ("process_observed",),
    "parent_process": ("process_observed",),
    "child_process": ("process_observed",),
    "written_exec": ("file_to_delete", "file_observed", "cleanup_to_verify"),
    "written_archive": ("file_to_delete", "file_observed", "cleanup_to_verify"),
    "modified_file": ("file_observed", "cleanup_to_verify", "file_to_delete"),
    "written_file": ("file_observed", "cleanup_to_verify", "file_to_delete"),
    "deleted_file": ("cleanup_to_verify", "file_observed"),
    "read_file": ("file_observed",),
    "script": ("file_observed", "artifact_observed"),
    "external_host": ("network_block",),
    "external_conn": ("network_block",),
    "internal_peer_host": ("host_to_isolate",),
    "persistence": ("persistence_to_remove", "registry_observed", "artifact_observed"),
    "group_changed_user": ("identity_to_rotate", "identity_observed"),
    "other_user": ("identity_to_rotate", "identity_observed"),
    "email": ("mailbox_action", "artifact_observed", "other"),
    "registry": ("persistence_to_remove", "registry_observed", "cleanup_to_verify"),
    "deep_process": ("process_observed", "other"),
}

# Candidate property fields per role for benign citations (only present fields are used).
BENIGN_ROLE_FIELDS: dict[str, tuple[tuple[str, ...], ...]] = {
    "trigger_process": (("image_path",), ("cmdline",), ("parent_image",), ("signer",), ("cmdline", "user")),
    "parent_process": (("image_path",), ("cmdline",)),
    "child_process": (("image_path",), ("cmdline",)),
    "trigger_user": (("username",), ("group_memberships",), ("username", "group_memberships")),
    "other_user": (("username",), ("group_memberships",)),
    "group_changed_user": (("username",), ("group_memberships",)),
    "trigger_host": (("hostname",), ("role",), ("hostname", "role")),
    "internal_peer_host": (("hostname",), ("role",), ("hostname", "role")),
    "script": (("path",), ("script_text",), ("name",)),
    "persistence": (
        ("task_name",),
        ("service_name",),
        ("binary_path",),
        ("action",),
        ("key_path",),
        ("name",),
    ),
    "written_file": (("path",),),
    "modified_file": (("path",),),
    "read_file": (("path",),),
    "deleted_file": (("path",),),
}
BENIGN_RELATION_ROLES = {
    "logged_on_to": "logon_relation",
    "ran_scheduled_task": "scheduled_task_relation",
    "win_process_create": "spawn_relation",
    "started_service": "service_relation",
    "accepted_connection_from": "inbound_relation",
}

MAX_PER_ROLE = 4


def ip_from(props: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = props.get(key)
        if value:
            try:
                return str(ipaddress.ip_address(str(value)))
            except ValueError:
                continue
    return ""


def file_path(props: dict[str, Any]) -> str:
    return str(props.get("path") or props.get("file_path") or props.get("filename") or props.get("unc_path") or "")


def candidate_roles(graph: ObservedGraph) -> dict[str, list[str]]:
    """Map role -> observed entity ids (entities actually returned by the runtime)."""
    roles: dict[str, list[str]] = {r: [] for r in MALICIOUS_ROLE_KINDS}
    known = graph.entities
    triggers = [t for t in graph.trigger_ids if graph.etype(t) in PROCESS_TYPES]
    procs = process_tree(graph, triggers)

    def add(role: str, nid: str | None) -> None:
        if nid and nid in known and nid not in roles[role]:
            roles[role].append(nid)

    trigger_hosts: set[str] = set()
    for tid in triggers:
        add("trigger_process", tid)
        host = known.get(tid, {}).get("host_id")
        for rel in graph.inc(tid, {"hosts"}):
            host = host or rel["source_id"]
        if host:
            trigger_hosts.add(host)
            add("trigger_host", host)
        for rel in graph.inc(tid, {"runs_process"}):
            add("trigger_user", rel["source_id"])
        for rel in graph.inc(tid, {"win_process_create", "parent_of"}):
            add("parent_process", rel["source_id"])
    for tid in graph.trigger_ids:
        if graph.etype(tid) == "host":
            trigger_hosts.add(tid)
            add("trigger_host", tid)

    for pid in sorted(procs - set(triggers)):
        add("child_process", pid)

    read_by_chain: set[str] = set()
    written_by_chain: set[str] = set()
    deleted_by_chain: set[str] = set()
    for pid in procs:
        for rel in graph.out(pid, {"read_file"}):
            read_by_chain.add(rel["target_id"])
        for rel in graph.out(pid, {"wrote_file", "renamed_file", "extracted_to", "archived_to"}):
            written_by_chain.add(rel["target_id"])
        for rel in graph.out(pid, {"deleted_file"}):
            deleted_by_chain.add(rel["target_id"])
        for rel in graph.out(pid, {"executed_script"}):
            add("script", rel["target_id"])
        for rel in graph.out(
            pid,
            {
                "created_service",
                "modified_service",
                "created_scheduled_task",
                "set_registry_value",
                "created_registry_key",
            },
        ):
            add("persistence", rel["target_id"])
        for rel in graph.out(pid, {"added_to_group", "removed_from_group", "changed_password", "created_account"}):
            add("group_changed_user", rel["target_id"])

    for fid in sorted(written_by_chain | deleted_by_chain | read_by_chain):
        if graph.etype(fid) not in FILE_TYPES:
            continue
        path = file_path(graph.props(fid))
        if fid in deleted_by_chain:
            add("deleted_file", fid)
        elif fid in written_by_chain and fid in read_by_chain:
            add("modified_file", fid)
        elif fid in written_by_chain and ARCHIVE_EXT.search(path):
            add("written_archive", fid)
        elif fid in written_by_chain and EXEC_EXT.search(path):
            add("written_exec", fid)
        elif fid in written_by_chain:
            add("written_file", fid)
        else:
            add("read_file", fid)

    for nid, ent in known.items():
        etype = ent.get("type")
        props = ent.get("properties") or {}
        if etype == "host" and nid not in trigger_hosts:
            ip = ip_from(props, ("ip", "ip_address"))
            external = str(props.get("role") or "").lower() == "external" or is_private_ip(ip) is False
            add("external_host" if external else "internal_peer_host", nid)
        elif etype == "network_connection":
            ip = ip_from(props, ("dst_ip", "destination_ip", "remote_ip", "src_ip", "source_ip"))
            if is_private_ip(ip) is False:
                add("external_conn", nid)
        elif etype in PERSISTENCE_TYPES:
            add("persistence", nid)
        elif etype in USER_TYPES and nid not in roles["trigger_user"] and nid not in roles["group_changed_user"]:
            add("other_user", nid)
        elif etype == "email":
            add("email", nid)
        elif etype in {"registry_key", "registry_value"} and nid not in roles["persistence"]:
            add("registry", nid)
        elif etype in PROCESS_TYPES and nid not in procs and nid not in roles["parent_process"]:
            add("deep_process", nid)
    return {role: ids[:MAX_PER_ROLE] for role, ids in roles.items() if ids}
