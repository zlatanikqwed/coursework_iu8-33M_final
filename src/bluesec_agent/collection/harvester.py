"""Deterministic, search-first evidence collection around the alert's trigger process.

No model is involved: a priority queue of lookups is filled from what the graph
already shows (the trigger's relations, its account, children, effects, network
peers, ...) and drained until the call budget is spent. Every call goes through
the same platform budget as the investigator's calls. Runtime rewards, labels or
evaluator metadata are never read.
"""

from __future__ import annotations

import copy
import heapq
import json
import ntpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from loguru import logger

from bluesec_agent.collection.harvest_digest import harvest_digest
from bluesec_agent.collection.harvest_helpers import (
    LOW_VALUE_NEIGHBOUR_EDGES,
    RELATION_SEARCH_TYPES,
    SESSION_SHELL_PARENT,
    SPAWN_EDGE_TYPES,
    decode_base64_properties,
    disk_image,
    find_ips,
    host_ip,
    keep_linked_connections,
    next_page,
    parent_is_services,
    services_for_image,
    session_window_12h,
    suspicious_file_queries,
    trigger_process,
)
from bluesec_agent.collection.remote_logons import confirmed_remote_login, logon_details
from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.graph.queries import SYSTEM_IMAGE, is_private_ip, process_tree
from bluesec_agent.models import SearchRequest
from bluesec_agent.payloads import public_evidence

SYSTEM_LOGON_IDS = {"0x3e7", "0x3e4", "0x3e5", "0x0"}
SYSTEM_SIDS = {"s-1-5-18", "s-1-5-19", "s-1-5-20"}
INTERPRETER_IMAGE = re.compile(
    r"/(?:ba|da|z|k)?sh$|/python[\d.]*$|/perl$|/curl$|/wget$|/nc(?:at)?$|/sudo$|/su$"
    r"|\\(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil"
    r"|bitsadmin|wmic)\.exe$",
    re.I,
)
POWERSHELL_IMAGE = re.compile(r"(?:^|[\\/])(powershell|pwsh)(?:\.exe)?$")
# Typed outgoing relation references worth one get_relation each (max per type).
TYPED_EFFECT_REFS = {
    "out:wrote_file": 2,
    "out:added_to_group": 1,
    "out:created_service": 1,
    "out:started_service": 1,
    "out:opened_handle": 1,
    "out:deleted_file": 1,
    "out:executed_script": 1,
}
# Effect targets to open: how many per relation type, and their queue priority.
EFFECT_CAPS = {
    "added_to_group": 2,
    "created_service": 2,
    "started_service": 2,
    "wrote_file": 3,
    "opened_handle": 2,
    "deleted_file": 2,
    "set_registry_value": 1,
    "created_scheduled_task": 1,
}
EFFECT_PRIORITY = {
    "added_to_group": 5,
    "created_service": 5,
    "started_service": 5,
    "wrote_file": 5,
    "opened_handle": 6,
    "deleted_file": 6,
    "set_registry_value": 6,
    "created_scheduled_task": 6,
}

EvidenceCallback = Callable[[str, dict[str, Any], Any], None]


@dataclass
class HarvestResult:
    calls: int = 0
    completed: bool = False
    terminal: Any = None
    discovered_entities: int = 0
    discovered_relations: int = 0
    # Evidence for the model: bounded, factual, and never a prefilled answer.
    digest: str = ""
    searches: list[dict[str, Any]] = field(default_factory=list)


class EvidenceHarvester:
    """Search-first collection with a strict shared platform-call budget."""

    def __init__(self, *, budget: int = 10, peer_cap: int = 2) -> None:
        self.budget = max(1, min(budget, 12))
        # How many peer IPs may be resolved to hosts.
        self.peer_cap = max(0, min(int(peer_cap), 6))

    async def collect(
        self, session: Any, observation: dict[str, Any], available: set[str], on_evidence: EvidenceCallback
    ) -> HarvestResult:
        graph = ObservedGraph()
        graph.absorb_alert({"alert_text": public_evidence(observation.get("alert_text", {}))})
        trigger = trigger_process(graph)
        if not trigger or "search" not in available:
            return HarvestResult()
        return await _HarvestRun(graph, trigger, available, self.budget, self.peer_cap).run(session, on_evidence)


class _HarvestRun:
    """State of one harvest: the lookup queue and what has been asked so far."""

    def __init__(self, graph: ObservedGraph, trigger: str, available: set[str], budget: int, peer_cap: int) -> None:
        self.graph, self.trigger, self.available = graph, trigger, available
        self.budget, self.peer_cap = budget, peer_cap
        self.result = HarvestResult()
        self.tr_props = graph.props(trigger)
        self.logon = str(self.tr_props.get("logon_id") or "").strip()
        self.system = self.logon.casefold() in SYSTEM_LOGON_IDS
        self.sid = str(self.tr_props.get("user_sid") or "").strip()
        self.start_counts = len(graph.entities), len(graph.relations)
        # queue
        self.work: list[tuple[int, int, str, dict[str, Any]]] = []
        self.queued: set[str] = set()
        self.done: set[str] = set()
        self.serial = 0
        # progress of individual collection steps
        self.first_probe_done = False
        self.children_opened: set[str] = set()
        self.children_queued: set[str] = set()
        self.suspicious_children: set[str] = set()
        self.child_uuid_probes = 0
        self.child_entity_retry: set[str] = set()
        self.effect_targets: set[str] = set()
        self.effects_per_type: dict[str, int] = {}
        self.typed_refs: set[str] = set()
        self.peer_ips: set[str] = set()
        self.seen_queries: set[str] = set()
        self.session_queued = False
        self.network_calls_queued = 0
        self.network_pages_queued = 0
        self.peer_hosts_queued = 0
        self.service_probe_queued = False
        self.inbound_probe_queued = False
        self.parent_opened: set[str] = set()
        self.child_probes: set[str] = set()
        self.neighbours: set[str] = set()
        self.peer_relations: set[str] = set()
        self.peer_processes: set[str] = set()

    # ------------------------------------------------------------------ queue
    @staticmethod
    def key_for(tool: str, args: dict[str, Any]) -> str:
        return json.dumps((tool, {k: v for k, v in args.items() if k != "reasoning"}), sort_keys=True, default=str)

    def enqueue(self, priority: int, tool: str, args: dict[str, Any]) -> bool:
        if tool not in self.available:
            return False
        args = dict(args)
        if tool == "search":
            try:
                args = SearchRequest.model_validate({"tool": "search", **args}).model_dump(
                    by_alias=True, exclude={"tool"}, exclude_none=True, mode="json"
                )
            except ValueError:
                return False
        k = self.key_for(tool, args)
        if k in self.done or k in self.queued:
            return False
        self.queued.add(k)
        heapq.heappush(self.work, (priority, self.serial, tool, args))
        self.serial += 1
        return True

    def find(
        self,
        priority: int,
        query: str,
        reason: str,
        scope: str | None = None,
        *,
        page: int = 1,
        window: dict[str, str] | None = None,
    ) -> bool:
        if len(query.strip()) < 5:
            return False
        args: dict[str, Any] = {"query": query, "page_id": page, "reasoning": reason}
        if scope:
            args["scope"] = {
                "kind": "relation" if scope in RELATION_SEARCH_TYPES else "entity",
                "type": scope,
            }
        if window:
            args["time_window"] = window
        return self.enqueue(priority, "search", args)

    def open_entity(self, priority: int, nid: str, reason: str) -> bool:
        return self.enqueue(priority, "get_entity", {"entity_id": nid, "reasoning": reason})

    # ------------------------------------------------------------ graph views
    def spawn_edges(self, nid: str) -> list[dict[str, Any]]:
        return list(self.graph.out(nid, SPAWN_EDGE_TYPES))

    def known_children(self, nid: str) -> list[str]:
        graph = self.graph
        ids = [r.get("target_id") for r in self.spawn_edges(nid)]
        ids = [i for i in ids if isinstance(i, str) and i != nid]
        # A search can include complete processes but omit their spawn
        # relation. Only use same-host, same-session, PID-matched children.
        p = graph.props(nid)
        for cid, ent in graph.entities.items():
            cp = ent.get("properties") or {}
            parent_pid = cp.get("parent_pid", cp.get("ppid"))
            if (
                ent.get("type") in {"windows_process", "linux_process"}
                and cid != nid
                and p.get("pid") is not None
                and parent_pid == p.get("pid")
                and ent.get("host_id") == graph.entities.get(nid, {}).get("host_id")
                and (not self.logon or str(cp.get("logon_id") or "") == self.logon)
            ):
                ids.append(cid)
        return list(dict.fromkeys(ids))

    # --------------------------------------------------------------- planning
    def schedule(self) -> None:
        """Queue every lookup the current graph justifies, in a fixed order:
        trigger id -> principal -> peers/network -> children -> effects."""
        if not self.first_probe_done:
            return
        self._queue_principal()
        self._queue_service_probe()
        self._queue_inbound_logon()
        participants = process_tree(self.graph, [self.trigger]) | set(self.children_queued)
        conn_edges = [
            r
            for r in self.graph.relations.values()
            if r.get("source_id") in participants and r.get("type") in {"connected_to", "accepted_connection_from"}
        ]
        network_dominant, local_ip = self._queue_network_page()
        parents = [self.trigger, *list(self.children_opened)]
        self._queue_children(parents)
        self._queue_typed_spawn_refs(parents)
        self._queue_typed_effect_refs(parents)
        self._queue_fallback_probes()
        participants = process_tree(self.graph, [self.trigger]) | set(self.children_queued)
        self._queue_effect_targets(participants)
        self._queue_suspicious_children()
        self._queue_launcher()
        self._queue_second_generation()
        self._queue_neighbours()
        self._queue_server_client()
        self._queue_connection_endpoint(conn_edges, network_dominant, local_ip)
        self._queue_scripts(participants)
        self._queue_peer_hosts(local_ip)
        self._queue_file_and_session_fallbacks()

    def _queue_principal(self) -> None:
        if not self.system and len(self.sid) >= 5 and self.sid.casefold() not in SYSTEM_SIDS:
            self.find(1, self.sid, "identity: resolve non-built-in principal", "windows_user")

    def _queue_service_probe(self) -> None:
        image = disk_image(self.tr_props.get("image_path"))
        if not self.service_probe_queued and image and parent_is_services(self.tr_props, self.graph, self.trigger):
            self.service_probe_queued = True
            self.find(
                2,
                ntpath.basename(image),
                "service: match trigger binary to services.exe child",
                "windows_service",
            )

    def _queue_inbound_logon(self) -> None:
        """Remotely initiated logons carry a source_ip different from a peer's destination."""
        tr = self.tr_props
        parent_image = str(tr.get("parent_image") or tr.get("parent_image_path") or "").casefold()
        image_path = str(tr.get("image_path") or "").casefold()
        cmd = str(tr.get("cmdline") or tr.get("command_line") or "").casefold()
        remote_hint = (
            "wsmprovhost" in parent_image
            or "winrm" in parent_image
            or ("powershell" in image_path and "-nologo" in cmd)
            or any(e.get("type") == "logged_on_to" for e in self.graph.relations.values())
        )
        if (
            not self.inbound_probe_queued
            and not self.system
            and len(self.logon) >= 5
            and (remote_hint or any(r.get("type") == "accepted_connection_from" for r in self.graph.out(self.trigger)))
        ):
            self.inbound_probe_queued = True
            self.find(2, self.logon, "inbound: resolve remote logon source_ip", "logged_on_to")

    def _queue_network_page(self) -> tuple[bool, str]:
        """Only network-dominant SYSTEM triggers get a second connection page."""
        trigger_out = list(self.graph.out(self.trigger))
        trigger_conn = [e for e in trigger_out if e.get("type") in {"connected_to", "accepted_connection_from"}]
        network_dominant = self.system and len(trigger_conn) >= 2 and len(trigger_conn) * 2 >= max(1, len(trigger_out))
        local_ip = host_ip(self.graph, self.trigger)
        if (
            network_dominant
            and local_ip
            and self.network_pages_queued == 0
            and self.find(2, local_ip, "connections: hydrate linked SYSTEM sessions", "network_connection")
        ):
            self.network_pages_queued = 1
        return network_dominant, local_ip

    def _queue_children(self, parents: list[str]) -> None:
        """One search per confirmed child returns the child and its edges (max three)."""
        for parent in parents:
            for child in self.known_children(parent):
                if len(self.children_queued) >= 3:
                    break
                if child not in self.children_queued and self.find(
                    4, child, "v33 child: entity and writes/spawns/connections"
                ):
                    self.children_queued.add(child)
                    self.child_probes.add(child)
                    self.suspicious_children.add(child)

    def _queue_typed_spawn_refs(self, parents: list[str]) -> None:
        """Runtimes may return typed relation ids instead of hydrated spawn relations."""
        for parent in parents:
            rel_ids = (self.graph.entities.get(parent) or {}).get("relation_ids") or {}
            if not isinstance(rel_ids, dict):
                continue
            for k, values in rel_ids.items():
                if k.casefold() not in {"out:win_process_create", "out:created_process"}:
                    continue
                for value in values if isinstance(values, list) else []:
                    rid = _ref_id(value)
                    if (
                        isinstance(rid, str)
                        and rid not in self.graph.relations
                        and rid not in self.typed_refs
                        and len(self.typed_refs) < 3
                    ):
                        if self.enqueue(
                            4,
                            "get_relation",
                            {
                                "relation_id": rid,
                                "reasoning": "child: resolve typed out:win_process_create edge",
                            },
                        ):
                            self.typed_refs.add(rid)

    def _queue_typed_effect_refs(self, parents: list[str]) -> None:
        """Typed ids of outgoing effects need one get_relation to reveal the target."""
        graph = self.graph
        per_edge_type: dict[str, int] = {}
        for pid in parents:
            rel_ids = (graph.entities.get(pid) or {}).get("relation_ids") or {}
            if not isinstance(rel_ids, dict):
                continue
            for direction, values in rel_ids.items():
                typ = direction.casefold()
                if typ not in TYPED_EFFECT_REFS:
                    continue
                if typ == "out:executed_script":
                    image = str(graph.props(pid).get("image_path") or "").lower()
                    if not POWERSHELL_IMAGE.search(image):
                        continue
                    if any(graph.out(pid, {"wrote_file", "created_service", "added_to_group", "set_registry_value"})):
                        continue
                for ref in values if isinstance(values, list) else []:
                    rid = _ref_id(ref)
                    if (
                        not isinstance(rid, str)
                        or rid in graph.relations
                        or rid in self.typed_refs
                        or len(self.typed_refs) >= 5
                        or per_edge_type.get(typ, 0) >= TYPED_EFFECT_REFS[typ]
                    ):
                        continue
                    if self.enqueue(
                        2 if typ == "out:executed_script" else 5,
                        "get_relation",
                        {"relation_id": rid, "reasoning": f"effect:{typ[4:]}: resolve typed outgoing edge"},
                    ):
                        self.typed_refs.add(rid)
                        per_edge_type[typ] = per_edge_type.get(typ, 0) + 1

    def _queue_fallback_probes(self) -> None:
        # Session search only when the trigger has no spawn edges after the id probe.
        if (
            self.first_probe_done
            and not self.session_queued
            and not self.system
            and not self.spawn_edges(self.trigger)
            and len(self.logon) >= 5
        ):
            self.session_queued = True
            self.find(
                7,
                self.logon,
                "session: no observed spawn edges; look for children over 12h",
                "windows_process",
                window=session_window_12h(self.tr_props),
            )
        # The id page returned no outgoing edges: two typed, high-value probes.
        if self.first_probe_done and not list(self.graph.out(self.trigger)) and not self.known_children(self.trigger):
            self.find(7, self.trigger, "child: typed process-spawn fallback", "win_process_create")
            self.find(8, self.trigger, "effect:wrote_file: typed file-write fallback", "wrote_file")

    def _queue_effect_targets(self, participants: set[str]) -> None:
        """Open the targets of the chain's effects (never hubs), by expected relevance."""
        graph = self.graph
        for typ in sorted(EFFECT_CAPS, key=lambda t: EFFECT_PRIORITY[t]):
            for pid in [self.trigger, *sorted(participants - {self.trigger})]:
                for edge in graph.out(pid, {typ}):
                    dst = edge.get("target_id")
                    if not isinstance(dst, str) or dst in self.effect_targets:
                        continue
                    if self.effects_per_type.get(typ, 0) >= EFFECT_CAPS[typ]:
                        break
                    # deleted_file matters for archive provenance only.
                    if typ == "deleted_file":
                        path = str(graph.props(dst).get("path") or graph.props(dst).get("file_path") or "")
                        if path and not re.search(r"\.(zip|7z|rar|cab|tar|gz)$", path, re.I):
                            continue
                    if self.open_entity(EFFECT_PRIORITY[typ], dst, f"effect:{typ}: open causal target"):
                        self.effect_targets.add(dst)
                        self.effects_per_type[typ] = self.effects_per_type.get(typ, 0) + 1

    def _queue_suspicious_children(self) -> None:
        """A non-system child's own id probe may reveal file writes and grandchildren."""
        for child in sorted(self.children_queued):
            if child not in self.children_opened or child in self.suspicious_children or self.child_uuid_probes >= 2:
                continue
            image = disk_image(self.graph.props(child).get("image_path"))
            if image and not SYSTEM_IMAGE.search(image):
                if self.find(6, child, "child: inspect non-system executable's writes/spawns"):
                    self.child_uuid_probes += 1
                self.suspicious_children.add(child)

    def _queue_launcher(self) -> None:
        """The trigger's launcher tells how it ran (services/PsExec/WinRM/sshd/sudo/web)."""
        graph = self.graph
        session_shell = bool(SESSION_SHELL_PARENT.search(str(self.tr_props.get("parent_image") or "")))
        for edge in graph.inc(self.trigger, SPAWN_EDGE_TYPES):
            src = edge.get("source_id")
            if session_shell:
                break  # userinit/explorer/winlogon tell nothing new
            if isinstance(src, str) and src not in self.parent_opened and not graph.props(src).get("image_path"):
                if self.open_entity(3, src, "v33 launcher: open trigger's parent process"):
                    self.parent_opened.add(src)
                break

    def _queue_second_generation(self) -> None:
        """What the trigger's non-system children did; interpreters and LOLBins count too."""
        for child in sorted(set(self.children_opened) | set(self.known_children(self.trigger))):
            if len(self.child_probes) >= 3 or child in self.child_probes:
                continue
            if child in self.suspicious_children:
                continue
            image = str(self.graph.props(child).get("image_path") or "")
            if image and (not SYSTEM_IMAGE.search(image) or INTERPRETER_IMAGE.search(image)):
                if self.find(4, child, "v33 child: writes/spawns/connections of descendant"):
                    self.child_probes.add(child)
                    self.suspicious_children.add(child)

    def _queue_neighbours(self) -> None:
        """At most two never-opened direct neighbours, skipping low-yield read-only endpoints."""
        graph, trigger = self.graph, self.trigger
        sends_data = any(graph.out(trigger, {"sent_data_to", "uploaded_file", "exfiltrated_to"}))
        for edge in list(graph.out(trigger)) + list(graph.inc(trigger)):
            if len(self.neighbours) >= 2:
                break
            etype = edge.get("type")
            if etype in LOW_VALUE_NEIGHBOUR_EDGES or (etype == "read_file" and not sends_data):
                continue
            other = edge.get("target_id") if edge.get("source_id") == trigger else edge.get("source_id")
            if (
                isinstance(other, str)
                and other not in graph.entities
                and other not in self.neighbours
                and etype not in {"hosts", "runs_process"}
            ):
                if self.open_entity(5, other, f"v33 neighbour: unopened {etype} endpoint"):
                    self.neighbours.add(other)

    def _queue_server_client(self) -> None:
        """A server process that accepted a connection: reveal and open the remote client."""
        graph, trigger = self.graph, self.trigger
        if (
            re.fullmatch(r"system", str(self.tr_props.get("image_path") or "").strip(), re.I)
            or str(self.tr_props.get("pid")) == "4"
        ):
            return
        for edge in graph.out(trigger, {"accepted_connection_from"}):
            conn = edge.get("target_id")
            ent = graph.entities.get(conn) if isinstance(conn, str) else None
            if not ent:
                continue
            rel_ids = ent.get("relation_ids") or {}
            flat: list[str] = []
            if isinstance(rel_ids, dict):
                for ids in rel_ids.values():
                    for rid in ids if isinstance(ids, list) else []:
                        rid = _ref_id(rid)
                        if isinstance(rid, str):
                            flat.append(rid)
            for rid in flat:
                rel = graph.relations.get(rid)
                if rel is None:
                    if len(self.peer_relations) < 1 and self.enqueue(
                        3,
                        "get_relation",
                        {
                            "relation_id": rid,
                            "reasoning": "v33 peer: client side of the trigger's inbound connection",
                        },
                    ):
                        self.peer_relations.add(rid)
                    continue
                src = rel.get("source_id")
                if (
                    rid in self.peer_relations
                    and isinstance(src, str)
                    and src != trigger
                    and src not in graph.entities
                    and len(self.peer_processes) < 1
                ):
                    if self.open_entity(3, src, "v33 peer: open the remote process behind the connection"):
                        self.peer_processes.add(src)
            if self.peer_relations:
                break

    def _queue_connection_endpoint(
        self, conn_edges: list[dict[str, Any]], network_dominant: bool, local_ip: str
    ) -> None:
        """Resolve one linked connection early; its peer host is resolved later."""
        unresolved = []
        for edge in conn_edges:
            cp = self.graph.props(str(edge.get("target_id") or ""))
            relevant = (
                ("source_ip", "src_ip", "remote_ip")
                if edge.get("type") == "accepted_connection_from"
                else ("dst_ip", "remote_ip", "destination_ip")
            )
            found = set().union(*(find_ips(str(cp.get(f) or "")) for f in relevant))
            self.peer_ips.update(found)
            if not found and isinstance(edge.get("target_id"), str):
                unresolved.append(edge)
        if self.network_calls_queued < 1 and unresolved and (not network_dominant or not local_ip):
            # connected_to generally reveals the external destination.
            for edge in sorted(
                unresolved,
                key=lambda e: (e.get("type") != "connected_to", e.get("source_id") != self.trigger),
            ):
                if self.open_entity(2, edge["target_id"], "connections: obtain peer IP"):
                    self.network_calls_queued += 1
                    break

    def _queue_scripts(self, participants: set[str]) -> None:
        """Read the script_text of a PowerShell process without other observed effects."""
        graph = self.graph
        for pid in [self.trigger, *sorted(participants - {self.trigger})]:
            props = graph.props(pid)
            exe = str(props.get("image_path") or props.get("image") or "").casefold()
            if not POWERSHELL_IMAGE.search(exe):
                continue
            if any(
                graph.out(
                    pid,
                    {
                        "wrote_file",
                        "created_service",
                        "added_to_group",
                        "set_registry_value",
                        "created_scheduled_task",
                    },
                )
            ):
                continue
            for edge in graph.out(pid, {"executed_script"}):
                target = edge.get("target_id")
                existing = graph.props(str(target or ""))
                if (
                    isinstance(target, str)
                    and not (
                        existing.get("script_text")
                        or existing.get("script_block_text")
                        or existing.get("script_text_decoded")
                    )
                    and self.open_entity(2, target, "script: inspect observed PowerShell script_text")
                ):
                    break

    def _queue_peer_hosts(self, local_ip: str) -> None:
        """Resolve confirmed remote-logon sources, then observed peers (external first)."""
        graph = self.graph
        host_id = graph.entities.get(self.trigger, {}).get("host_id")
        actor_ids = {
            uid
            for uid, entity in graph.entities.items()
            if entity.get("type") == "windows_user"
            and self.sid
            and str(graph.props(uid).get("sid") or graph.props(uid).get("user_sid") or "") == self.sid
        }
        inbound_ips = set()
        for edge in graph.relations.values():
            if edge.get("type") not in {"logged_on_to", "authenticated_to", "successful_logon"}:
                continue
            data = logon_details(edge)
            session_value = str(data.get("logon_id") or data.get("session_id") or "").casefold()
            linked = edge.get("target_id") == host_id and edge.get("source_id") in actor_ids
            matched = (session_value == self.logon.casefold()) if session_value else linked
            if matched and confirmed_remote_login(edge):
                inbound_ips.update(find_ips(data.get("source_ip") or data.get("src_ip") or ""))
        for ip in sorted(inbound_ips, key=lambda i: (is_private_ip(i) is not False, i)):
            if self.peer_hosts_queued >= self.peer_cap:
                break
            if ip != local_ip and ip not in self.seen_queries and ip not in graph.hosts_by_ip():
                if self.find(2, ip, "inbound: resolve confirmed source IP", "host"):
                    self.seen_queries.add(ip)
                    self.peer_hosts_queued += 1
        self.peer_ips.update(inbound_ips)
        for ip in sorted(self.peer_ips, key=lambda ip: (is_private_ip(ip) is not False, ip)):
            if self.peer_hosts_queued >= self.peer_cap:
                break
            if ip != local_ip and ip not in self.seen_queries and ip not in graph.hosts_by_ip():
                if self.find(3, ip, "peer: resolve observed remote IP", "host"):
                    self.seen_queries.add(ip)
                    self.peer_hosts_queued += 1

    def _queue_file_and_session_fallbacks(self) -> None:
        for filename in suspicious_file_queries(self.graph, self.trigger):
            if filename.casefold() not in self.seen_queries:
                if self.find(6, filename, "file: resolve suspected executable", "windows_file"):
                    self.seen_queries.add(filename.casefold())
        if not self.system and len(self.logon) >= 5 and not self.spawn_edges(self.trigger):
            self.find(7, self.logon, "session: remote logon source (spawn edges absent)", "logged_on_to")

    # --------------------------------------------------------------- execution
    def _skip(self, tool: str, args: dict[str, Any]) -> bool:
        """A queued call that the graph has made redundant since it was queued."""
        reason = str(args.get("reasoning") or "")
        scope = (args.get("scope") or {}).get("type")
        if (
            tool == "get_entity"
            and self.graph.props(str(args.get("entity_id") or "")).get("image_path")
            and reason.startswith(("v33 neighbour", "child:"))
        ):
            return True  # process already hydrated by its own search
        if (
            tool == "search"
            and args.get("query") == self.trigger
            and scope == "win_process_create"
            and self.known_children(self.trigger)
        ):
            return True
        # A later id page can supply spawn edges after a session fallback was queued.
        return (
            tool == "search"
            and args.get("query") == self.logon
            and scope in {"windows_process", "logged_on_to"}
            and bool(self.spawn_edges(self.trigger))
            and not reason.startswith("inbound:")
        )

    def _clean_payload(self, tool: str, args: dict[str, Any], response: Any) -> tuple[Any, int | None]:
        """Public, decoded tool result (filtered to the chain) and the next search page."""
        raw = (getattr(response, "info", None) or {}).get("tool_result")
        if raw is None:
            raw = (getattr(response, "observation", None) or {}).get("last_tool_result")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except (ValueError, TypeError):
                raw = {}
        raw = decode_base64_properties(public_evidence(raw)) if isinstance(raw, (list, dict)) else {}
        page = next_page(raw, args) if tool == "search" else None
        scope = (args.get("scope") or {}).get("type")
        if tool == "search" and scope == "windows_service" and str(args.get("reasoning") or "").startswith("service:"):
            raw = services_for_image(raw, disk_image(self.tr_props.get("image_path")))
        if tool == "search" and scope == "network_connection":
            chain = process_tree(self.graph, [self.trigger]) | {self.trigger}
            linked = {
                str(e.get("target_id"))
                for e in self.graph.relations.values()
                if e.get("type") in {"connected_to", "accepted_connection_from"} and e.get("source_id") in chain
            }
            raw = keep_linked_connections(raw, linked)
        return raw, page

    def _after_response(
        self,
        tool: str,
        args: dict[str, Any],
        page: int | None,
        before: tuple[int, int],
        after: tuple[int, int],
    ) -> None:
        graph = self.graph
        if tool == "get_entity" and args.get("entity_id") in self.children_queued:
            child_id = args["entity_id"]
            self.children_opened.add(child_id)
            # An incomplete child entity cannot prove the image: one bounded search retry.
            if not graph.props(child_id).get("image_path") and child_id not in self.child_entity_retry:
                self.child_entity_retry.add(child_id)
                self.find(2, child_id, "child: retry incomplete child entity via search", "windows_process")
        if tool == "search" and args.get("query") in self.children_queued and not args.get("scope"):
            self.children_opened.add(args["query"])
        if tool != "search":
            return
        scope = (args.get("scope") or {}).get("type")
        self.result.searches.append({"query": args["query"], "scope": scope, "found": sum(after) - sum(before)})
        if args["query"] == self.trigger and scope is None and args.get("page_id", 1) == 1:
            self.first_probe_done = True
        if (
            page
            and scope == "network_connection"
            and self.network_pages_queued < 2
            and host_ip(graph, self.trigger) == args["query"]
        ):
            if self.find(2, args["query"], "connections: hydrate second SYSTEM page", "network_connection", page=page):
                self.network_pages_queued += 1
        if page and (scope == "windows_process" or (scope is None and args["query"] == self.trigger)):
            self.find(
                5,
                args["query"],
                "id: continuation page of trigger/children",
                scope,
                page=page,
                window=args.get("time_window"),
            )

    async def run(self, session: Any, on_evidence: EvidenceCallback) -> HarvestResult:
        graph, result = self.graph, self.result
        self.find(0, self.trigger, "id: collect trigger's outgoing relations (unscoped)")
        # The alert may already contain outgoing edges: queue their targets now.
        self.schedule()
        while self.work and result.calls < self.budget:
            _, _, tool, args = heapq.heappop(self.work)
            k = self.key_for(tool, args)
            self.queued.discard(k)
            if self._skip(tool, args) or k in self.done:
                continue
            self.done.add(k)
            response = await session.call_tool(tool, args)
            result.calls += 1
            if getattr(response, "task_result", None) is not None:
                on_evidence(tool, args, response)
                result.terminal = response.task_result
                return result
            raw, page = self._clean_payload(tool, args, response)
            # Keep all public facts, but never reward, labels or unrelated network sessions.
            if isinstance(getattr(response, "info", None), dict):
                clean_info = {**response.info, "tool_result": raw}
                if hasattr(response, "model_copy"):
                    response = response.model_copy(update={"info": clean_info})
                else:
                    response = copy.copy(response)
                    response.info = clean_info
            on_evidence(tool, args, response)
            before = len(graph.entities), len(graph.relations)
            graph.absorb(raw)
            after = len(graph.entities), len(graph.relations)
            self._after_response(tool, args, page, before, after)
            self.schedule()
            logger.info(
                "Harvest {}/{} {} {}: {} -> {}",
                result.calls,
                self.budget,
                tool,
                str(args.get("scope") or args.get("query") or args.get("entity_id") or args.get("relation_id"))[:70],
                before,
                after,
            )
        result.completed = True
        result.discovered_entities = len(graph.entities) - self.start_counts[0]
        result.discovered_relations = len(graph.relations) - self.start_counts[1]
        result.digest = harvest_digest(graph, self.trigger)
        return result


def _ref_id(value: Any) -> str | None:
    """A relation reference is either its id or an object with an id."""
    return value if isinstance(value, str) else value.get("id") if isinstance(value, dict) else None
