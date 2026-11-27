"""Deterministic incident scoping and response mapping .

The LLM decides *whether* the activity is malicious and which processes are the
attacker's.  This module decides *what must be done* about it, from the graph the
agent has actually observed: which hosts to isolate, which identities to rotate,
which payloads to delete, which persistence to remove and which network peers to
block.  Every artifact is an id that was returned by the runtime.

Design rules:
- no invented ids: only entities/relations present in ``ObservedGraph``;
- response kinds follow the entity type (host -> host_to_isolate, user ->
  identity_to_rotate, ...); ``*_observed`` kinds only for pure evidence;
- tiers let you A/B precision vs recall on Practice without code changes.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from bluesec_agent.graph.observed_graph import (
    FILE_EXEC_RELATIONS,
    FILE_TYPES,
    FILE_WRITE_RELATIONS,
    IDENTITY_CHANGE_RELATIONS,
    PERSISTENCE_RELATIONS,
    PERSISTENCE_TYPES,
    PROCESS_TYPES,
    USER_TYPES,
    ObservedGraph,
)
from bluesec_agent.graph.queries import (
    SUSPICIOUS_PATH,
    SYSTEM_IMAGE,
    is_builtin_user,
    is_private_ip,
    process_tree,
)

REMOTE_ADMIN_PORTS = {22, 135, 139, 445, 3389, 5985, 5986, 47001}
AUTORUN_KEY = re.compile(
    r"\\(run|runonce|services|winlogon|image file execution options|appinit_dlls|"
    r"shell folders|explorer\\shell|silentprocessexit|lsa|print\\monitors|"
    r"bootexecute|currentversion\\windows)\b",
    re.I,
)
PAYLOAD_EXT = re.compile(
    r"\.(exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|jse|hta|scr|msi|lnk|dmp|7z|zip|rar|"
    r"tmp|bin|dat|raw|kirbi|ccache|so|sh|py|elf)$",
    re.I,
)


def _network_remote_ip(graph: ObservedGraph, nid: str) -> str | None:
    """Canonical EXTERNAL destination/source of an observed connection.

    The report acts on a single observed connection entity per distinct peer IP;
    never on every TCP session to the same peer.  Unknown/private addresses do
    not qualify as network blocks.
    """
    if graph.etype(nid) != "network_connection":
        return None
    props = graph.props(nid)
    for key in ("dst_ip", "remote_ip", "destination_ip", "src_ip", "source_ip"):
        address = str(props.get(key) or "").strip()
        if is_private_ip(address) is False:
            try:
                return str(ipaddress.ip_address(address))
            except ValueError:
                continue
    return None


def _dedupe_network_blocks(
    artifacts: list[dict[str, Any]],
    graph: ObservedGraph,
    limit: int = 2,
) -> list[dict[str, Any]]:
    """Preserve first (highest-ranked) block per external IP, capped per case."""
    seen: set[str] = set()
    result: list[dict[str, Any]] = []
    for artifact in artifacts:
        if artifact.get("kind") != "network_block":
            result.append(artifact)
            continue
        peer = _network_remote_ip(graph, str(artifact.get("entity_id") or ""))
        if peer is None or peer in seen or len(seen) >= limit:
            continue
        seen.add(peer)
        result.append(artifact)
    return result


@dataclass
class MappedArtifact:
    entity_id: str
    kind: str
    tier: int
    why: str


def map_response(
    graph: ObservedGraph,
    seed_processes: Iterable[str],
    *,
    max_tier: int = 2,
    include_observed_processes: bool = True,
    max_network_blocks: int = 2,
) -> list[dict[str, str]]:
    """Return ``ir_artifacts`` for a malicious verdict.

    Tier 1: hosts, actor identities, payloads, persistence, external peers.
    Tier 2: lateral-movement peers, exposed credentials, staged/deleted files.
    Tier 3: weaker context (any written file, any spawned process host).
    """
    seeds = list(seed_processes) or [t for t in graph.trigger_ids if graph.etype(t) in PROCESS_TYPES]
    procs = process_tree(graph, seeds)
    found: dict[tuple[str, str], MappedArtifact] = {}

    def add(nid: str | None, kind: str, tier: int, why: str) -> None:
        if not nid or tier > max_tier:
            return
        if graph.etype(nid) is None:
            return
        key = (nid, kind)
        if key not in found or found[key].tier > tier:
            found[key] = MappedArtifact(nid, kind, tier, why)

    users = graph.users_by_name()
    malicious_paths: set[str] = set()

    for pid in procs:
        ent = graph.entities.get(pid, {})
        p = graph.props(pid)
        if include_observed_processes:
            add(pid, "process_observed", 1, "attacker-controlled process")
        # 1. Compromised host.
        add(ent.get("host_id"), "host_to_isolate", 1, "attacker code executed here")
        for rel in graph.inc(pid, {"hosts"}):
            add(rel["source_id"], "host_to_isolate", 1, "attacker code executed here")
        # 2. Identity the attacker operated as.
        if not is_builtin_user(p.get("user")):
            for rel in graph.inc(pid, {"runs_process"}):
                add(rel["source_id"], "identity_to_rotate", 1, f"actor account {p.get('user')}")
            uid = users.get(str(p.get("user", "")).lower()) or users.get(str(p.get("user", "")).split("\\")[-1].lower())
            add(uid, "identity_to_rotate", 1, f"actor account {p.get('user')}")
            # Same user SID is stronger than display-name matching; search
            # returns the genuine windows_user entity rather than a guessed ID.
            user_sid = str(p.get("user_sid") or "").casefold()
            if user_sid:
                for candidate, user_node in graph.entities.items():
                    if (
                        user_node.get("type") in USER_TYPES
                        and str(
                            graph.props(candidate).get("sid") or graph.props(candidate).get("user_sid") or ""
                        ).casefold()
                        == user_sid
                    ):
                        add(candidate, "identity_to_rotate", 1, "confirmed trigger session SID")
        # 3. Credentials exposed on the command line (-u/-p, /user:, -Credential).
        cmd = str(p.get("cmdline") or "")
        for name, uid in users.items():
            if "\\" in name and name in cmd.lower():
                add(uid, "identity_to_rotate", 2, "credential used/exposed in command line")
        image = str(p.get("image_path") or "")
        if image and (SUSPICIOUS_PATH.search(image) or not SYSTEM_IMAGE.search(image)):
            # e.g. C:\Windows\Temp\python.exe or a PsExec-style C:\Windows\sync.exe
            malicious_paths.add(image.lower())
        # 4. Payloads: require BOTH a write by the causal chain AND
        # an execution of that file by a member of the same chain.
        executed_images = {
            str(graph.props(proc).get("image_path") or "").casefold().replace("/", "\\") for proc in procs
        }
        executed_file_ids = {edge["target_id"] for proc in procs for edge in graph.out(proc, FILE_EXEC_RELATIONS)}
        written_file_ids = {edge["target_id"] for proc in procs for edge in graph.out(proc, {"wrote_file"})}
        for rel in graph.out(pid, FILE_WRITE_RELATIONS | FILE_EXEC_RELATIONS):
            tid = rel["target_id"]
            tp = graph.props(tid)
            path = str(tp.get("path") or "")
            payload = bool(tp.get("is_executable") or PAYLOAD_EXT.search(path) or SUSPICIOUS_PATH.search(path))
            if graph.etype(tid) in FILE_TYPES:
                executed = tid in executed_file_ids or path.casefold().replace("/", "\\") in executed_images
                if tid in written_file_ids and executed and payload:
                    add(tid, "file_to_delete", 1, f"written and executed by chain: {path}")
                if path:
                    malicious_paths.add(path.lower())
            elif (
                graph.etype(tid) == "powershell_script"
                and path
                and tid in written_file_ids
                and tid in executed_file_ids
            ):
                add(tid, "file_to_delete", 1, f"written and executed script {path}")
        for rel in graph.out(pid, {"deleted_file"}):
            add(rel["target_id"], "cleanup_to_verify", 2, "attacker removed this file")
        # 5. Persistence.
        for rel in graph.out(pid, PERSISTENCE_RELATIONS):
            tid = rel["target_id"]
            ttype = graph.etype(tid)
            if ttype == "registry_key":
                key = str(graph.props(tid).get("path") or graph.props(tid).get("key_path") or "")
                add(tid, "persistence_to_remove", 1 if AUTORUN_KEY.search(key) else 3, key)
            elif ttype in PERSISTENCE_TYPES:
                add(tid, "persistence_to_remove", 1, rel["type"])
        # 6. Identity / group changes made by the attacker.
        for rel in graph.out(pid, IDENTITY_CHANGE_RELATIONS):
            add(rel["target_id"], "identity_to_rotate", 1, rel["type"])
        # 7. Network: external peers blocked, internal admin peers isolated.
        for rel in list(graph.out(pid, {"connected_to", "sent_data_to"})) + list(
            graph.out(pid, {"accepted_connection_from", "received_data_from"})
        ):
            cid = rel["target_id"]
            cp = graph.props(cid)
            inbound = rel["type"] in {"accepted_connection_from", "received_data_from"}
            peer = cp.get("src_ip") if inbound else cp.get("dst_ip")
            if is_private_ip(peer) is False and (
                str(cp.get("query_status") or "").upper() == "SUCCESS"
                and str(cp.get("fqdn") or "").lower().rstrip(".").endswith(".invalid")
            ):
                add(cid, "network_block", 1, f"verified suspicious domain {peer}")
            # A remote peer is not necessarily compromised merely because it
            # communicated with the trigger. Do not isolate it on direction/port
            # alone (especially for normal remote administration).
        for rel in graph.out(pid, {"opened_share_session", "remote_wmi_exec", "logged_on_to"}):
            if graph.etype(rel["target_id"]) == "host":
                add(rel["target_id"], "host_to_isolate", 2, rel["type"])

    # Persistence objects that point at an attacker file (service ImagePath, task action).
    for nid, ent in graph.entities.items():
        if ent.get("type") not in PERSISTENCE_TYPES:
            continue
        blob = " ".join(str(v) for v in (ent.get("properties") or {}).values()).lower()
        if any(path and path in blob for path in malicious_paths):
            add(nid, "persistence_to_remove", 1, "references attacker payload")
    # File entities for attacker images (e.g. C:\Windows\Temp\python.exe).
    for nid, ent in graph.entities.items():
        if ent.get("type") in FILE_TYPES:
            path = str((ent.get("properties") or {}).get("path", "")).lower()
            if (
                path
                and path in malicious_paths
                and nid in {e["target_id"] for proc in procs for e in graph.out(proc, {"wrote_file"})}
                and path.replace("/", "\\")
                in {str(graph.props(proc).get("image_path") or "").casefold().replace("/", "\\") for proc in procs}
            ):
                add(nid, "file_to_delete", 1, "observed write and subsequent execution")
    # Inbound external connections to hosts we isolate (e.g. RDP from internet).
    isolated = {a.entity_id for a in found.values() if a.kind == "host_to_isolate"}
    for nid, ent in graph.entities.items():
        if ent.get("type") == "network_connection" and ent.get("host_id") in isolated:
            p = ent.get("properties") or {}
            if str(p.get("query_status") or "").upper() == "SUCCESS" and str(p.get("fqdn") or "").lower().rstrip(
                "."
            ).endswith(".invalid"):
                add(nid, "network_block", 1, "successful reserved-domain DNS resolution")
    for nid, ent in graph.entities.items():
        if ent.get("type") in {"email", "email_attachment", "email_url"} and max_tier >= 2:
            add(nid, "mailbox_action", 2, "delivery vector")

    ordered = sorted(found.values(), key=lambda a: (a.tier, a.kind, a.entity_id))
    return _dedupe_network_blocks(
        [{"entity_id": a.entity_id, "kind": a.kind, "_tier": a.tier, "_why": a.why} for a in ordered],
        graph,
        limit=max_network_blocks,
    )


def strip_debug(artifacts: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [{"entity_id": a["entity_id"], "kind": a["kind"]} for a in artifacts]


def merge_submission(
    submission: dict[str, Any],
    graph: ObservedGraph,
    *,
    max_tier: int = 2,
    max_network_blocks: int = 2,
) -> dict[str, Any]:
    """High-precision remediation only; drop non-action *_observed artifacts."""
    if submission.get("verdict") != "malicious":
        return submission
    items = submission.get("ir_artifacts") or []
    seeds = [
        a.get("entity_id")
        for a in items
        if isinstance(a, dict) and graph.etype(a.get("entity_id", "")) in PROCESS_TYPES
    ]
    mapped = strip_debug(
        map_response(
            graph,
            seeds + graph.trigger_ids,
            max_tier=max_tier,
            include_observed_processes=False,
            max_network_blocks=max_network_blocks,
        )
    )
    priority = [
        "host_to_isolate",
        "identity_to_rotate",
        "persistence_to_remove",
        "file_to_delete",
        "network_block",
        "mailbox_action",
        "cleanup_to_verify",
    ]
    best: dict[str, str] = {}
    # The model may name a genuine but unrelated object. Only graph-justified
    # response actions survive into final artifacts; never emit *_observed.
    for item in mapped:
        if not isinstance(item, dict):
            continue
        nid, kind = item.get("entity_id"), item.get("kind")
        if not isinstance(nid, str) or kind not in priority or nid not in graph.entities:
            continue
        allowed = {
            "host_to_isolate": {"host"},
            "identity_to_rotate": USER_TYPES,
            "file_to_delete": FILE_TYPES | {"powershell_script"},
            "persistence_to_remove": PERSISTENCE_TYPES | {"registry_value"},
            "network_block": {"network_connection", "host"},
        }
        if kind in allowed and graph.etype(nid) not in allowed[kind]:
            continue
        old = best.get(nid)
        if old is None or priority.index(kind) < priority.index(old):
            best[nid] = kind
    return {
        **submission,
        "ir_artifacts": _dedupe_network_blocks(
            [{"entity_id": nid, "kind": kind} for nid, kind in best.items()], graph, limit=max_network_blocks
        ),
    }


# --------------------------------------------------------------------------
# Benign: cite the object that *authorizes* the activity, not the alert process.
# --------------------------------------------------------------------------
AUTHORIZING_RELATIONS = {
    "ran_scheduled_task",
    "created_scheduled_task",
    "started_service",
    "created_service",
    "executed_script",
    "logged_on_to",
    "established_vpn_session",
    "issued_by_template",
    "opened_handle_on_ad_object",
    "msi_install_completed",
}
ANCHOR_TYPES = {
    "scheduled_task",
    "windows_service",
    "powershell_script",
    "ad_object",
    "systemd_unit",
    "x509_certificate",
    "certificate_template",
    "vpn_session",
}
SKIP_FIELDS = {
    "md5",
    "sha1",
    "sha256",
    "sid",
    "user_sid",
    "pid",
    "parent_pid",
    "logon_id",
    "session_id",
    "timestamp",
    "start_time",
    "ad_object_id",
    "file_version",
    "src_port",
}
ADMIN_SHARE_PATH = re.compile(r"\\(netlogon|sysvol)\\|\\program files", re.I)


def _anchor_fields(props: dict[str, Any], limit: int = 4) -> list[str]:
    return [k for k, v in props.items() if k not in SKIP_FIELDS and v not in (None, "", [], {})][:limit]


def benign_anchor_evidence(graph: ObservedGraph, limit: int = 3) -> list[dict[str, Any]]:
    """Prefer actual peer host, account memberships, and service binary path.

    Never cite the trigger itself or source_id/target_id-only relations.
    """
    choices: list[tuple[int, dict[str, Any]]] = []
    trigger_ids = set(graph.trigger_ids)
    trigger_hosts = {
        graph.entities[t].get("host_id")
        for t in trigger_ids
        if t in graph.entities and graph.entities[t].get("host_id")
    } | {t for t in trigger_ids if graph.etype(t) == "host"}
    causal_procs = process_tree(graph, trigger_ids)
    causal_procs.update(t for t in trigger_ids if graph.etype(t) in PROCESS_TYPES)
    known_users = {str(graph.props(pid).get("user") or "").casefold() for pid in causal_procs} - {""}
    known_sids = {str(graph.props(pid).get("user_sid") or "").casefold() for pid in causal_procs} - {""}
    user_ids = {
        r.get("source_id")
        for r in graph.relations.values()
        if r.get("type") == "runs_process" and r.get("target_id") in causal_procs
    }
    observed_ips: set[str] = set()
    for pid in causal_procs:
        pp = graph.props(pid)
        for key in ("source_ip", "src_ip", "remote_ip", "client_ip"):
            if pp.get(key):
                observed_ips.add(str(pp[key]))
    for relation in graph.relations.values():
        rtype = relation.get("type")
        if rtype == "logged_on_to" and (
            relation.get("target_id") in trigger_hosts or relation.get("source_id") in user_ids
        ):
            rp = relation.get("properties") or {}
            for key in ("source_ip", "src_ip", "remote_ip", "client_ip"):
                if rp.get(key):
                    observed_ips.add(str(rp[key]))
        elif relation.get("source_id") in causal_procs and rtype in {
            "connected_to",
            "accepted_connection_from",
            "received_data_from",
            "sent_data_to",
        }:
            cp = graph.props(relation.get("target_id"))
            for key in ("dst_ip", "src_ip", "remote_ip", "source_ip"):
                if cp.get(key):
                    observed_ips.add(str(cp[key]))
    for hid in trigger_hosts:
        hp = graph.props(hid)
        for key in ("ip", "ip_address"):
            observed_ips.discard(str(hp.get(key) or ""))
    # Cite the changed *object* first, not its technical relation. For group
    # changes the added user can differ from the account that ran the trigger.
    changed_user_ids: set[str] = set()
    changed_service_ids: set[str] = set()
    written_file_ids: set[str] = set()
    for r in graph.relations.values():
        typ = r.get("type")
        src, dst = r.get("source_id"), r.get("target_id")
        if typ in {"added_to_group", "removed_from_group", "created_account"}:
            changed_user_ids.update(
                nid
                for nid in (src, dst)
                if (
                    graph.etype(nid) in USER_TYPES
                    or (
                        graph.etype(nid) == "ad_object"
                        and any(graph.props(nid).get(k) for k in ("username", "group_memberships"))
                    )
                )
            )
        if typ in {"created_service", "started_service", "modified_service"}:
            changed_service_ids.update(nid for nid in (src, dst) if graph.etype(nid) == "windows_service")
        if typ == "wrote_file" and src in causal_procs and graph.etype(dst) in FILE_TYPES:
            written_file_ids.add(dst)

    for nid, ent in graph.entities.items():
        if nid in trigger_ids:
            continue
        typ = ent.get("type")
        props = ent.get("properties") or {}
        if typ in USER_TYPES or (typ == "ad_object" and nid in changed_user_ids):
            username = str(props.get("username") or "").casefold()
            domain = str(props.get("domain") or "").casefold()
            sid = str(props.get("sid") or props.get("user_sid") or "").casefold()
            if (
                nid not in changed_user_ids
                and nid not in user_ids
                and sid not in known_sids
                and username not in known_users
                and (not domain or f"{domain}\\{username}" not in known_users)
                and any(known_users | known_sids | user_ids)
            ):
                continue
            fields = [k for k in ("group_memberships", "username") if props.get(k) is not None]
            priority = 0 if nid in changed_user_ids else 4
        elif typ == "windows_service":
            fields = [k for k in ("binary_path", "service_name") if props.get(k) is not None]
            priority = 0 if nid in changed_service_ids else 5
        elif typ == "host" and nid not in trigger_hosts and str(props.get("ip") or "") in observed_ips:
            fields = [k for k in ("hostname", "role") if props.get(k) is not None]
            priority = 1
        elif typ in FILE_TYPES and nid in written_file_ids:
            fields = [k for k in ("path", "file_path", "filename", "name") if props.get(k) is not None]
            priority = 2
        elif typ in ANCHOR_TYPES:
            fields = _anchor_fields(props, 2)
            priority = 6
        else:
            continue
        if fields:
            choices.append((priority, {"anchor": "entity", "entity_id": nid, "property_fields": fields[:2]}))
    choices.sort(key=lambda x: (x[0], x[1]["entity_id"]))
    return [item for _, item in choices[:limit]]


def merge_benign(submission: dict[str, Any], graph: ObservedGraph, *, limit: int = 3) -> dict[str, Any]:
    if submission.get("verdict") != "benign":
        return submission
    selected = benign_anchor_evidence(graph, limit)
    cited = {x["entity_id"] for x in selected}
    for item in submission.get("legitimacy_evidence") or []:
        if len(selected) >= limit or not isinstance(item, dict) or item.get("anchor") != "entity":
            continue
        nid = item.get("entity_id")
        if nid in graph.trigger_ids or nid in cited or nid not in graph.entities:
            continue
        typ = graph.etype(nid)
        if typ not in {"host", *USER_TYPES, "windows_service", *ANCHOR_TYPES}:
            if not (
                typ in FILE_TYPES
                and any(
                    r.get("type") == "wrote_file"
                    and r.get("target_id") == nid
                    and r.get("source_id") in process_tree(graph, graph.trigger_ids)
                    for r in graph.relations.values()
                )
            ):
                continue
        props = graph.props(nid)
        fields = [f for f in (item.get("property_fields") or []) if f in props and f not in {"source_id", "target_id"}][
            :2
        ]
        if fields:
            selected.append({"anchor": "entity", "entity_id": nid, "property_fields": fields})
            cited.add(nid)
    return {**submission, "legitimacy_evidence": selected}


def benign_to_malicious(
    submission: dict[str, Any], issues: Iterable[Any], hard_codes: set[str], graph: ObservedGraph
) -> dict[str, Any] | None:
    """Overrule a benign verdict when a deterministic detector raised a hard attack code.

    ``issues`` are objects with ``code`` and ``entity_ids`` (``threat.semantic_validator.ClaimIssue``).
    """
    if submission.get("verdict") != "benign" or not hard_codes:
        return None
    hard = [i for i in issues if getattr(i, "code", "") in hard_codes]
    if not hard:
        return None
    ids = [n for i in hard for n in getattr(i, "entity_ids", ()) if graph.etype(n)]
    ids += [t for t in graph.trigger_ids if graph.etype(t) in PROCESS_TYPES]
    seen: list[str] = []
    for n in ids:
        if n not in seen:
            seen.append(n)
    artifacts = strip_debug(map_response(graph, seen + graph.trigger_ids, max_tier=2, include_observed_processes=False))
    if not artifacts:
        return None
    codes = ", ".join(sorted({i.code for i in hard}))
    return {
        "verdict": "malicious",
        "ir_artifacts": artifacts,
        "reasoning": (
            submission.get("reasoning", "")[:600] + f" | Overruled by verified detector "
            f"findings that the benign account does not explain: {codes}."
        ),
    }
