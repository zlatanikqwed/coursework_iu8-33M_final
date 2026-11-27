"""Small graph and payload helpers used by the evidence harvester."""

from __future__ import annotations

import base64
import ipaddress
import json
import ntpath
import re
from datetime import datetime, timedelta
from typing import Any

from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.graph.queries import process_tree
from bluesec_agent.models import RelationSearchType

FILE_PATH_RE = re.compile(
    r'(?:[A-Za-z]:\\|\\\\)[^\s"\'<>|]+\.(?:exe|dll|ps1|vbs|bat|cmd|js|lnk|msi|py|sys)',
    re.I,
)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Kernel pseudo-processes do not have a disk-backed executable image.
PSEUDO_IMAGES = {"system", "registry", "memcompression"}
RELATION_SEARCH_TYPES = set(RelationSearchType.__args__)


def disk_image(value: object) -> str:
    """Only search for a filename when the image is an actual path with suffix."""
    text = str(value or "").strip().strip('"')
    if not text or text.casefold() in PSEUDO_IMAGES:
        return ""
    if not (ntpath.isabs(text) or re.match(r"^[A-Za-z]:[\\/]", text)):
        return ""
    name = ntpath.basename(text)
    if not re.search(r"\.(?:exe|dll|sys|com|scr|ps1|bat|cmd)$", name, re.I):
        return ""
    return text


def services_for_image(raw: Any, image: str) -> Any:
    """Keep only returned service entities matching the actual trigger image."""
    expected = image.strip().strip('"').replace("/", "\\").casefold()
    if not expected:
        return raw
    if isinstance(raw, list):
        return [v for item in raw if (v := services_for_image(item, image)) is not None]
    if not isinstance(raw, dict):
        return raw
    if raw.get("type") == "windows_service":
        props = raw.get("properties") or {}
        command = str(props.get("binary_path") or props.get("image_path") or "")
        command = command.replace("/", "\\").casefold().strip()
        if command.startswith('"') and '"' in command[1:]:
            binary = command.split('"', 2)[1]
        else:
            binary = command.split(" ", 1)[0]
        if binary != expected:
            return None
    return {
        key: services_for_image(value, image) if isinstance(value, (dict, list)) else value
        for key, value in raw.items()
    }


def parent_is_services(props: dict[str, Any], graph: ObservedGraph, trigger: str) -> bool:
    """Confirm a services.exe parent from observed process properties or graph."""
    for field in ("parent_image", "parent_image_path", "parent_process_image"):
        if ntpath.basename(str(props.get(field) or "").strip('"')).casefold() == "services.exe":
            return True
    parent_pid = props.get("parent_pid")
    for ent in graph.entities.values():
        p = ent.get("properties") or {}
        if (
            parent_pid is not None
            and ent.get("type") == "windows_process"
            and p.get("pid") == parent_pid
            and ntpath.basename(str(p.get("image_path") or "")).casefold() == "services.exe"
        ):
            return True
    return any(
        ntpath.basename(str(graph.props(str(r.get("source_id"))).get("image_path") or "")).casefold() == "services.exe"
        for r in graph.inc(trigger, {"win_process_create", "parent_of"})
    )


def next_page(raw: Any, args: dict[str, Any]) -> int | None:
    """Only paginate on a server hint, or a full first page (10 hits)."""
    if args.get("page_id", 1) != 1 or not isinstance(raw, dict):
        return None
    for key in ("next_page_id", "next_page", "nextPageId"):
        try:
            n = int(raw.get(key))
            if n == 2:
                return n
        except (ValueError, TypeError):
            pass
    for key in ("results", "items", "entities", "relations"):
        if isinstance(raw.get(key), list) and len(raw[key]) >= 10:
            return 2
    return None


def decode_base64_properties(value: Any) -> Any:
    """Decode public PowerShell EncodedCommand inside retrieved entity fields."""
    if isinstance(value, list):
        return [decode_base64_properties(item) for item in value]
    if not isinstance(value, dict):
        return value
    out = {k: decode_base64_properties(v) for k, v in value.items()}
    for key in ("cmdline", "command_line", "command"):
        text = out.get(key)
        if not isinstance(text, str) or "_decoded" in out:
            continue
        match = re.search(r"-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]{24,})", text, re.I)
        if match:
            try:
                decoded = base64.b64decode(match.group(1) + "=" * (-len(match.group(1)) % 4)).decode("utf-16-le")
                if any(ch.isalpha() for ch in decoded):
                    out[key + "_decoded"] = decoded[:1600]
            except (ValueError, UnicodeDecodeError):
                pass
    return out


def session_window_12h(props: dict[str, Any]) -> dict[str, str] | None:
    """Twelve-hour session window including post-trigger child execution."""
    value = props.get("start_time")
    if not isinstance(value, str):
        return None
    try:
        start = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if start.tzinfo is None:
            return None
        return {
            "from": (start - timedelta(minutes=15)).isoformat(),
            "to": (start + timedelta(hours=11, minutes=45)).isoformat(),
        }
    except ValueError:
        return None


def find_ips(value: Any) -> set[str]:
    text = json.dumps(value, default=str) if not isinstance(value, str) else value
    result = set()
    for s in IPV4_RE.findall(text):
        try:
            ip = ipaddress.ip_address(s)
            if not ip.is_unspecified and not ip.is_multicast and not ip.is_loopback:
                result.add(s)
        except ValueError:
            pass
    return result


def host_ip(graph: ObservedGraph, trigger_id: str) -> str:
    """Known local host IP, never guessed from remote connection addresses."""
    host_id = (graph.entities.get(trigger_id) or {}).get("host_id")
    prop = graph.props(str(host_id or ""))
    for field in ("ip", "ip_address", "ipv4", "primary_ip"):
        for ip in sorted(find_ips(prop.get(field) or "")):
            return ip
    return ""


def keep_linked_connections(raw: Any, ids: set[str]) -> Any:
    """Keep ONLY connection entities referenced by the trigger-chain edges.

    A host-wide scoped search may include unrelated concurrent sessions. Those
    must not leak into the guard, LLM or benign evidence as case evidence.
    """
    if isinstance(raw, list):
        return [item for x in raw if (item := keep_linked_connections(x, ids)) is not None]
    if not isinstance(raw, dict):
        return raw
    if raw.get("type") == "network_connection" and raw.get("id") not in ids:
        return None
    return {
        key: keep_linked_connections(val, ids)
        if isinstance(val, dict)
        else keep_linked_connections(val, ids)
        if isinstance(val, list)
        else val
        for key, val in raw.items()
    }


def suspicious_file_queries(graph: ObservedGraph, trigger_id: str) -> list[str]:
    paths: list[str] = []
    participants = process_tree(graph, [trigger_id])
    for pid in participants:
        p = graph.props(pid)
        image = str(p.get("image_path") or "")
        cmd = str(p.get("cmdline") or "")
        # Do not waste searches on standard signed system binaries.
        if disk_image(image) and any(
            s in image.lower() for s in ("\\temp\\", "\\appdata\\", "\\programdata\\", "\\public\\", "\\downloads\\")
        ):
            paths.append(ntpath.basename(image))
        for path in FILE_PATH_RE.findall(cmd):
            if any(
                s in path.lower() for s in ("\\temp\\", "\\appdata\\", "\\programdata\\", "\\public\\", "\\downloads\\")
            ) or path.lower().endswith((".ps1", ".vbs", ".js")):
                paths.append(ntpath.basename(path))
    return list(dict.fromkeys(t for t in paths if len(t) >= 5))[:3]


def trigger_process(graph: ObservedGraph) -> str | None:
    types = {"windows_process", "linux_process"}
    return next((s for s in graph.trigger_ids if graph.etype(s) in types), None)


# The trigger's parent is the interactive session shell – opening it adds nothing.
SESSION_SHELL_PARENT = re.compile(r"(?:^|\\)(?:userinit|explorer|winlogon|wininit|smss)\.exe$", re.I)
# Direct-neighbour endpoints that rarely change the verdict.
LOW_VALUE_NEIGHBOUR_EDGES = {
    "invoked_cmdlet",
    "opened_handle",
    "loaded_module",
    "loaded_image",
    "loaded_driver",
    "queried_registry",
    "read_registry_value",
    "queried_dns",
    "resolved_dns",
}
# Process-creation edges on both platforms.
SPAWN_EDGE_TYPES = {
    "win_process_create",
    "created_process",
    "parent_of",
    "linux_process_create",
    "execve_transitioned",
    "forked",
}
