"""What the investigation has seen so far: ids, a compact index, the causal edges,
red flags and a cache of tool calls."""

from __future__ import annotations

import contextlib
import json
import ntpath
import re
from collections import Counter
from typing import Any

LABEL_FIELDS = (
    "hostname",
    "image_path",
    "cmdline",
    "user",
    "name",
    "path",
    "file_path",
    "ip",
    "remote_ip",
    "dest_ip",
    "domain",
    "key_path",
    "value_name",
    "subject",
    "sender",
    "url",
    "task_name",
    "service_name",
    "sam_account_name",
    "role",
)
ID_KEYS = {"id", "entity_id", "relation_id", "source_id", "target_id", "host_id", "ad_object_id"}

HUB_TYPES = {"host", "windows_user", "linux_user", "ad_object"}

# (label, regex) pairs. A hit while the model wants a benign verdict is challenged.
RED_FLAGS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ransomware: shadow-copy deletion",
        re.compile(
            r"vssadmin.{0,20}delete\s+shadows|wmic.{0,20}shadowcopy\s+delete"
            r"|bcdedit.{0,40}(recoveryenabled\s+no|bootstatuspolicy)",
            re.I,
        ),
    ),
    (
        "ransom/staging file extension",
        re.compile(r"\.(lockbit|loginblob\d*|locked|encrypted|crypt|kirbi)\b", re.I),
    ),
    (
        "credential theft",
        re.compile(
            r"mimikatz|sekurlsa|logonpasswords|lsass.{0,10}\.dmp|ntds\.dit"
            r"|\bSAM\b.{0,20}SYSTEM|hashes?\.txt|asrep|kerberoast",
            re.I,
        ),
    ),
    ("NTLM relay / responder", re.compile(r"-relay\b|-llmnr\b|-nbns\b|spooferip|responder", re.I)),
    (
        "encoded / download-and-run payload",
        re.compile(
            r"frombase64string|downloadstring|iex\s*\(|-enc(odedcommand)?\s"
            r"|-ep\s+bypass|-w\s+hidden|invoke-expression",
            re.I,
        ),
    ),
    (
        "anti-sandbox check",
        re.compile(r"vmware\|virtualbox|virtualbox\|vmware|-notmatch.{0,20}vmware", re.I),
    ),
    (
        "exec from user-writable path",
        re.compile(
            r"\\(temp|public|programdata)\\[^\\\"]+\.exe"
            r"|\\appdata\\[^\\\"]+\.exe",
            re.I,
        ),
    ),
    ("remote-exec service (PsExec-like)", re.compile(r"psexesvc|pipe\\PSEXESVC", re.I)),
    (
        "payment / bank-detail tampering",
        re.compile(r"update\s+\S*payee\S*\s+set|sort_code\s*=|account_no\s*=", re.I),
    ),
)


LOOKUP_ID_ARGS = {
    "get_entity": "entity_id",
    "get_relation": "relation_id",
    "get_ad_object_info": "ad_object_id",
}
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)


def is_external_ip(ip: str) -> bool:
    """True if ip is a routable (non-private, non-local) IPv4 address."""
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return False
    a, b = int(parts[0]), int(parts[1])
    if a in (10, 127, 0) or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31):
        return False
    if a == 169 and b == 254:  # link-local
        return False
    return 1 <= a <= 223


class InvestigationMemory:
    """Ids seen so far, a compact entity index and a cache of tool calls."""

    def __init__(self) -> None:
        self.known_ids: set[str] = set()
        self.index: dict[str, str] = {}
        self.cache: dict[str, dict[str, Any]] = {}
        self.rejected_ids: set[str] = set()
        self.fetched_ids: set[str] = set()
        self.trigger_ids: set[str] = set()
        self.calls_made: list[str] = []
        self.ad_object_ids: set[str] = set()
        self.relation_ids: set[str] = set()
        self.relation_types: dict[str, str] = {}
        self.opened_rel_types: Counter[str] = Counter()
        self.red_flags: dict[str, str] = {}  # label -> id (or "" ) where first seen
        self.alert_description: str = ""
        self.entity_types: dict[str, str] = {}
        self.relation_owner: dict[str, tuple[str, str, str]] = {}
        self._admin_conn_targets: set[str] = set()
        self.observed_nodes: dict[str, dict[str, Any]] = {}
        self.graph_edges: dict[str, tuple[str, str, str]] = {}
        self.focus_ids: set[str] = set()
        self.discovery_order: dict[str, int] = {}
        self.targeted_content_searches: int = 0
        # PsExec is not discriminative on its own (software deployments use it too),
        # so it is an ordinary red flag, not a veto on a benign verdict.
        self.strong_indicators = self.STRONG_INDICATORS - {"remote-exec service (PsExec-like)"}

    # Strong *observations* must be tested against context; weak ones require
    # corroboration and must never veto a benign verdict by themselves.
    STRONG_INDICATORS = frozenset(
        {
            "ransomware: shadow-copy deletion",
            "credential theft",
            "NTLM relay / responder",
            "remote-exec service (PsExec-like)",
            "payment / bank-detail tampering",
        }
    )

    def scan_flags(self, text: str, node_id: str) -> None:
        for label, pattern in RED_FLAGS:
            if label not in self.red_flags and pattern.search(text):
                self.red_flags[label] = node_id

    def strongly_suspicious(self) -> dict[str, str]:
        strong = self.strong_indicators
        return {
            k: v for k, v in self.red_flags.items() if k in strong or "web shell / RCE" in k or "winlogon spawned" in k
        }

    def analyze_entity(self, node: dict[str, Any]) -> None:
        """Derive behavioural red flags that a small model misreads.

        The model sees a connection or a child process but cannot judge whether it
        is anomalous. Here the CODE judges and files a plain-language conclusion,
        which is then injected into the context like any other red flag.
        """
        props = node.get("properties") if isinstance(node.get("properties"), dict) else node
        node_type = str(node.get("type", ""))
        node_id = str(node.get("id") or node.get("entity_id") or node.get("relation_id") or "")

        # 1. Network connections: external destination, C2 ports, admin-protocol fan-out.
        dst = str(props.get("dst_ip") or props.get("remote_ip") or props.get("dest_ip") or "")
        dport = str(props.get("dst_port") or props.get("remote_port") or props.get("dest_port") or "")
        direction = str(props.get("direction") or "")
        if dst and is_external_ip(dst):
            self.red_flags.setdefault(
                f"external connection to {dst}:{dport or '?'}",
                node_id,
            )
        if dport in {"4444", "8443", "1337", "9001"}:
            self.red_flags.setdefault(f"connection on known-C2 port {dport}", node_id)
        if dport in {"445", "5985", "5986", "3389"} and direction == "outbound":
            self._admin_conn_targets.add(dst or node_id)
            if len(self._admin_conn_targets) >= 3:
                self.red_flags.setdefault(
                    "outbound admin-protocol (SMB/WinRM/RDP) fan-out to 3+ hosts — lateral movement",
                    node_id,
                )

        # 2. Core OS processes (not just binaries under C:\Windows\System32).
        image = str(props.get("image_path") or props.get("process_name") or "").lower()
        quiet = {
            "system",
            "userinit.exe",
            "winlogon.exe",
            "lsass.exe",
            "services.exe",
            "smss.exe",
            "csrss.exe",
        }
        # Compare the executable basename, not substring 'system' in System32.
        executable = ntpath.basename(image.replace("/", "\\"))
        if dst and is_external_ip(dst) and executable in quiet:
            self.red_flags.setdefault(
                f"process {image or node_type} should never reach external hosts, "
                f"but connects to {dst} — injection or masquerade",
                node_id,
            )

        # A renamed Office document with a second unexplained extension is a
        # significant lead, although there are legitimate encryption/backup tools.
        path = str(props.get("path") or props.get("file_path") or "")
        if re.search(r"\.(?:docx?|xlsx?|pptx?|pdf|txt|csv)\.[a-z0-9_-]{3,18}$", path, re.I):
            self.red_flags.setdefault(
                f"document with appended extension (verify write/rename): {path[-110:]}",
                node_id,
            )

        # 3. Process parentage: a trusted parent spawning an unexpected child.
        parent = str(props.get("parent_image") or "").lower()
        child_shells = (
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
        )
        web_parents = ("w3wp.exe", "httpd.exe", "tomcat", "nginx.exe", "sqlservr.exe")
        if any(w in parent for w in web_parents) and any(c in image for c in child_shells):
            self.red_flags.setdefault(
                f"web/db server process ({parent}) spawned a shell ({image}) — web shell / RCE",
                node_id,
            )
        if "winlogon.exe" in parent and "userinit.exe" not in image and image:
            self.red_flags.setdefault(
                f"winlogon spawned {image} instead of userinit — persistence/injection",
                node_id,
            )

    def absorb(self, value: Any) -> None:
        """Collect ids and one-line summaries from any tool payload."""
        if isinstance(value, dict):
            nid = value.get("id") or value.get("entity_id") or value.get("relation_id") or ""
            # Never scan meta-data, tool descriptions or free-form LLM reasoning
            # as evidence. Only graph objects with a concrete type and id count.
            if isinstance(nid, str) and isinstance(value.get("type"), str):
                props = value.get("properties") or {}
                if not isinstance(props, dict):
                    props = {}
                self.scan_flags(json.dumps(props, ensure_ascii=False), str(nid))
                self.analyze_entity(value)
            node_id = value.get("id") or value.get("entity_id") or value.get("relation_id")
            node_type = value.get("type")
            if isinstance(node_id, str) and isinstance(node_type, str):
                self.index.setdefault(node_id, self._summary(value, node_type))
                self.observed_nodes[node_id] = value
                self.discovery_order.setdefault(node_id, len(self.discovery_order))
                if isinstance(value.get("source_id"), str) and isinstance(value.get("target_id"), str):
                    self.graph_edges[node_id] = (node_type, value["source_id"], value["target_id"])
                if "source_id" in value or "target_id" in value:
                    self.relation_ids.add(node_id)
                    self.relation_types[node_id] = str(node_type)
                else:
                    self.entity_types[node_id] = node_type
            relation_ids = value.get("relation_ids")
            if isinstance(relation_ids, dict) and isinstance(node_id, str):
                owner_type = str(node_type)
                for direction, ids in relation_ids.items():
                    for rid in ids if isinstance(ids, list) else []:
                        if not isinstance(rid, str):
                            continue
                        self.relation_ids.add(rid)
                        self.known_ids.add(rid)
                        self.discovery_order.setdefault(rid, len(self.discovery_order))
                        current = self.relation_owner.get(rid)
                        if current is None or current[1] in HUB_TYPES:
                            self.relation_owner[rid] = (node_id, owner_type, str(direction))
            for key, item in value.items():
                if key in ID_KEYS and isinstance(item, str):
                    self.known_ids.add(item)
                    self.discovery_order.setdefault(item, len(self.discovery_order))
                    if key == "ad_object_id":
                        self.ad_object_ids.add(item)
                self.absorb(item)
        elif isinstance(value, list):
            for item in value:
                self.absorb(item)
        elif isinstance(value, str):
            self.known_ids.update(UUID_RE.findall(value))
            if value.startswith(("{", "[")):
                with contextlib.suppress(json.JSONDecodeError):
                    self.absorb(json.loads(value))

    @staticmethod
    def _summary(node: dict[str, Any], node_type: str) -> str:
        if "source_id" in node or "target_id" in node:
            ts = node.get("timestamp") or ""
            return f"rel {node_type}: {node.get('source_id')} -> {node.get('target_id')} {ts}"
        props = node.get("properties") if isinstance(node.get("properties"), dict) else node
        labels = [f"{f}={str(props[f])[:80]}" for f in LABEL_FIELDS if props.get(f)]
        return f"{node_type}: " + ", ".join(labels[:4])

    def evidence_text(self, limit: int = 22) -> str:
        """Compact causal edge summary; use ids and types from actual results."""
        edges = list(self.graph_edges.items())
        prioritized = sorted(
            edges,
            key=lambda e: (
                0 if (e[1][1] in self.focus_ids or e[1][2] in self.focus_ids) else 1,
                1 if e[1][0] in {"hosts", "runs_process"} else 0,
            ),
        )
        return "\n".join(
            f"{rid} | {rel}: {self.index.get(src, src)[:90]} -> {self.index.get(dst, dst)[:90]}"
            for rid, (rel, src, dst) in prioritized[:limit]
        )

    @staticmethod
    def cache_key(tool_name: str, arguments: dict[str, Any]) -> str:
        args = {k: v for k, v in arguments.items() if k != "reasoning"}
        return f"{tool_name}:{json.dumps(args, sort_keys=True, default=str)}"
