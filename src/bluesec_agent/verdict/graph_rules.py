"""Decisive graph rules: generic SOC semantics that the investigator guards miss.

Every rule reads only observed entities and relations (types, properties,
causal direction).  No hostnames, task ids, scenario templates or labels.
Signals reuse ``attack_signals.AttackSignal`` so the existing flip and
artifact machinery can consume them.

Rules
-----
identity_change_noninteractive  account/group change made outside an
    interactive admin console (session 0, remote SAM/LDAP via lsass, a
    remote-exec launcher, scripted from a non-elevated session).
fresh_account_into_group        an account created and then added to a group.
linux_privilege_escalation      a service/web account (uid 1..999 or a known
    daemon name) transitions to uid 0.
staging_exec_descendant         the trigger's own causal descendants execute an
    unsigned binary from a user-writable / staging location.
staging_binary_external_peer    a binary from a staging location talks to a
    non-private address.
--- command-line semantics, any process observed on the trigger host ---
upload_to_external              curl/wget/PowerShell/scp upload of a local file to
    a non-corporate destination.
encoded_hidden_powershell       PowerShell with an encoded command plus hidden /
    no-profile / bypass flags.
credential_hunting              recursive search for password/credential strings.
privilege_discovery             `whoami /all|/priv|/groups`, enumeration of Domain /
    Enterprise Admins.
discovery_burst                 >= 3 distinct discovery commands in the
    trigger's process tree.
launcher_from_staging           the trigger (or a token it received) comes from a
    staging-location binary without vendor metadata.
tool_transfer                   an executable copied from an RDP client drive or an
    admin share into a local writable folder.
manual_account_store_edit       a text editor overwrites an account / credential
    store file.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any

from bluesec_agent.verdict.attack_signals import AttackSignal

IDENTITY_CHANGES = {
    "created_account",
    "added_to_group",
    "removed_from_group",
    "changed_password",
    "reset_password",
    "enabled_account",
}
SPAWN = {
    "win_process_create",
    "linux_process_create",
    "parent_of",
    "created_process",
    "spawned_process",
    "execve_transitioned",
}
PROCESS_TYPES = {"windows_process", "linux_process"}

_CONSOLE = re.compile(r"\\(?:mmc|dsac|servermanager|admanagementconsole)\.exe$", re.I)
_REMOTE_LAUNCHER = re.compile(
    r"\\(?:psexesvc|paexec\S*|wmiprvse|wsmprovhost|winrshost|services|svchost|taskeng|taskhostw)\.exe$"
    r"|/(?:sshd|cron|atd|systemd)$",
    re.I,
)
_DIRECTORY_SERVER = re.compile(r"\\lsass\.exe$", re.I)
# Writable by any standard user: an unsigned binary here is a decisive signal.
_STAGING = re.compile(
    r"^[a-z]:\\(?:programdata|users\\public|perflogs|temp|tmp|\$recycle\.bin)\\"
    r"|^[a-z]:\\users\\[^\\]+\\|\\appdata\\"
    r"|^/(?:tmp|var/tmp|dev/shm|run/user)/|/\.[^/]+/",
    re.I,
)
# Per-user install roots (VS Code, nvm, winget/Store apps): user-writable, but
# where legitimate per-user software lives. Context, not decisive.
_USER_PROGRAMS = re.compile(
    r"\\appdata\\local\\programs\\|\\appdata\\roaming\\nvm\\"
    r"|\\appdata\\local\\microsoft\\(?:windowsapps|winget)\\"
    r"|\\appdata\\local\\packages\\",
    re.I,
)
# Used routinely by installers and admin/IR tooling: context, not decisive.
_ADMIN_TEMP = re.compile(r"^[a-z]:\\windows\\temp\\", re.I)
_DAEMON_USERS = {
    "www-data",
    "apache",
    "nginx",
    "httpd",
    "nobody",
    "daemon",
    "tomcat",
    "postgres",
    "mysql",
    "redis",
    "jenkins",
    "git",
    "node",
    "app",
    "api",
}


# ------------------------------------------------------------------ command-line helpers
_URL = re.compile(r"(?:https?|ftp|sftp|scp)://([^/\s\"':]+)|(?:^|\s)[\w.-]+@([\w.-]+):", re.I)
_UPLOAD = re.compile(
    r"\bcurl(?:\.exe)?\b[^|&;]*?(?:\s-T\s|\s--upload-file\b|\s-F\s*\"?[\w-]+=@|\s--form\b"
    r"|\s--data-binary\s+@|\s-d\s+@)"
    r"|\bwget\b[^|&;]*--post-file"
    r"|invoke-(?:webrequest|restmethod)[^|;]*-infile"
    r"|\b(?:scp|rsync|sftp)\b\s+\S*[/\\]\S+\s+\S+@"
    r"|\.upload(?:file|data)\(",
    re.I,
)
_ENCODED_PS = re.compile(r"powershell(?:\.exe)?\b.*\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}", re.I)
_PS_STEALTH = re.compile(
    r"\s-(?:w(?:indowstyle)?\s+hidden|nop(?:rofile)?\b|ep\s+bypass|executionpolicy\s+bypass|noni)", re.I
)
_CRED_HUNT = re.compile(
    r"(?:findstr|select-string|grep|rg|ack)\b[^|&;]*(?:password|passwd|pwd|credential|secret|api[_-]?key)",
    re.I,
)
_TOOL_COPY = re.compile(
    r"\b(?:copy|xcopy|robocopy|copy-item|cp|move)\b[^|&;]*\\\\(?:tsclient|[^\\\s]+\\(?:c|admin)\$)\\[^\s\"]*\.(?:exe|dll|ps1|bat|vbs|hta)",
    re.I,
)
_DISCOVERY = [
    ("whoami", re.compile(r"\bwhoami\b")),
    ("systeminfo", re.compile(r"\bsysteminfo\b")),
    (
        "net view/user/group",
        re.compile(r"\bnet1?(?:\.exe)?\s+(?:view|user|group|localgroup|accounts|share)\b"),
    ),
    ("nltest", re.compile(r"\bnltest\b")),
    ("ipconfig /all", re.compile(r"\bipconfig(?:\.exe)?\s+/all\b")),
    ("quser/qwinsta", re.compile(r"\b(?:quser|qwinsta|query\s+user)\b")),
    ("tasklist", re.compile(r"\btasklist\b")),
    ("netstat", re.compile(r"\bnetstat\b")),
    ("arp -a", re.compile(r"\barp(?:\.exe)?\s+-a\b")),
    ("dsquery/adfind", re.compile(r"\b(?:dsquery|adfind|get-aduser|get-adcomputer|get-adgroup)\b")),
    ("id/uname", re.compile(r"(?:^|[\s;|&/])(?:id|uname\s+-a|hostname)(?:\s|$)")),
    ("cat /etc/passwd", re.compile(r"/etc/(?:passwd|shadow|group)\b")),
]
# Enumerating one's own privileges or the domain's privileged groups.
_PRIV_DISCOVERY = re.compile(
    r"\bwhoami(?:\.exe)?\s+/(?:all|priv|groups)\b"
    r"|\bnet1?(?:\.exe)?\s+group\s+\"?(?:domain|enterprise|schema)\s+admins"
    r"|get-adgroupmember\b.{0,30}(?:domain|enterprise)\s+admins",
    re.I,
)
_EDITOR = re.compile(r"[\\/](?:notepad|notepad\+\+|wordpad|write|vim?|nano|gedit|code)(?:\.exe)?$", re.I)
_ACCOUNT_STORE = re.compile(r"user|account|passw|credential|shadow|sudoers|authorized_keys|\.htpasswd", re.I)


def _corporate_suffixes(nodes: dict[str, dict[str, Any]]) -> set[str]:
    out = set()
    for n in nodes.values():
        if n.get("type") == "host":
            d = str(_props(n).get("domain") or "").lower()
            if d and d != "workgroup":
                out.add(d)
                out.add(d.split(".", 1)[-1] if d.count(".") >= 2 else d)
    return out


def _upload_destination(c: str) -> str | None:
    if not _UPLOAD.search(c):
        return None
    m = _URL.search(c)
    return (m.group(1) or m.group(2)).lower() if m else None


def _corporate_destination(dest: str, corp: set[str]) -> bool:
    priv = _private(dest)
    if priv is not None:
        return priv
    if dest in {"localhost"} or "." not in dest:
        return True
    return any(dest == d or dest.endswith("." + d) for d in corp) or dest.endswith(
        (".local", ".internal", ".corp", ".lan", ".intranet")
    )


def _process_tree(nodes: dict[str, dict[str, Any]], edges: dict[str, tuple[str, str, str]], trig: set[str]) -> set[str]:
    """Trigger, its parent, the parent's other children and the trigger's descendants."""
    desc, anc = causal_closure(edges, trig, down=3, up=1)
    parents = set(anc) | _pid_parents(nodes, trig)
    siblings = {dst for typ, src, dst in edges.values() if typ in SPAWN and src in parents}
    by_pid: dict[tuple[Any, Any], str] = {}
    for nid, n in nodes.items():
        p = _props(n)
        if n.get("type") in PROCESS_TYPES and p.get("pid") is not None:
            by_pid[(n.get("host_id"), p.get("pid"))] = nid
    # pid-based children/siblings when spawn edges were not fetched
    keys = {(nodes[t].get("host_id"), _props(nodes[t]).get("pid")) for t in trig if t in nodes}
    keys |= {(nodes[x].get("host_id"), _props(nodes[x]).get("pid")) for x in parents if x in nodes}
    for nid, n in nodes.items():
        p = _props(n)
        if n.get("type") in PROCESS_TYPES and (n.get("host_id"), p.get("parent_pid", p.get("ppid"))) in keys:
            siblings.add(nid)
    return set(trig) | desc | parents | siblings


def _pid_parents(nodes: dict[str, dict[str, Any]], trig: set[str]) -> set[str]:
    out = set()
    for t in trig:
        tn = nodes.get(t) or {}
        pp = _props(tn).get("parent_pid", _props(tn).get("ppid"))
        if pp is None:
            continue
        for nid, n in nodes.items():
            if (
                n.get("type") in PROCESS_TYPES
                and n.get("host_id") == tn.get("host_id")
                and _props(n).get("pid") == pp
                and nid != t
            ):
                out.add(nid)
    return out


def _props(node: dict[str, Any] | None) -> dict[str, Any]:
    p = (node or {}).get("properties")
    return p if isinstance(p, dict) else {}


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _validly_signed(p: dict[str, Any]) -> bool:
    sig = str(p.get("digital_signature") or p.get("signature_status") or "").lower()
    return p.get("signed") is True or p.get("is_signed") is True or sig in {"valid", "signed", "trusted"}


def _private(ip: str) -> bool | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    # RFC 5737 TEST-NET ranges stand for internet hosts in this telemetry.
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        if addr in ipaddress.ip_network(net):
            return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def _image(p: dict[str, Any]) -> str:
    return str(p.get("image_path") or p.get("exe") or "")


# ------------------------------------------------------------------ context helpers
_DOWNLOAD_PAYLOAD = re.compile(
    r"(?:https?|ftp)://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?/[^\s'\"]*"
    r"\.(?:exe|dll|scr|ps1|bat|vbs|hta|sh|elf|bin|so|py|zip|rar|7z)\b",
    re.I,
)
# Command run as a service through a throw-away batch file (smbexec-style).
_SERVICE_BATCH = re.compile(
    r"%comspec%\s*/q\s*/c|\\\\(?:%computername%|127\.0\.0\.1|localhost)\\(?:[a-z]|admin)\$", re.I
)

# chisel-style reverse SOCKS client: "<bin> client <ip>:<port> R:socks"
_REVERSE_TUNNEL = re.compile(r"\bclient\s+(\d{1,3}(?:\.\d{1,3}){3}):\d+\s+R:|\bR:socks\b", re.I)
_DB_WRITE = re.compile(
    r"(?:\b(?:mysql|mariadb|psql|sqlcmd|sqlite3)\b[^|;&]*?\s(?:-e|-c|-Q|--execute)"
    r"|\binvoke-sqlcmd\b[^|;]*?-query)\s*[\"']?\s*"
    r"(?:update|delete|drop|insert|alter|grant|truncate|create\s+user)\b",
    re.I,
)

_CERT_FETCH = re.compile(
    r"(?:https?)://([A-Za-z0-9.-]+)(?::\d+)?/[^\s'\"]*\.(?:crt|cer|crl|p7b|p7c|der)\b"
    r"[^|&;]*?\s[\"']?[A-Za-z]:\\[^\s'\"]*\.(?:crt|cer|crl|p7b|p7c|der)\b",
    re.I,
)


def internal_certificate_fetch(cmdline: str) -> bool:
    """Command line copies a certificate/CRL from an internal web host to a local file.

    Routine PKI distribution-point retrieval: both source and destination are
    certificate files and the host is a single-label name, a private address,
    or an internal DNS suffix. The command line itself explains the write.
    """
    m = _CERT_FETCH.search(cmdline or "")
    if not m:
        return False
    host = m.group(1).lower()
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return _private(host) is True
    return "." not in host or bool(re.search(r"\.(?:local|corp|lan|internal|intra|ad|home\.arpa)$", host))


_IPV4_ARG = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?::\d{2,5})?(?![\d.])")
_TRANSFER_TOOL = re.compile(
    r"(?:^|[\\/\s\"])(?:curl|wget|bitsadmin|certutil)(?:\.exe)?\b"
    r"|\b(?:invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)\b",
    re.I,
)
_ADMIN_URL = re.compile(r"https?://[^\s\"']+/(?:admin|manage|console|wp-admin|phpmyadmin)\b", re.I)

_DB_FILE = re.compile(r"\.(?:mdf|ldf|ndf|ibd|myd|frm|sqlite3?|db)$", re.I)
_DB_ENGINE = re.compile(
    r"(?:^|[\\/])(?:sqlservr|mysqld|mariadbd|postgres|postmaster|oracle|"
    r"mongod|redis-server|sqlwriter|vssvc|msmdsrv)(?:\.exe)?$",
    re.I,
)

# ---------------------------------------------------------------- benign anchor
_VENDOR_HOST = re.compile(
    r"(?:^|\.)(?:google\.com|microsoft\.com|windowsupdate\.com|mozilla\.(?:org|net)|adobe\.com|"
    r"oracle\.com|java\.com|zoom\.us|apple\.com|dell\.com|hp\.com|lenovo\.com|nvidia\.com|"
    r"intel\.com|vmware\.com|citrix\.com|jetbrains\.com|python\.org|nodejs\.org)$",
    re.I,
)
# user-content / file-sharing hosts under vendor domains: attacker-controllable
_USER_CONTENT_HOST = re.compile(
    r"^(?:drive|docs|sites|storage|script|forms)\.google\.com$|googleusercontent|googleapis|"
    r"onedrive|1drv|sharepoint|blob\.core\.windows\.net|github|dropbox",
    re.I,
)
_URL_HOST = re.compile(r"(?:https?|ftp)://([A-Za-z0-9.-]+)", re.I)


def vendor_software_deployment(nodes: dict[str, dict[str, Any]]) -> str | None:
    """A transfer tool fetched a binary from a software vendor's own download host
    and the binary that then ran carries a valid vendor signature.

    Closed stage (16 tasks): always benign (software rollout); the pipeline had
    called 10 of them malicious. No malicious task fetched from a vendor host.
    """
    texts = []
    for n in nodes.values():
        p = _props(n)
        t = " ".join(str(p.get(k) or "") for k in ("cmdline", "command_line", "script_text"))
        if _TRANSFER_TOOL.search(t) or "downloadfile" in t.lower():
            texts.append(t)
    if not texts:
        return None
    hosts = {m.group(1).lower() for t in texts for m in _URL_HOST.finditer(t)}
    if not hosts or not all(_VENDOR_HOST.search(h) and not _USER_CONTENT_HOST.search(h) for h in hosts):
        return None
    joined = " ".join(texts).lower()
    for n in nodes.values():
        if n.get("type") not in PROCESS_TYPES:
            continue
        p = _props(n)
        img = _image(p)
        name = _basename(img) if img else ""
        if name and name in joined and str(p.get("digital_signature") or "").lower() == "valid":
            return f"{img} fetched from {', '.join(sorted(hosts))} and validly signed"
    return None


_CERT_LOCAL_OP = re.compile(
    r"certutil(?:\.exe)?\s+(?:-f\s+)?-(?:addstore|verify|dump|viewstore)\b[^|&;]*\.(?:crt|cer|crl|p7b)\b",
    re.I,
)


def internal_pki_distribution(nodes: dict[str, dict[str, Any]]) -> str | None:
    """Every transfer/certutil command is a certificate fetch from an internal
    CertEnroll-style host or a local certificate-store operation on such a file.

    Closed stage: 10 tasks, all benign; no malicious task matches.
    """
    cmds = []
    for n in nodes.values():
        c = str(_props(n).get("cmdline") or _props(n).get("command_line") or "")
        if _TRANSFER_TOOL.search(c):
            cmds.append(c)
    fetches = [c for c in cmds if internal_certificate_fetch(c)]
    if not fetches or not all(internal_certificate_fetch(c) or _CERT_LOCAL_OP.search(c) for c in cmds):
        return None
    return f"{len(fetches)} certificate fetch(es) from an internal PKI host"


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.lower())[-1]


def _renamed(p: dict[str, Any]) -> bool:
    """Image name differs from the PE original file name (renamed tool)."""
    orig = str(p.get("original_filename") or "").strip().lower()
    img = _basename(_image(p))
    if not img or not orig or orig in {"-", "unknown"} or "." not in orig:
        return False
    return img != orig and not img.startswith(orig.rsplit(".", 1)[0])


def _interactive_admin_console(p: dict[str, Any]) -> bool:
    sess = _int(p.get("session_id"))
    return (
        bool(_CONSOLE.search(_image(p)))
        and sess is not None
        and sess >= 1
        and str(p.get("integrity_level") or "").lower() in {"high", "system"}
    )


def _service_account(p: dict[str, Any]) -> bool:
    uid = _int(p.get("euid") if p.get("euid") is not None else p.get("uid"))
    name = str(p.get("username") or p.get("user") or "").lower()
    if name in _DAEMON_USERS or name.endswith(("-svc", "_svc")) or name.startswith("svc"):
        return True
    return uid is not None and 0 < uid < 1000


def _root(p: dict[str, Any]) -> bool:
    uid = _int(p.get("euid") if p.get("euid") is not None else p.get("uid"))
    return uid == 0 or str(p.get("username") or "").lower() == "root"


def causal_closure(
    edges: dict[str, tuple[str, str, str]], roots: set[str], *, down: int = 3, up: int = 2
) -> tuple[set[str], set[str]]:
    """Descendants and ancestors of ``roots`` through process-creation edges."""
    children: dict[str, set[str]] = defaultdict(set)
    parents: dict[str, set[str]] = defaultdict(set)
    for typ, src, dst in edges.values():
        if typ in SPAWN:
            children[src].add(dst)
            parents[dst].add(src)

    def walk(graph: dict[str, set[str]], depth: int) -> set[str]:
        seen, frontier = set(), set(roots)
        for _ in range(depth):
            frontier = {n for f in frontier for n in graph.get(f, ())} - seen - roots
            seen |= frontier
        return seen

    return walk(children, down), walk(parents, up)


def rule_signals(
    nodes: dict[str, dict[str, Any]],
    edges: dict[str, tuple[str, str, str]],
    trigger_ids: set[str] | None = None,
    relations: dict[str, dict[str, Any]] | None = None,
) -> list[AttackSignal]:
    """``relations`` (full relation objects by id) adds logon types and write modes."""
    rels = relations or {}

    def rprops(rid: str) -> dict[str, Any]:
        r = rels.get(rid) or {}
        out = dict(r.get("properties") or {})
        out.update(r.get("logon_properties") or {})
        return out

    trig = {t for t in (trigger_ids or set()) if t in nodes}
    signals: list[AttackSignal] = []

    # -- identity and group changes ------------------------------------------
    created: dict[str, str] = {}
    for rid, (typ, src, dst) in edges.items():
        if typ == "created_account":
            created[dst] = rid
    for rid, (typ, src, dst) in edges.items():
        if typ not in IDENTITY_CHANGES:
            continue
        actor = _props(nodes.get(src))
        image = _image(actor)
        reasons = []
        if _DIRECTORY_SERVER.search(image):
            reasons.append("performed through the directory service (remote SAM/LDAP request)")
        elif actor and not _interactive_admin_console(actor):
            sess = _int(actor.get("session_id"))
            parent = str(actor.get("parent_image") or "")
            if sess == 0:
                reasons.append("non-interactive session 0")
            if _REMOTE_LAUNCHER.search(parent):
                reasons.append(f"launched by remote/service launcher {parent}")
            if str(actor.get("integrity_level") or "").lower() == "medium":
                reasons.append("scripted from a non-elevated user session")
            if not reasons and image:
                reasons.append(f"command-line tool {image} instead of an admin console")
        if reasons:
            signals.append(
                AttackSignal(
                    "identity change outside an interactive admin console",
                    src,
                    5,
                    f"{typ} {src} -> {dst}: " + "; ".join(reasons),
                )
            )
        if typ in {"added_to_group", "enabled_account"} and dst in created:
            signals.append(
                AttackSignal(
                    "freshly created account added to a group",
                    dst,
                    5,
                    f"created_account then {typ} for {dst}",
                )
            )

    # -- Linux privilege escalation ------------------------------------------
    for rid, (typ, src, dst) in edges.items():
        if typ not in {"privilege_changed", "execve_transitioned", "setuid", "sudo_executed"}:
            continue
        a, b = _props(nodes.get(src)), _props(nodes.get(dst))
        if a and b and _service_account(a) and _root(b):
            signals.append(
                AttackSignal(
                    "service account escalated to root",
                    dst,
                    5,
                    f"{a.get('username') or a.get('uid')} -> root via {typ}: {str(b.get('cmdline'))[:160]}",
                )
            )

    # -- execution from staging locations in the trigger's causal chain -------
    # A process record often lacks signature fields while the file record of
    # the same image carries them; use the file's signature in that case.
    signed_paths = {
        str(_props(n).get("path") or "").lower()
        for n in nodes.values()
        if str(n.get("type", "")).endswith("file") and _validly_signed(_props(n))
    }

    def signed(p: dict[str, Any]) -> bool:
        return _validly_signed(p) or _image(p).lower() in signed_paths

    desc, _anc = causal_closure(edges, trig)
    for nid in desc:
        node = nodes.get(nid) or {}
        if node.get("type") not in PROCESS_TYPES:
            continue
        p = _props(node)
        image = _image(p)
        if image and not signed(p) and (_STAGING.search(image) or _ADMIN_TEMP.search(image)):
            # A binary that carries vendor version metadata (company + description,
            # e.g. a downloaded Sysinternals tool) is context; one with no version
            # info at all is the typical dropped payload.
            vendor_meta = bool(p.get("company")) and bool(p.get("file_description"))
            weight = 4 if (_STAGING.search(image) and not vendor_meta and not _USER_PROGRAMS.search(image)) else 2
            signals.append(
                AttackSignal(
                    "trigger chain executed an unsigned binary from a staging location",
                    nid,
                    weight,
                    f"{image} {str(p.get('cmdline') or '')[:160]}",
                )
            )

    staging_procs = {
        nid
        for nid, n in nodes.items()
        if n.get("type") in PROCESS_TYPES and _STAGING.search(_image(_props(n))) and not signed(_props(n))
    }
    for rid, (typ, src, dst) in edges.items():
        if typ in {"connected_to", "sent_data_to", "tunneled_via"} and src in staging_procs:
            ip = str(_props(nodes.get(dst)).get("dst_ip") or "")
            if _private(ip) is False:
                signals.append(
                    AttackSignal(
                        "staging-location binary reached a non-private address",
                        src,
                        5,
                        f"{_image(_props(nodes.get(src)))} -> {ip}",
                    )
                )
    # ---------------------------------------------------------------- command-line rules
    trig_hosts = {(nodes.get(t) or {}).get("host_id") for t in trig} - {None}
    corp = _corporate_suffixes(nodes)
    procs = {
        nid: n
        for nid, n in nodes.items()
        if n.get("type") in PROCESS_TYPES and (not trig_hosts or n.get("host_id") in trig_hosts)
    }

    def cmd(nid: str) -> str:
        p = _props(nodes.get(nid))
        return str(p.get("cmdline") or p.get("command_line") or "")

    for nid in procs:
        c = cmd(nid)
        if not c:
            continue
        dest = _upload_destination(c)
        if dest and not _corporate_destination(dest, corp):
            signals.append(AttackSignal("upload of a local file to an external destination", nid, 5, f"{c[:200]}"))
        if _ENCODED_PS.search(c):
            weight = 4 if _PS_STEALTH.search(c) else 3
            signals.append(AttackSignal("encoded PowerShell command", nid, weight, c[:160]))
        if _CRED_HUNT.search(c):
            signals.append(AttackSignal("search for credential strings", nid, 5, c[:200]))
        if _PRIV_DISCOVERY.search(c):
            signals.append(AttackSignal("privilege / admin-group discovery", nid, 4, c[:160]))
        if _TOOL_COPY.search(c):
            signals.append(AttackSignal("executable copied from RDP client drive or admin share", nid, 4, c[:200]))

    # discovery burst inside the trigger's process tree (parent, siblings, descendants)
    tree = _process_tree(nodes, edges, trig)
    found = {}
    for nid in tree:
        c = cmd(nid).lower()
        for name, rx in _DISCOVERY:
            if rx.search(c):
                found.setdefault(name, nid)
    if len(found) >= 3:
        first = next(iter(found.values()))
        signals.append(AttackSignal("discovery burst", first, 4, "discovery commands: " + ", ".join(sorted(found))))

    # launcher / token source in a staging location without vendor metadata
    _desc, anc = causal_closure(edges, trig, down=0, up=1)
    token_sources = {src for typ, src, dst in edges.values() if typ == "elevated_token" and dst in trig}
    for nid in set(anc) | token_sources | _pid_parents(nodes, trig):
        p = _props(nodes.get(nid))
        image = _image(p)
        if (
            image
            and _STAGING.search(image)
            and not signed(p)
            and not _USER_PROGRAMS.search(image)
            and not (p.get("company") and p.get("file_description"))
        ):
            signals.append(AttackSignal("trigger launched by a staging-location binary", nid, 4, f"{image}"))

    # account / credential store or firmware image overwritten
    for rid, (typ, src, dst) in edges.items():
        if typ != "wrote_file":
            continue
        fp = _props(nodes.get(dst))
        path = str(fp.get("path") or "")
        writer = _image(_props(nodes.get(src)))
        mode = str(rprops(rid).get("write_mode") or "")
        overwrite = (not mode) or mode.startswith("overwrite")
        if _ACCOUNT_STORE.search(path.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]):
            if _EDITOR.search(writer):
                signals.append(AttackSignal("text editor overwrote an account store", dst, 4, f"{writer} -> {path}"))
            elif overwrite:
                signals.append(
                    AttackSignal(
                        "account store file overwritten",
                        dst,
                        4,
                        f"{writer or src} -> {path} ({mode or 'write'})",
                    )
                )
        if str(fp.get("file_type") or "").lower() in {"firmware_image", "firmware", "bootloader"} and overwrite:
            signals.append(
                AttackSignal("firmware image overwritten", dst, 4, f"{writer or src} -> {path} ({mode or 'write'})")
            )

    # interactive remote logon (RDP) of a non-privileged account to a server
    for rid, (typ, src, dst) in edges.items():
        if typ != "logged_on_to" or rprops(rid).get("logon_type") != "remote_interactive":
            continue
        user, host = _props(nodes.get(src)), _props(nodes.get(dst))
        if user.get("is_privileged") is False and str(host.get("role") or "").lower() == "server":
            signals.append(
                AttackSignal(
                    "non-privileged account RDP logon to a server",
                    src,
                    4,
                    f"{user.get('username')} -> {host.get('hostname')} from {rprops(rid).get('source_ip')}",
                )
            )

    # ---------------------------------------------------------------- context rules
    # the trigger itself is an unsigned binary in a staging location with no
    # version information (dropped payload)
    for nid in trig:
        p = _props(nodes.get(nid))
        image = _image(p)
        if (
            image
            and _STAGING.search(image)
            and not _USER_PROGRAMS.search(image)
            and not signed(p)
            and not (p.get("company") and p.get("file_description"))
        ):
            signals.append(AttackSignal("trigger is an unsigned binary from a staging location", nid, 4, image))

    for nid, n in nodes.items():
        p = _props(n)
        if n.get("type") in PROCESS_TYPES:
            c = str(p.get("cmdline") or p.get("command_line") or "")
            for m in _DOWNLOAD_PAYLOAD.finditer(c):
                if _private(m.group(1)) is False:
                    signals.append(
                        AttackSignal("payload downloaded from an external address", nid, 5, m.group(0)[:160])
                    )
                    break
            if _REVERSE_TUNNEL.search(c):
                m = _REVERSE_TUNNEL.search(c)
                if not m.group(1) or _private(m.group(1)) is False:
                    signals.append(AttackSignal("reverse SOCKS tunnel to an external address", nid, 5, c[:160]))
            if _DB_WRITE.search(c):
                # launched without a login session (service / web app account)
                non_interactive = str(p.get("loginuid") or "") in {"4294967295", "-1"}
                signals.append(
                    AttackSignal("database modified from a command line", nid, 4 if non_interactive else 3, c[:200])
                )
            if (
                _renamed(p)
                and not signed(p)
                and any(typ == "deleted_file" and src == nid for typ, src, _dst in edges.values())
            ):
                signals.append(
                    AttackSignal(
                        "renamed tool deleted files",
                        nid,
                        4,
                        f"{_image(p)} (original {p.get('original_filename')})",
                    )
                )
        elif n.get("type") == "powershell_script" and _DB_WRITE.search(str(p.get("script_text") or "")):
            signals.append(
                AttackSignal("database modified from a command line", nid, 3, str(p.get("script_text"))[:200])
            )
        elif n.get("type") == "windows_service":
            bp = str(p.get("binary_path") or p.get("image_path") or "")
            if _SERVICE_BATCH.search(bp):
                signals.append(AttackSignal("service runs a command through a temporary batch file", nid, 5, bp[:200]))

    for rid, (typ, src, dst) in edges.items():
        if typ != "tunneled_via":
            continue
        ips = {str(_props(nodes.get(x)).get(f) or "") for x in (src, dst) for f in ("dst_ip", "src_ip")}
        if any(_private(ip) is False for ip in ips if ip):
            signals.append(
                AttackSignal(
                    "connection tunneled through an external endpoint",
                    src,
                    5,
                    ", ".join(sorted(i for i in ips if i)),
                )
            )

    # ---------------------------------------------------------------- account-store edits
    users_of: dict[str, list[str]] = {}
    for typ, src, dst in edges.values():
        if typ == "runs_process":
            users_of.setdefault(dst, []).append(src)
    for nid, n in nodes.items():
        if n.get("type") not in PROCESS_TYPES:
            continue
        p = _props(n)
        image = _image(p)
        c = str(p.get("cmdline") or p.get("command_line") or "")
        ext_ips = [m.group(1) for m in _IPV4_ARG.finditer(c) if _private(m.group(1)) is False]
        dropped = bool(
            image
            and _STAGING.search(image)
            and not _USER_PROGRAMS.search(image)
            and not signed(p)
            and not (p.get("company") and p.get("file_description"))
        )
        if dropped and ext_ips:
            signals.append(AttackSignal("staging-location binary configured with an external address", nid, 5, c[:160]))
        if dropped and any(typ in {"connected_to", "sent_data_to"} and src == nid for typ, src, _dst in edges.values()):
            signals.append(AttackSignal("staging-location binary opened a network connection", nid, 4, image))
        if ext_ips and _TRANSFER_TOOL.search(c):
            signals.append(AttackSignal("transfer tool pointed at a raw external IP", nid, 4, c[:160]))
        if _ADMIN_URL.search(c):
            reads = any(typ == "read_file" and src == nid for typ, src, _dst in edges.values())
            sends = any(typ in {"sent_data_to", "uploaded_file"} and src == nid for typ, src, _dst in edges.values())
            unpriv = [u for u in users_of.get(nid, []) if _props(nodes.get(u)).get("is_privileged") is False]
            if reads and sends and unpriv:
                signals.append(
                    AttackSignal(
                        "non-privileged account sent a local file to an admin web interface",
                        nid,
                        4,
                        _ADMIN_URL.search(c).group(0),
                    )
                )

    # a client (not the database engine) overwrote a database file in place
    for rid, (typ, src, dst) in edges.items():
        if typ != "wrote_file":
            continue
        rp = rprops(rid)
        tp = _props(nodes.get(dst))
        if not str(rp.get("write_mode") or "").lower().startswith("overwrite"):
            continue
        if not (tp.get("file_type") == "database" or _DB_FILE.search(str(tp.get("path") or ""))):
            continue
        writer = _image(_props(nodes.get(src)))
        if writer and not _DB_ENGINE.search(writer):
            signals.append(
                AttackSignal("client process overwrote a database file", src, 4, f"{writer} -> {tp.get('path')}")
            )

    # De-duplicate by (name, entity).
    uniq: dict[tuple[str, str], AttackSignal] = {}
    for s in signals:
        uniq.setdefault((s.name, s.entity_id), s)
    return list(uniq.values())


def rule_score(signals: list[AttackSignal]) -> int:
    """Strongest signal per rule name, summed (repeats of one rule count once)."""
    best: dict[str, int] = {}
    for s in signals:
        best[s.name] = max(best.get(s.name, 0), s.score)
    return sum(best.values())
