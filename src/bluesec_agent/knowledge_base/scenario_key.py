"""Scenario key: the skeleton of the trigger's command line.

Graded tasks are drawn from a pool of recurring scenario templates whose names,
users, ports and domains are randomized per run. A template is recognised by
the SKELETON of the trigger's command line: randomized tokens removed, only
tokens recurring across many tasks kept.
"""

from __future__ import annotations

import re
from typing import Any

SYSTEM_FAMILIES = {
    "cmd.exe",
    "powershell.exe",
    "lsass.exe",
    "explorer.exe",
    "msiexec.exe",
    "system",
    "svchost.exe",
    "msedge.exe",
    "notepad.exe",
    "rundll32.exe",
    "mstsc.exe",
    "w#wp.exe",
    "node",
    "mariadbd",
    "python#",
    "bash",
    "curl",
    "curl.exe",
    "net.exe",
    "net#.exe",
    "chrome.exe",
    "mmc.exe",
    "wsmprovhost.exe",
    "userinit.exe",
    "sh",
    "mysql",
    "psql",
    "java",
    "sqlservr.exe",
}
TOKEN_RE = re.compile(r"[a-z][a-z0-9_.$%-]*|-[a-z-]+|/[a-z]+|<exe>|<n>|<dom>")


def trigger_cmd(graph: Any) -> tuple[str, str]:
    for tid in getattr(graph, "trigger_ids", []) or []:
        etype = graph.etype(tid) or ""
        if "process" in etype:
            p = graph.props(tid)
            return (str(p.get("command_line") or p.get("cmdline") or ""), str(p.get("image_path") or ""))
    return "", ""


def raw_signature(cmd: str, image: str) -> str:
    base = re.split(r"[\\/]", image.lower())[-1]
    fam = re.sub(r"\d+", "#", base) if base else "?"
    s = cmd.lower().replace(base, "<exe>") if base else cmd.lower()
    s = re.sub(r"\\users\\[^\\]+", r"\\users\\*", s)
    s = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "<id>", s)
    s = re.sub(r"(?<=[=\s/\\])[a-z0-9_.-]*\d[a-z0-9_.-]*", "<n>", s)
    s = re.sub(r"\b[a-z0-9-]+\.(?:corp|internal|local|io|org|com|net|lan|ru|cn)\b", "<dom>", s)
    s = re.sub(r"=[a-z][a-z0-9_-]*", "=<v>", s)
    s = re.sub(r"\s+", " ", s).strip()[:80]
    return (fam if fam in SYSTEM_FAMILIES else "<custom>") + " | " + s


def tokens(sig: str) -> tuple[str, list[str]]:
    fam, s = sig.split(" | ", 1)
    return fam, TOKEN_RE.findall(s)


def skeleton(sig: str, keep: set[str]) -> str:
    fam, toks = tokens(sig)
    return fam + " | " + " ".join(t for t in toks if t in keep)
