"""Reading saved trajectories: episodes, the observed graph and the submission.

Trajectories written before the refactoring use version-numbered audit keys;
``LEGACY_AUDIT_KEYS`` maps them to the current names.
"""

from __future__ import annotations

import ast
import contextlib
import json
import re
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.payloads import compact, decode_encoded_commands, parse_json_strings, public_evidence

LEGACY_AUDIT_KEYS = {
    "v33_final": "final_verdict",
    "v44_kb_report": "memory_report",
    "v50_proposal": "memory_proposal",
    "v63_policy_report": "policy_report",
    "v48_fallback_finish": "fallback_finish",
    "v25_scope_call": "scoping_call",
    "kb_mode": "memory_mode",
}
TASK_FILE = re.compile(r"([0-9a-f-]{36})\.json")


def iter_episodes(paths: Iterable[str]) -> Iterator[tuple[str, dict[str, Any]]]:
    """(source name, trajectory) for every finished task in run folders, zips or files."""
    for raw in paths:
        path = Path(raw)
        if path.is_file() and path.suffix.lower() == ".zip":
            with zipfile.ZipFile(path) as zf:
                for name in zf.namelist():
                    norm = name.replace("\\", "/")
                    if norm.endswith(".json") and "/in_progress/" not in norm:
                        try:
                            yield f"{path.name}:{norm}", json.loads(zf.read(name))
                        except ValueError:
                            continue
        elif path.is_dir():
            for file in sorted(path.rglob("*.json")):
                if "in_progress" in file.parts:
                    continue
                try:
                    yield str(file), json.loads(file.read_text(encoding="utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
        elif path.is_file() and path.suffix.lower() == ".json":
            yield str(path), json.loads(path.read_text(encoding="utf-8"))


def task_id_of(source: str) -> str | None:
    m = TASK_FILE.search(source)
    return m.group(1) if m and "in_progress" not in source else None


def audit_records(data: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Audit records of a trajectory with legacy keys renamed."""
    for m in data.get("messages") or []:
        if m.get("role") != "audit" or not isinstance(m.get("content"), str):
            continue
        record = _parse(m["content"])
        if isinstance(record, dict):
            yield {LEGACY_AUDIT_KEYS.get(k, k): v for k, v in record.items()}


def submission_of(data: dict[str, Any]) -> dict[str, Any] | None:
    """The submission actually sent with finish_investigation."""
    sub = None
    for record in audit_records(data):
        if "finish_info" in record:
            with contextlib.suppress(KeyError, TypeError):
                sub = record["finish_info"]["tool_args"]["submission"]
    return sub


def rebuild_graph(data: dict[str, Any]) -> ObservedGraph | None:
    """The observed graph of a finished task, from the alert and every recorded result."""
    graph = ObservedGraph()
    seen_alert = False
    for m in data.get("messages") or []:
        c = m.get("content") if isinstance(m.get("content"), str) else ""
        if m.get("role") == "user" and '"initial_observation"' in c and not seen_alert:
            obs = public_evidence(
                compact(decode_encoded_commands(parse_json_strings(json.loads(c)["initial_observation"])))
            )
            graph.absorb_alert(obs)
            seen_alert = True
        elif m.get("role") == "audit":
            x = _parse(c)
            if isinstance(x, dict) and "harvest_call_index" in x:
                graph.absorb(public_evidence(_parse(str(x.get("result", "")))))
        elif m.get("role") == "tool":
            o = _parse(c)
            if isinstance(o, dict) and "result" in o:
                graph.absorb(public_evidence(o.get("result")))
    return graph if seen_alert and graph.entities else None


def _parse(text: Any) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        try:
            return ast.literal_eval(text)
        except (ValueError, SyntaxError):
            return None
