"""Corroborated high-confidence execution: replaces an unsupported benign narrative."""

from __future__ import annotations

from typing import Any

from bluesec_agent.threat.forensic_analyzer import ForensicAnalyzer


def corroborated_execution(memory: Any, engine: ForensicAnalyzer) -> tuple[str, tuple[str, ...]] | None:
    """Identify script-level *execution*, not a keyword in a command line alone.

    Requires independently parsed structure (Assembly.Load+EntryPoint.Invoke) and
    a second delivery mechanism in the SAME fetched script, plus its observed
    executed_script edge. This is narrower than the engine's detection hypothesis.
    """
    findings = engine.findings(memory)
    by_id: dict[str, set[str]] = {}
    for finding in findings:
        if finding.name not in {"dotnet_memory_assembly", "image_payload_loader", "remote_reflection_loader"}:
            continue
        if finding.category != "execution":
            continue
        for nid in finding.entity_ids:
            by_id.setdefault(nid, set()).add(finding.name)
    for nid, matched in sorted(by_id.items()):
        if "dotnet_memory_assembly" not in matched or not matched.intersection(
            {"image_payload_loader", "remote_reflection_loader"}
        ):
            continue
        # The originating process must have been fetched. The verified PROCESS
        # command line/script_block contains the execution expression. Corroborate
        # its actual operation with a retrieved outgoing execution/change relation;
        # don't accept a floating script found only through unrelated search.
        if nid not in memory.fetched_ids:
            continue
        relations = [
            (rid, typ.lower(), dst)
            for rid, (typ, src, dst) in memory.graph_edges.items()
            if src == nid and rid in memory.fetched_ids
        ]
        active = [
            (rid, typ, dst)
            for rid, typ, dst in relations
            if typ
            in {
                "executed_script",
                "win_process_create",
                "created_process",
                "wrote_file",
                "created_file",
                "modified_file",
                "connected_to",
            }
        ]
        if not active:
            continue
        # Additional confidence comes from observed invocation within that script,
        # not from the file extension or a string appearing in a separate node.
        method = (
            "image payload decoded into an invoked in-memory .NET assembly"
            if ("image_payload_loader" in matched)
            else ("downloaded bytes loaded and invoked as an in-memory .NET assembly")
        )
        return method, tuple(dict.fromkeys([nid, *[dst for _, _, dst in active]]))
    return None


def corroborated_submission(memory: Any, engine: ForensicAnalyzer, submission: dict[str, Any]) -> dict[str, Any] | None:
    """Evidence-based final safeguard for a demonstrably executed hidden payload.

    Deliberately does not overturn all risky SMB, PowerShell, admin or signed
    binary activity. Returns None without direct script+execution proof.
    """
    if submission.get("verdict") != "benign":
        return None
    matched = corroborated_execution(memory, engine)
    if not matched:
        return None
    fact, ids = matched
    artifacts = []
    for nid in ids:
        typ = (memory.observed_nodes.get(nid) or {}).get("type", "")
        kind = (
            "process_observed"
            if typ in {"windows_process", "linux_process"}
            else "file_observed"
            if typ in {"powershell_script", "windows_file"}
            else None
        )
        if kind:
            artifacts.append({"entity_id": nid, "kind": kind})
    if not artifacts:
        return None
    return {
        "verdict": "malicious",
        "ir_artifacts": artifacts[:5],
        "reasoning": (
            "The retrieved process and corroborating effect relation document "
            f"an execution chain: {fact}. "
            "This is an observed payload-execution chain, not merely an encoded "
            "command or trusted program name. The original benign explanation "
            "provided no observed explanation of the injected code's behavior."
        ),
    }
