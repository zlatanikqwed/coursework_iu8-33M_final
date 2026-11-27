"""Deterministic checks and repairs of the model's proposed calls and final submission.

Nothing here calls a model or the arena: bad calls are rejected locally so they
never cost a platform call, and mechanical report errors are repaired in place.
"""

from __future__ import annotations

import ntpath
from typing import Any

from loguru import logger

from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.investigation.director import InvestigationDirector
from bluesec_agent.investigation.memory import HUB_TYPES, LOOKUP_ID_ARGS, InvestigationMemory
from bluesec_agent.models import NextStep
from bluesec_agent.report.response_mapper import merge_submission
from bluesec_agent.verdict.attack_signals import (
    decisive_signals,
    detect_attack_signals,
    unsupported_malicious_contradiction,
)
from bluesec_agent.verdict.external_peers import external_peer_signals


def submission_ids(arguments: dict[str, Any]) -> list[str]:
    """Entity and relation ids cited by a finish_investigation call."""
    submission = arguments.get("submission") or {}
    ids = [a.get("entity_id") for a in submission.get("ir_artifacts") or []]
    for evidence in submission.get("legitimacy_evidence") or []:
        ids.append(evidence.get("entity_id") or evidence.get("relation_id"))
    return [i for i in ids if isinstance(i, str)]


ARTIFACT_ALLOWED_TYPES: dict[str, set[str]] = {
    "host_to_isolate": {"host"},
    "identity_to_rotate": {"windows_user", "linux_user", "ad_object"},
    "network_block": {"network_connection"},
    "file_to_delete": {"windows_file", "linux_file", "archive_file"},
    "persistence_to_remove": {
        "registry_key",
        "registry_value",
        "scheduled_task",
        "windows_service",
        "systemd_unit",
        "wmi_event_consumer",
        "wmi_binding",
    },
    "process_observed": {"windows_process", "linux_process", "powershell_cmdlet_invocation"},
    "file_observed": {"windows_file", "linux_file", "archive_file", "powershell_script"},
    "registry_observed": {"registry_key", "registry_value"},
    "identity_observed": {"windows_user", "linux_user", "ad_object"},
    "mount_observed": {"mounted_volume"},
    "lnk_observed": {"lnk_shortcut"},
    "ticket_observed": {"kerberos_ticket"},
}


def validate_artifact_types(sub: dict[str, Any], memory: InvestigationMemory) -> tuple[dict[str, Any], int]:
    """Remove mis-typed IR artifacts without inventing new remediation actions."""
    items = sub.get("ir_artifacts") or []
    corrected: list[dict[str, Any]] = []
    changed = 0
    seen: set[tuple[str, str]] = set()
    for item in items:
        if not isinstance(item, dict):
            changed += 1
            continue
        nid, kind = item.get("entity_id"), item.get("kind")
        if not isinstance(nid, str) or not isinstance(kind, str):
            changed += 1
            continue
        node_type = memory.entity_types.get(nid)
        allowed = ARTIFACT_ALLOWED_TYPES.get(kind)
        if node_type is not None and allowed is not None and node_type not in allowed:
            # Stay forensic rather than inventing an IR action against an unrelated type.
            replacement = {
                "host": "artifact_observed",
                "windows_process": "process_observed",
                "linux_process": "process_observed",
                "windows_file": "file_observed",
                "linux_file": "file_observed",
                "archive_file": "file_observed",
                "powershell_script": "file_observed",
                "registry_key": "registry_observed",
                "registry_value": "registry_observed",
                "windows_user": "identity_observed",
                "linux_user": "identity_observed",
                "ad_object": "identity_observed",
            }.get(node_type, "artifact_observed")
            kind = replacement
            changed += 1
        key = nid, kind
        if key in seen:
            changed += 1
            continue
        seen.add(key)
        corrected.append({"entity_id": nid, "kind": kind})
    return ({**sub, "ir_artifacts": corrected}, changed)


def reconcile_final(
    arguments: dict[str, Any],
    memory: InvestigationMemory,
    external_graph: ObservedGraph | None = None,
) -> tuple[dict[str, Any], str | None]:
    """Correct only decisive contradictions, never infer intent from a name.

    Verify the model's cited benign fields exist. Directly observed destructive
    actions cannot be described as routine solely because a binary is signed.
    """
    sub = arguments.get("submission") or {}
    if not isinstance(sub, dict):
        return arguments, None
    signals = detect_attack_signals(memory.observed_nodes, memory.graph_edges, memory.trigger_ids)
    strong = decisive_signals(signals)
    if external_graph is not None:
        strong.extend(external_peer_signals(external_graph))
    verdict = sub.get("verdict")
    if verdict == "malicious":
        contradiction = unsupported_malicious_contradiction(
            str(sub.get("reasoning") or ""), memory.observed_nodes, memory.graph_edges
        )
        if contradiction:
            return {
                "submission": {
                    "verdict": "benign",
                    "legitimacy_evidence": [],
                    "reasoning": (
                        "No observed causal attack effects support the claimed "
                        "malicious explanation; " + contradiction + "."
                    ),
                }
            }, "rejected unsupported malicious: " + contradiction
        sub, adjusted = validate_artifact_types(sub, memory)
        if adjusted:
            arguments = {"submission": sub}
    if verdict == "benign" and strong:
        kinds = ", ".join(dict.fromkeys(s.name for s in strong))
        evidence_graph = ObservedGraph()
        evidence_graph.absorb(list(memory.observed_nodes.values()))
        evidence_graph.trigger_ids = [
            nid for nid in memory.focus_ids if evidence_graph.etype(nid) in {"windows_process", "linux_process"}
        ]
        artifacts = merge_submission(
            {"verdict": "malicious", "ir_artifacts": [], "reasoning": "structural attack signals"},
            evidence_graph,
        ).get("ir_artifacts", [])
        if artifacts:
            return {
                "submission": {
                    "verdict": "malicious",
                    "ir_artifacts": artifacts,
                    "reasoning": (
                        f"Observed high-risk activity contradicts a routine benign verdict: {kinds}. "
                        "These actions are not made safe by a valid signer or administrative account."
                    ),
                }
            }, f"corrected unsupported benign verdict: {kinds}"
    if verdict == "benign":
        original = sub.get("legitimacy_evidence") or []
        repaired = []
        for item in original:
            if not isinstance(item, dict):
                continue
            key = "entity_id" if item.get("anchor") == "entity" else "relation_id"
            nid = item.get(key)
            node = memory.observed_nodes.get(nid)
            if node is None:
                continue
            props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
            available = set(node) | set(props)
            fields = [f for f in item.get("property_fields", []) if f in available]
            if not fields:
                semantic = (
                    ("script_text", "cmdline", "command", "task_name", "path", "image_path")
                    if item.get("anchor") == "entity"
                    else ("operation", "action", "command", "source_id", "target_id", "type")
                )
                fields = [f for f in semantic if f in available][:3]
            if not fields:
                continue
            repaired.append({"anchor": item["anchor"], key: nid, "property_fields": fields})
        # Recover DIRECTLY DESCRIBED operational citations. The model may
        # describe an observed effect in its rationale but cite only the
        # signed process. Add a real relation ONLY when the written rationale
        # identifies its affected object and a participant was already cited.
        # No verdict adjustment and no inferred authorization are allowed.
        references = repaired or original
        additions = []
        cited = {item.get("entity_id") or item.get("relation_id") for item in references if isinstance(item, dict)}
        explanation = str(sub.get("reasoning") or "").casefold()
        distances = InvestigationDirector.causal_distance(memory)
        for rid, (kind, actor, target) in memory.graph_edges.items():
            if len(additions) >= 2 or len(references) + len(additions) >= 10:
                break
            if (
                rid in cited
                or not ({actor, target} & cited)
                or min(distances.get(actor, 9), distances.get(target, 9)) > 2
                or InvestigationDirector.consequence_weight(kind) < 4
            ):
                continue
            node = memory.observed_nodes.get(target) or {}
            props = node.get("properties") or {}
            if not isinstance(props, dict):
                continue
            name = str(
                props.get("path") or props.get("task_name") or props.get("name") or props.get("share_name") or ""
            )
            label = ntpath.basename(name.replace("/", "\\")).casefold()
            if len(label) < 5 or label not in explanation:
                continue
            event = memory.observed_nodes.get(rid) or {}
            fields = [f for f in ("type", "source_id", "target_id") if f in event]
            if not fields:
                continue
            additions.append({"anchor": "relation", "relation_id": rid, "property_fields": fields})
            cited.add(rid)
        if additions:
            return {"submission": {**sub, "legitimacy_evidence": [*references, *additions]}}, (
                "added already-explained causal relation citations"
                + (" and repaired field names" if repaired != original else "")
            )
        if repaired and repaired != original:
            return {
                "submission": {**sub, "legitimacy_evidence": repaired}
            }, "repaired cited field names against actual tool results"
    if verdict == "malicious" and adjusted:
        return arguments, f"corrected {adjusted} mis-typed or duplicate IR artifacts"
    return arguments, None


def recover_duplicate(
    tool_name: str,
    arguments: dict[str, Any],
    memory: InvestigationMemory,
    available_tools: set[str],
) -> tuple[str, dict[str, Any], str | None]:
    if tool_name not in LOOKUP_ID_ARGS and tool_name != "search":
        return tool_name, arguments, None
    key = InvestigationMemory.cache_key(tool_name, arguments)
    if key not in memory.cache:
        return tool_name, arguments, None
    for lead in InvestigationDirector(frontier_limit=25).rank_frontier(memory):
        candidate = lead.identifier
        owner = memory.relation_owner.get(candidate)
        if owner is not None and owner[1] in HUB_TYPES:
            continue
        if memory.relation_types.get(candidate) in {"hosts", "runs_process", "member_of"}:
            continue
        if lead.tool == "get_relation" and "get_relation" in available_tools:
            new_name, arg_name = "get_relation", "relation_id"
        elif lead.tool == "get_entity" and "get_entity" in available_tools:
            new_name, arg_name = "get_entity", "entity_id"
        elif lead.tool == "get_ad_object_info" and "get_ad_object_info" in available_tools:
            new_name, arg_name = "get_ad_object_info", "ad_object_id"
        else:
            continue
        new_args = {arg_name: candidate, "reasoning": "Highest-value unexplored evidence: " + lead.question}
        if InvestigationMemory.cache_key(new_name, new_args) not in memory.cache:
            return new_name, new_args, f"Avoided repeated {tool_name}, exploring {candidate}."
    return tool_name, arguments, None


def route_lookup(
    tool_name: str,
    arguments: dict[str, Any],
    memory: InvestigationMemory,
    available_tools: set[str],
) -> tuple[str, dict[str, Any], str | None]:
    """Send a lookup to the tool that matches the id kind, for free."""
    reasoning = arguments.get("reasoning", "lookup")
    target = arguments.get(LOOKUP_ID_ARGS.get(tool_name, ""))
    if not isinstance(target, str):
        return tool_name, arguments, None
    if tool_name != "get_relation" and target in memory.relation_ids and "get_relation" in available_tools:
        new = ("get_relation", {"relation_id": target, "reasoning": reasoning})
    elif (
        tool_name != "get_ad_object_info"
        and target in memory.ad_object_ids
        and target not in memory.entity_types
        and "get_ad_object_info" in available_tools
    ):
        new = ("get_ad_object_info", {"ad_object_id": target, "reasoning": reasoning})
    elif tool_name != "get_entity" and tool_name != "get_ad_object_info" and target in memory.entity_types:
        new = ("get_entity", {"entity_id": target, "reasoning": reasoning})
    else:
        return tool_name, arguments, None
    note = f"Routed {tool_name} -> {new[0]}: {target} is that kind of id."
    return new[0], new[1], note


def replace_finish_with_lookup(step: Any, tool: str, arguments: dict[str, Any], why: str) -> Any:
    """A valid typed, visible action replaces an evidence-free final answer."""
    return NextStep.model_validate(
        {
            "current_state": (step.current_state[:850] + " | Local evidence gate: " + why[:440]),
            "plan_remaining_steps_brief": ["Check a grounded causal lead, then reassess."],
            "task_completed": False,
            "function": {"tool": tool, **arguments},
        }
    )


def repair_finish(arguments: dict[str, Any], memory: InvestigationMemory) -> list[str]:
    """Fix mechanical report errors in place instead of asking the LLM again.

    With temperature 0 the finish-only LLM repeats the same submission, so a
    rejection for a relation id / unknown id / missing field looped until the
    26-step limit and the task was aborted (Q=0).  Repairs are deterministic:
    a relation id becomes its observed target entity, otherwise it is dropped;
    unknown ids are dropped; non-existent citation fields are removed.
    """
    submission = arguments.get("submission")
    if not isinstance(submission, dict):
        return []
    notes: list[str] = []
    artifacts = submission.get("ir_artifacts")
    if isinstance(artifacts, list):
        fixed, seen = [], set()
        for item in artifacts:
            nid = item.get("entity_id") if isinstance(item, dict) else None
            if nid in memory.relation_ids:
                rel = memory.observed_nodes.get(nid) or {}
                target = rel.get("target_id")
                if isinstance(target, str) and target in memory.known_ids and target not in memory.relation_ids:
                    notes.append(f"artifact relation {nid} -> target {target}")
                    nid = target
                else:
                    notes.append(f"artifact relation {nid} dropped")
                    continue
            if not isinstance(nid, str) or nid not in memory.known_ids:
                notes.append(f"artifact unknown id {nid} dropped")
                continue
            key = (nid, item.get("kind"))
            if key not in seen:
                seen.add(key)
                fixed.append({**item, "entity_id": nid})
        submission["ir_artifacts"] = fixed
    evidence = submission.get("legitimacy_evidence")
    if isinstance(evidence, list):
        kept = []
        for item in evidence:
            if not isinstance(item, dict):
                continue
            ident = item.get("entity_id") or item.get("relation_id")
            if ident not in memory.known_ids:
                notes.append(f"citation unknown id {ident} dropped")
                continue
            observed = memory.observed_nodes.get(ident)
            fields = list(item.get("property_fields") or [])
            if observed is not None:
                props = observed.get("properties")
                available = set(observed) | (set(props) if isinstance(props, dict) else set())
                good = [f for f in fields if f in available]
                if good != fields:
                    dropped = sorted(set(fields) - set(good))
                    notes.append(f"citation {ident} fields {dropped} removed")
                fields = good
            if item.get("anchor") == "entity" and not fields:
                notes.append(f"citation {ident} has no valid fields, dropped")
                continue
            kept.append({**item, "property_fields": fields})
        submission["legitimacy_evidence"] = kept
    return notes


def local_check(
    tool_name: str,
    arguments: dict[str, Any],
    available_tools: set[str],
    memory: InvestigationMemory,
    *,
    finish_guarded: bool,
    max_same_relation: int,
    min_entities_before_benign: int,
    director: InvestigationDirector,
) -> dict[str, Any] | None:
    """Reject bad calls locally so they never cost a server tool call.

    ``finish_guarded``: whether a weakly supported benign finish may still be rejected
    (the number of earlier rejections is below the limit).
    """
    if tool_name not in available_tools:
        return {
            "status": "error",
            "message": f"Tool {tool_name!r} is not advertised. Available tools: {sorted(available_tools)}",
        }
    if tool_name == "get_relation":
        rid = arguments.get("relation_id")
        rtype = memory.relation_types.get(rid, "")
        informative = {
            "wrote_file",
            "deleted_file",
            "read_file",
            "executes",
            "spawned",
            "created_process",
            "made_connection",
            "network_connection",
            "created_service",
            "writes_registry",
        }
        if rtype and rtype not in informative and memory.opened_rel_types[rtype] >= max_same_relation:
            return {
                "status": "error",
                "message": f"You already opened {max_same_relation} "
                f"'{rtype}' relations; they repeat. Stop enumerating this type — "
                "reason about the pattern you already saw, follow a different "
                "relation kind, or finish.",
            }
    id_arg = LOOKUP_ID_ARGS.get(tool_name)
    if id_arg is not None:
        target = arguments.get(id_arg)
        if isinstance(target, str) and target not in memory.known_ids and target not in memory.rejected_ids:
            memory.rejected_ids.add(target)
            return {
                "status": "error",
                "message": f"{id_arg} {target!r} was never returned by the alert or a "
                "tool, so it probably does not exist. Use an id from the entity index "
                "or your notes, or find it with search first.",
            }
    if tool_name == "finish_investigation":
        repaired = repair_finish(arguments, memory)
        if repaired:
            logger.warning("Finish repaired locally (no LLM retry): {}", repaired)
        guarded = finish_guarded
        verdict = (arguments.get("submission") or {}).get("verdict")
        # Only strong observed activity triggers a challenge. Weak suspicious
        # strings (encoded command, Temp binary, public IP, archive, etc.) may
        # be genuine forensic or administrative activity.
        if guarded and verdict == "benign" and memory.strongly_suspicious():
            labels = "; ".join(memory.strongly_suspicious())
            return {
                "status": "error",
                "message": "The case includes strong observed attack indicators: "
                f"{labels}. Before a benign verdict, inspect the causal behavior "
                "and explain specific benign context for these facts. If this is "
                "an attack, submit malicious with precise IR artifacts.",
            }
        explored = len(memory.fetched_ids - memory.trigger_ids)
        if (
            guarded
            and verdict == "benign"
            and explored < min_entities_before_benign
            and bool(director.rank_frontier(memory))
        ):
            return {
                "status": "error",
                "message": f"Only {explored} nodes or edges beyond the trigger inspected. "
                "Verify child activity and changes to files/network, then cite "
                "their concrete benign behavior instead of names/signatures.",
            }
        unknown = [i for i in submission_ids(arguments) if i not in memory.known_ids]
        if unknown:
            return {
                "status": "error",
                "message": "Submission cites ids never returned by the alert or a tool: "
                f"{unknown}. Use only ids you have seen, or investigate them first.",
            }
        if verdict == "benign":
            evidence = arguments["submission"].get("legitimacy_evidence", [])
            invalid = []
            for item in evidence:
                identifier = item.get("entity_id") or item.get("relation_id")
                observed = memory.observed_nodes.get(identifier, {})
                props = observed.get("properties")
                available = set(observed) | (set(props) if isinstance(props, dict) else set())
                missing = set(item.get("property_fields", [])) - available
                if identifier in memory.observed_nodes and missing:
                    invalid.append((identifier, sorted(missing)))
            if invalid:
                return {
                    "status": "error",
                    "message": (
                        f"Benign citation fields do not exist: {invalid}. "
                        "Use the ACTUAL observed field names; cite causal evidence."
                    ),
                }
            meaningful = {
                "cmdline",
                "path",
                "file_path",
                "name",
                "image_path",
                "target_id",
                "source_id",
                "dst_ip",
                "remote_ip",
                "domain",
                "write_mode",
                "operation",
                "query",
                "script",
                "script_block_text",
                "command",
                "arguments",
                "user",
                "remote_port",
                "dst_port",
                "description",
            }
            cited = {f for item in evidence for f in item.get("property_fields", [])}
            if guarded and evidence and not (cited & meaningful):
                return {
                    "status": "error",
                    "message": "Benign citations are only signatures/metadata/log sources. "
                    "Provide observed behavior (e.g. commands, file/network operations "
                    "and their relation endpoints), or investigate further.",
                }
        if verdict == "malicious":
            invalid_artifacts = [
                a for a in arguments["submission"].get("ir_artifacts", []) if a.get("entity_id") in memory.relation_ids
            ]
            if invalid_artifacts:
                return {
                    "status": "error",
                    "message": f"IR artifacts require ENTITY IDs, not relation IDs. Replace: {invalid_artifacts}",
                }
    return None
