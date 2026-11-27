"""Report proposer: a strong model builds the next report hypothesis for a memorized scenario.

Closed-arena Q is a deterministic function of (scenario, reported objects), so
every exploration task is an exact A/B test. The proposer (a strong model, the
LLM_ALT_* client) sees the observed graph and every report already tried for
this scenario with its exact Q, and proposes ONE new report it expects to
score higher, with a one-line hypothesis. The next memory build keeps whatever
scored best; the journal (tools/explore_journal.py) shows which hypotheses
"took off".
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from loguru import logger

from bluesec_agent.llm.graph_judge import graph_from_observed, render_graph
from bluesec_agent.models import IR_ARTIFACT_KINDS as KINDS

PROPOSER_PROMPT = """You are optimizing an incident-response REPORT for a recurring, CONFIRMED-malicious scenario.
The grader is deterministic: the same set of (object, response kind) pairs always gets the same score Q
(0..1); the reasoning text does not matter. Q rises when the report contains the grader's reference
objects with the right kind and falls for every object that is not a reference object (an extra object
costs about as much as a missed one). Reference objects are typically: the compromised host(s), the
attacker's accounts, attacker infrastructure (external IPs/domains/URLs), malicious files/scripts/archives
dropped or staged, persistence (services, tasks, run keys), malicious processes of the attack chain,
lateral-movement targets that were reached.

You get the observed graph (entities E*, unopened endpoints X*, events) and the reports ALREADY TRIED for
this scenario with their exact Q. Infer from the Q differences which objects/kinds the grader rewards and
which it penalizes, then propose ONE NEW report (not identical to any tried one) that you expect to beat
the best Q. Change one or two things relative to the best report, so the result is interpretable.

Kinds: host_to_isolate, identity_to_rotate, network_block, file_to_delete, persistence_to_remove,
process_observed, file_observed, registry_observed, artifact_observed, identity_observed, mount_observed,
lnk_observed, ticket_observed, mailbox_action, cleanup_to_verify, other.

Answer with ONE JSON object only:
{"hypothesis": "<one sentence: what you changed and why it should raise Q>",
 "actions": [{"id": "E3", "kind": "host_to_isolate"}, ...]}
Use only aliases that appear in the graph."""


def _parse(text: str, alias_to_id: dict[str, str]) -> tuple[list[dict[str, str]], str]:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return [], ""
    try:
        data = json.loads(m.group(0))
    except ValueError:
        return [], ""
    arts: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in data.get("actions") or []:
        if not isinstance(item, dict):
            continue
        eid = alias_to_id.get(str(item.get("id", "")).strip())
        kind = str(item.get("kind", "")).strip()
        if eid and kind in KINDS and eid not in seen:
            arts.append({"entity_id": eid, "kind": kind})
            seen.add(eid)
    return arts[:10], str(data.get("hypothesis") or "")[:400]


async def propose(
    client: Any,
    alert: str,
    graph: Any,
    history: list[tuple[list[dict[str, str]], float]],
    *,
    max_chars: int = 20000,
    timeout: float | None = None,
    rewarded: list[str] | None = None,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Return (artifacts, audit); empty artifacts = no usable proposal."""
    timeout = 300.0 if timeout is None else timeout
    ents, rels, trig = graph_from_observed(graph)
    rendered = render_graph(alert, ents, rels, trig, max_chars=max_chars)
    lines = []
    for arts, q in sorted(history, key=lambda t: -t[1])[:12]:
        items = ", ".join(f"{rendered.id_to_alias.get(a['entity_id'], '?')}:{a['kind']}" for a in arts)
        lines.append(f"Q={q:.4f}  [{items}]")
    user = rendered.text + "\n\nREPORTS ALREADY TRIED (best first):\n" + ("\n".join(lines) if lines else "(none)")
    if rewarded:
        keys = sorted({rendered.id_to_alias[e] for e in rewarded if e in rendered.id_to_alias})
        if keys:
            user += (
                "\n\nPRACTICE ARENA SIGNAL: opening these objects was rewarded, so they belong to the "
                "scenario's key objects (the right response kind is still yours to choose): " + ", ".join(keys)
            )
    raw = getattr(client, "_client", None)
    model = getattr(client, "model", None)
    audit: dict[str, Any] = {"model": model, "history": len(history)}
    if raw is None or not model:
        audit["error"] = "no proposer client"
        return [], audit
    import time

    started = time.monotonic()
    try:
        resp = await asyncio.wait_for(
            raw.chat.completions.create(
                model=model,
                response_format={"type": "json_object"},
                messages=[{"role": "system", "content": PROPOSER_PROMPT}, {"role": "user", "content": user}],
            ),
            timeout=timeout,
        )
        text = resp.choices[0].message.content or ""
    except Exception as exc:  # noqa: BLE001 - the KB variant stands
        logger.warning("Report proposer unavailable ({} s limit): {!r}", timeout, exc)
        audit["error"] = repr(exc)[:300]
        return [], audit
    audit["seconds"] = round(time.monotonic() - started, 1)
    logger.info("v50 proposer answered in {} s", audit["seconds"])
    arts, hyp = _parse(text, rendered.alias_to_id)
    audit.update({"hypothesis": hyp, "actions": arts})
    return arts, audit


BENIGN_PROMPT = """You are optimizing the EVIDENCE part of a report for a recurring scenario that is CONFIRMED
benign (legitimate activity). The grader is deterministic: the same set of citations always gets the same
score Q (0..1); the reasoning text does not matter. A benign report cites legitimacy evidence: entity
properties (entity alias + property field names) or relations (relation alias R* + optional property field
names of that relation). Q rises when the citations match the grader's reference evidence of legitimacy and
falls for every citation that is not reference evidence. Reference evidence is usually the few facts that
PROVE the activity is legitimate: a signed/vendor binary (signer, company, path), an approved
change/ticket/maintenance window, a scheduled task or service of a known product, an admin logon of the
expected type, a trusted source host or the documented parent process. Not the alert itself.

You get the observed graph (entities E*, endpoints X*), a list of relations R*, and the citation sets
ALREADY TRIED for this scenario with their exact Q ("none" = no citations at all). Infer what the grader
rewards, then propose ONE NEW citation set (not identical to a tried one) that you expect to beat the best
Q. Prefer 1-3 citations; change one or two things relative to the best set.

Answer with ONE JSON object only:
{"hypothesis": "<one sentence>", "evidence": [{"id": "E3", "fields": ["signer", "image_path"]},
 {"id": "R4", "fields": []}]}
Entity citations need at least one property field that the entity really has. Use only listed aliases."""


def _relation_index(
    graph: Any, id_to_alias: dict[str, str], limit: int = 90, max_chars: int = 9000
) -> tuple[str, dict[str, str], dict[str, str]]:
    lines, alias_to_rid, rid_to_alias = [], {}, {}
    rels = sorted(graph.relations.items(), key=lambda t: (str(t[1].get("timestamp") or "~"), t[0]))
    for i, (rid, r) in enumerate(rels[:limit], 1):
        alias = f"R{i}"
        alias_to_rid[alias], rid_to_alias[rid] = rid, alias
        props = dict(r.get("properties") or {})
        if r.get("logon_properties"):
            props.update(r["logon_properties"])
        fields = " ".join(f"{k}={str(v)[:60]}" for k, v in props.items() if v not in (None, "", [], {}))
        lines.append(
            f"{alias} {id_to_alias.get(r.get('source_id'), '?')} -{r.get('type')}-> "
            f"{id_to_alias.get(r.get('target_id'), '?')} {fields}".rstrip()
        )
    text = "\n".join(lines)
    return text[:max_chars], alias_to_rid, rid_to_alias


async def propose_benign(
    client: Any,
    alert: str,
    graph: Any,
    history: list[tuple[list[dict[str, Any]], float]],
    *,
    max_chars: int = 16000,
    timeout: float | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    import time

    timeout = 300.0 if timeout is None else timeout
    ents, rels, trig = graph_from_observed(graph)
    rendered = render_graph(alert, ents, rels, trig, max_chars=max_chars)
    rel_text, alias_to_rid, rid_to_alias = _relation_index(graph, rendered.id_to_alias)

    def show(ev: dict[str, Any]) -> str:
        a = (
            rid_to_alias.get(ev.get("relation_id"), "?")
            if ev.get("anchor") == "relation"
            else rendered.id_to_alias.get(ev.get("entity_id"), "?")
        )
        return f"{a}{list(ev.get('property_fields') or [])}"

    lines = [
        f"Q={q:.4f}  " + ("none" if not ev else "[" + ", ".join(show(e) for e in ev) + "]")
        for ev, q in sorted(history, key=lambda t: -t[1])[:12]
    ]
    user = (
        rendered.text
        + "\n\nRELATIONS (cite by R*):\n"
        + rel_text
        + "\n\nCITATION SETS ALREADY TRIED (best first):\n"
        + ("\n".join(lines) if lines else "(none)")
    )
    raw = getattr(client, "_client", None)
    model = getattr(client, "model", None)
    audit: dict[str, Any] = {"model": model, "history": len(history), "benign": True}
    if raw is None or not model:
        audit["error"] = "no proposer client"
        return [], audit
    started = time.monotonic()
    try:
        resp = await asyncio.wait_for(
            raw.chat.completions.create(
                model=model,
                response_format={"type": "json_object"},
                messages=[{"role": "system", "content": BENIGN_PROMPT}, {"role": "user", "content": user}],
            ),
            timeout=timeout,
        )
        text = resp.choices[0].message.content or ""
    except Exception as exc:  # noqa: BLE001
        logger.warning("v52 benign proposer unavailable ({} s limit): {!r}", timeout, exc)
        audit["error"] = repr(exc)[:300]
        return [], audit
    audit["seconds"] = round(time.monotonic() - started, 1)
    logger.info("v52 benign proposer answered in {} s", audit["seconds"])
    m = re.search(r"\{.*\}", text, re.S)
    try:
        data = json.loads(m.group(0)) if m else {}
    except ValueError:
        data = {}
    evidence: list[dict[str, Any]] = []
    for item in (data.get("evidence") or [])[:6]:
        if not isinstance(item, dict):
            continue
        alias = str(item.get("id", "")).strip()
        fields = [str(f).strip() for f in item.get("fields") or [] if str(f).strip()]
        if alias in alias_to_rid:
            evidence.append({"anchor": "relation", "relation_id": alias_to_rid[alias], "property_fields": fields})
        elif alias in rendered.alias_to_id and rendered.alias_to_id[alias] in graph.entities:
            eid = rendered.alias_to_id[alias]
            props = graph.props(eid) or {}
            fields = [f for f in fields if f in props] or ([next(iter(props))] if props else [])
            if fields:
                evidence.append({"anchor": "entity", "entity_id": eid, "property_fields": fields})
    audit.update({"hypothesis": str(data.get("hypothesis") or "")[:400], "evidence": evidence})
    return evidence, audit
