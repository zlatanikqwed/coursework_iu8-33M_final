"""Learned report policy: one value per role|kind for every scenario (no scenario key).

The KB memorizes the best report per scenario; that does not help on a
scenario the KB has never seen. This module learns ONE value per
``role|kind`` pair from every graded report of every scenario:

    Q(task) = scenario effect + sum over report items of w[role|kind]

The scenario effect is a fixed effect used only while fitting (it absorbs
"this scenario is easy/hard"); the weights are shared, so they transfer to an
unseen scenario. ``tools/train_report_policy.py`` fits the weights with
leave-template-out cross-validation and writes ``data/kb/report_policy.json``.

At run time ``policy_report`` builds the malicious report from the observed
graph: every candidate object gets the best kind for its role when that
kind's learned weight is positive. ``llm_refine`` optionally lets a model
edit that report (drop/add/change kind) under hard guards.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from loguru import logger

# Files the attacker staged but the chain roles do not reach (written by a second-level
# process, found by search/census, ...). Learned weight of such files as file_to_delete
# was the largest of all role|kind pairs on the closed arena.
STAGED_EXT = re.compile(r"\.(exe|dll|scr|sys|bin|elf|so|ps1|bat|cmd|vbs|js|hta|sh|py|zip|7z|rar|tar|gz|tgz|cab)$", re.I)
STAGED_DIR = re.compile(r"[\\/](temp|tmp|appdata|programdata|public|users|home|downloads|dev[\\/]shm)([\\/]|$)", re.I)
FILE_LIKE = ("file", "script")

# Kinds that may be tried per role (first = default when weights are missing).
ROLE_KINDS: dict[str, tuple[str, ...]] = {
    "trigger_host": ("host_to_isolate",),
    "internal_peer_host": ("host_to_isolate",),
    "external_host": ("network_block",),
    "external_conn": ("network_block",),
    "trigger_user": ("identity_to_rotate", "identity_observed"),
    "other_user": ("identity_to_rotate", "identity_observed"),
    "group_changed_user": ("identity_to_rotate", "identity_observed"),
    "trigger_process": ("process_observed",),
    "parent_process": ("process_observed",),
    "child_process": ("process_observed",),
    "deep_process": ("process_observed", "other"),
    "written_exec": ("file_to_delete", "file_observed", "cleanup_to_verify"),
    "written_file": ("file_to_delete", "file_observed", "cleanup_to_verify"),
    "written_archive": ("file_to_delete", "file_observed", "cleanup_to_verify"),
    "modified_file": ("cleanup_to_verify", "file_observed", "file_to_delete"),
    "deleted_file": ("cleanup_to_verify", "file_observed"),
    "read_file": ("file_observed",),
    "script": ("file_to_delete", "file_observed", "artifact_observed"),
    "staged_payload": ("file_to_delete", "file_observed"),
    "persistence": ("persistence_to_remove", "registry_observed", "artifact_observed"),
    "registry": ("persistence_to_remove", "registry_observed", "cleanup_to_verify"),
    "email": ("mailbox_action", "artifact_observed"),
}
FILE_KINDS = frozenset({"file_to_delete", "file_observed", "cleanup_to_verify"})
COUNT_CAP = 2  # the model saturates after two objects of one role|kind


def policy_roles(graph: Any) -> dict[str, str]:
    """entity id -> role. Chain roles first (same order as the KB role_map), then staged files."""
    from bluesec_agent.graph.roles import candidate_roles

    out: dict[str, str] = {}
    for role, ids in candidate_roles(graph).items():
        for i in ids:
            out.setdefault(i, role)
    for eid, ent in graph.entities.items():
        if eid in out:
            continue
        t = str(ent.get("type") or "")
        if not any(x in t for x in FILE_LIKE):
            continue
        p = ent.get("properties") or {}
        path = str(p.get("path") or p.get("file_path") or p.get("name") or "")
        if STAGED_EXT.search(path) and STAGED_DIR.search(path):
            out[eid] = "staged_payload"
    return out


def report_features(submission: dict[str, Any], graph: Any, roles: dict[str, str] | None = None) -> dict[str, int]:
    """role|kind -> capped count of a malicious report (objects without a role: norole|kind)."""
    roles = policy_roles(graph) if roles is None else roles
    c: Counter[str] = Counter()
    for a in submission.get("ir_artifacts") or []:
        c[f"{roles.get(a.get('entity_id'), 'norole')}|{a.get('kind')}"] += 1
    return {k: min(v, COUNT_CAP) for k, v in c.items()}


class ReportPolicy:
    def __init__(self, data: dict[str, Any]):
        self.data = data
        self.weights: dict[str, float] = {k: float(v) for k, v in (data.get("weights") or {}).items()}
        self.support: dict[str, int] = {k: int(v) for k, v in (data.get("support") or {}).items()}
        self.min_support = int(data.get("min_support", 10))
        self.margin = float(data.get("margin", 0.0))
        self.max_items = int(data.get("max_items", 10))

    @classmethod
    def load(cls, path: str) -> ReportPolicy:
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def w(self, role: str, kind: str) -> float | None:
        key = f"{role}|{kind}"
        if self.support.get(key, 0) < self.min_support:
            return None
        return self.weights.get(key)

    def best_kind(self, role: str) -> tuple[str, float] | None:
        scored = [(k, self.w(role, k)) for k in ROLE_KINDS.get(role, ())]
        scored = [(k, v) for k, v in scored if v is not None]
        if not scored:
            return None
        return max(scored, key=lambda t: t[1])

    def score(self, submission: dict[str, Any], graph: Any) -> float:
        return sum(
            self.weights.get(k, 0.0) * v
            for k, v in report_features(submission, graph).items()
            if self.support.get(k, 0) >= self.min_support
        )

    def build(self, graph: Any) -> tuple[list[dict[str, str]], dict[str, Any]]:
        """Report from scratch: per role the best kind if its weight > margin, at most
        COUNT_CAP objects per role; the trigger host is always isolated."""
        roles = policy_roles(graph)
        deleted = {r.get("target_id") for r in graph.relations.values() if r.get("type") == "deleted_file"}
        by_role: dict[str, list[str]] = {}
        for eid, role in roles.items():
            by_role.setdefault(role, []).append(eid)
        items: list[tuple[float, str, str, str]] = []
        for role, ids in by_role.items():
            bk = self.best_kind(role)
            if bk is None or bk[1] <= self.margin:
                continue
            kind, weight = bk
            ids = [i for i in ids if not (kind in FILE_KINDS and i in deleted)]
            for eid in ids[:COUNT_CAP]:
                items.append((weight, role, eid, kind))
        items.sort(key=lambda t: -t[0])
        arts = [{"entity_id": eid, "kind": kind} for _, _, eid, kind in items[: self.max_items]]
        if not any(a["kind"] == "host_to_isolate" and roles.get(a["entity_id"]) == "trigger_host" for a in arts):
            for eid, role in roles.items():
                if role == "trigger_host":
                    arts.insert(0, {"entity_id": eid, "kind": "host_to_isolate"})
                    break
        audit = {
            "items": [{"role": r, "kind": k, "w": round(w, 4)} for w, r, _, k in items[: self.max_items]],
            "skipped_roles": sorted(set(by_role) - {r for _, r, _, _ in items}),
        }
        return arts, audit


# ------------------------------------------------------------------ model edit (guarded)
REFINE_PROMPT = """You are a senior incident responder finishing the response plan for a CONFIRMED-malicious alert.
A statistical policy, learned from hundreds of graded reports, already proposed a plan. The grader rewards
every reference object reported with the right kind and penalizes every extra object about as much.

You get: the observed graph (aliases E*), every candidate object with its ROLE in the attack chain, the
policy's learned value for each role|kind (positive = usually rewarded, negative = usually penalized),
and the proposed plan. Look at THIS incident and edit the plan only where the generic statistics are
wrong for it, e.g. a process that clearly is the attacker's payload, a peer host that was never reached,
an account that is a service account the attack did not use, a file that was only read.

Allowed edits (at most 3): "drop" an item, "add" a candidate object with a kind, "kind" to change the
kind of an item. Each edit needs a one-line reason that cites what you see in the graph. If the plan is
fine, return no edits.

Answer with ONE JSON object only:
{"edits": [{"op": "drop|add|kind", "id": "E3", "kind": "file_to_delete", "reason": "..."}]}"""


def _candidate_table(graph: Any, roles: dict[str, str], alias_of: dict[str, str], policy: ReportPolicy) -> str:
    lines = []
    for eid, role in roles.items():
        al = alias_of.get(eid)
        if not al:
            continue
        vals = []
        for k in ROLE_KINDS.get(role, ()):
            v = policy.w(role, k)
            if v is not None:
                vals.append(f"{k}={v:+.3f}")
        lines.append(f"{al} role={role} values: {', '.join(vals) or 'unknown'}")
    return "\n".join(lines)


def apply_edits(
    arts: list[dict[str, str]],
    edits: list[dict[str, Any]],
    graph: Any,
    roles: dict[str, str],
    policy: ReportPolicy,
    alias_to_id: dict[str, str],
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Apply model edits under guards; returns (artifacts, applied edits with verdicts)."""
    from bluesec_agent.models import IR_ARTIFACT_KINDS as KINDS

    deleted = {r.get("target_id") for r in graph.relations.values() if r.get("type") == "deleted_file"}
    out = [dict(a) for a in arts]
    log: list[dict[str, Any]] = []
    for e in edits[:3]:
        op = str(e.get("op") or "")
        eid = alias_to_id.get(str(e.get("id") or "").strip())
        kind = str(e.get("kind") or "")
        rec = {"op": op, "entity_id": eid, "kind": kind, "reason": str(e.get("reason") or "")[:200]}
        role = roles.get(eid or "")
        if not eid or role is None:
            rec["applied"] = "rejected: not a candidate object"
        elif op == "drop":
            if role == "trigger_host":
                rec["applied"] = "rejected: trigger host always isolated"
            else:
                before = len(out)
                out = [a for a in out if a["entity_id"] != eid]
                rec["applied"] = "ok" if len(out) < before else "noop"
        elif op in {"add", "kind"}:
            w = policy.w(role, kind)
            if kind not in KINDS or kind not in ROLE_KINDS.get(role, ()):
                rec["applied"] = "rejected: kind not allowed for role"
            elif kind in FILE_KINDS and eid in deleted:
                rec["applied"] = "rejected: file already deleted by the attacker"
            elif w is not None and w < -0.01:
                rec["applied"] = f"rejected: learned value {w:+.3f} strongly negative"
            elif op == "add" and len(out) >= policy.max_items:
                rec["applied"] = "rejected: report full"
            else:
                out = [a for a in out if a["entity_id"] != eid] + [{"entity_id": eid, "kind": kind}]
                rec["applied"] = "ok"
        else:
            rec["applied"] = "rejected: unknown op"
        log.append(rec)
    return out, log


async def llm_refine(
    client: Any,
    alert: str,
    graph: Any,
    arts: list[dict[str, str]],
    policy: ReportPolicy,
    *,
    timeout: float = 180.0,
    max_chars: int = 20000,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Return (artifacts, audit). On any failure the policy report stands."""
    from bluesec_agent.llm.graph_judge import graph_from_observed, render_graph

    roles = policy_roles(graph)
    ents, rels, trig = graph_from_observed(graph)
    rendered = render_graph(alert, ents, rels, trig, max_chars=max_chars)
    alias_of = {v: k for k, v in rendered.alias_to_id.items()}
    plan = [
        {
            "id": alias_of.get(a["entity_id"], "?"),
            "kind": a["kind"],
            "role": roles.get(a["entity_id"], "norole"),
        }
        for a in arts
    ]
    user = (
        rendered.text
        + "\n\nCANDIDATES (role, learned value per kind):\n"
        + _candidate_table(graph, roles, alias_of, policy)
        + "\n\nPROPOSED PLAN:\n"
        + json.dumps(plan, ensure_ascii=False)
    )
    raw_client, model = getattr(client, "_client", None), getattr(client, "model", None)
    audit: dict[str, Any] = {"model": model, "before": plan}
    if raw_client is None or not model:
        audit["error"] = "no raw client"
        return arts, audit
    try:
        resp = await asyncio.wait_for(
            raw_client.chat.completions.create(
                model=model,
                messages=[{"role": "system", "content": REFINE_PROMPT}, {"role": "user", "content": user}],
                response_format={"type": "json_object"},
            ),
            timeout=timeout,
        )
        text = resp.choices[0].message.content or ""
        m = re.search(r"\{.*\}", text, re.S)
        edits = (json.loads(m.group(0)).get("edits") or []) if m else []
    except Exception as exc:  # noqa: BLE001 - the policy report stands
        logger.warning("Policy refinement unavailable: {}", exc)
        audit["error"] = str(exc)[:300]
        return arts, audit
    new, log = apply_edits(arts, [e for e in edits if isinstance(e, dict)], graph, roles, policy, rendered.alias_to_id)
    audit["edits"] = log
    audit["score_before"] = round(policy.score({"ir_artifacts": arts}, graph), 4)
    audit["score_after"] = round(policy.score({"ir_artifacts": new}, graph), 4)
    return new, audit
