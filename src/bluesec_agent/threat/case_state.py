"""The investigation's case state: stage machine, risk-adaptive acquisition budget and
grounded acquisition pivots.

It has no power to assign a malicious verdict, create graph identifiers or execute
retrieved commands. It keeps evidence acquisition separate from final
interpretation and invalidates stale reviews when observed facts change.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

from bluesec_agent.threat.casebook import ThreatCasebook
from bluesec_agent.threat.findings import Lead
from bluesec_agent.threat.forensic_analyzer import Inspection
from bluesec_agent.threat.semantic_validator import examined_facts
from bluesec_agent.threat.threat_analyzer import ThreatAnalyzer

STAGES = ("ACQUIRE", "CORRELATE", "DECIDE", "VERIFY", "SUBMIT")


@dataclass(frozen=True)
class RiskProfile:
    tier: str
    minimum: int
    maximum: int
    reasons: tuple[str, ...]


@dataclass
class CaseState:
    """Finite-state controller of one investigation; revisions refer to observed graph content.

    Stages: ACQUIRE -> CORRELATE -> DECIDE -> VERIFY -> SUBMIT. Acquisition is planned
    in layers, outermost first: a forwarding-configuration follow-up, the grounded
    acquisition under a risk-adaptive budget, a script-block pivot and a peer pivot.
    """

    engine: ThreatAnalyzer
    stage: str = "ACQUIRE"
    minimum_acquisitions: int = 6
    maximum_acquisitions: int = 14
    verified_revision: str | None = None
    challenge_revision: str | None = None
    last_revision: str = ""
    phase_history: list[str] = field(default_factory=lambda: ["ACQUIRE"])
    decision_attempts: int = 0
    pivots_done: set[str] = field(default_factory=set)
    attribution_pivots: set[str] = field(default_factory=set)

    @staticmethod
    def revision(memory: Any) -> str:
        """Observed data, not model text, drive review invalidation.

        Include property changes, decoded scripts, and edges. UUIDs are never
        generated; the digest is a local bookkeeping marker only.
        """
        graph = sorted((str(k), str(v[0]), str(v[1]), str(v[2])) for k, v in memory.graph_edges.items())
        nodes = sorted((str(k), v) for k, v in memory.observed_nodes.items())
        data = json.dumps([graph, nodes], ensure_ascii=False, sort_keys=True, default=str)
        return hashlib.sha256(data.encode("utf-8")).hexdigest()[:20]

    def move(self, stage: str) -> None:
        if stage not in STAGES:
            raise ValueError(f"Unknown investigation stage: {stage}")
        if self.stage != stage:
            self.stage = stage
            self.phase_history.append(stage)

    def update(self, memory: Any) -> bool:
        """Reopen stale decisions only when real graph evidence changes."""
        current = self.revision(memory)
        changed = bool(self.last_revision) and current != self.last_revision
        if changed and self.stage in {"DECIDE", "VERIFY", "SUBMIT"}:
            self.move("CORRELATE")
        self.last_revision = current
        return changed

    # ----------------------------------------------------------- acquisition
    def select_acquisition(
        self, memory: Any, tools: set[str], *, step_index: int, max_steps: int, force_finish: bool = False
    ) -> Inspection | None:
        """Next grounded lookup before asking the model, or None to decide now."""
        if not force_finish and step_index < max_steps - 3:
            bridge = self._bridge_configuration_followup(memory, tools)
            if bridge is not None:
                self.move("ACQUIRE")
                return bridge
        original = self._acquire_with_semantic_pivot(
            memory, tools, step_index=step_index, max_steps=max_steps, force_finish=force_finish
        )
        if original is not None or force_finish or step_index >= max_steps - 5:
            return original
        pivot = self._peer_pivot(memory, tools)
        if pivot:
            self.move("ACQUIRE")
        return pivot

    def _acquire_with_semantic_pivot(
        self, memory: Any, tools: set[str], *, step_index: int, max_steps: int, force_finish: bool = False
    ) -> Inspection | None:
        previous = self._acquire_with_risk_budget(
            memory, tools, step_index=step_index, max_steps=max_steps, force_finish=force_finish
        )
        if previous is not None or force_finish or step_index >= max_steps - 5:
            return previous
        result = self._semantic_pivot(memory, tools)
        if result is not None:
            self.move("ACQUIRE")
        return result

    def _acquire_with_risk_budget(
        self, memory: Any, tools: set[str], *, step_index: int, max_steps: int, force_finish: bool = False
    ):
        profile = self.risk_profile(memory)
        # Do not lower an in-progress budget after a search adds unrelated nodes;
        # always re-evaluate from the actual observed case.
        self.minimum_acquisitions = profile.minimum
        self.maximum_acquisitions = profile.maximum
        return self._acquire_grounded(
            memory, tools, step_index=step_index, max_steps=max_steps, force_finish=force_finish
        )

    def _acquire_grounded(
        self,
        memory: Any,
        tools: set[str],
        *,
        step_index: int,
        max_steps: int,
        force_finish: bool = False,
    ) -> Inspection | None:
        """Acquire grounded facts ahead of any LLM final recommendation.

        Limit work both by an absolute budget and marginal information gain.
        When no verified useful lead exists, never synthesize a lookup; advance
        to decision even if minimum acquisitions could not be reached.
        """
        self.update(memory)
        if force_finish or step_index >= max_steps - 3:
            self.move("DECIDE")
            return None
        if self.stage not in {"ACQUIRE", "CORRELATE"}:
            return None
        count = len(memory.calls_made)
        self.move("CORRELATE")
        candidate = self.engine.next_inspection(
            memory,
            tools,
            max_steps=min(self.maximum_acquisitions, max_steps - 3),
            minimum_steps=self.minimum_acquisitions,
        )
        if candidate is None and count < self.minimum_acquisitions and "get_relation" in tools:
            # The grounded planner discards untyped relation IDs: their score is 5,
            # below its information-gain cutoff. But get_entity only reveals
            # relation_ids, *without* relation types. Refusing all of them makes
            # autonomous acquisition stop after a single process read.
            # Read at most the first few ACTUAL edges owned by a non-hub actor.
            unknown = [
                (memory.discovery_order.get(rid, 10**9), rid)
                for rid, owner in memory.relation_owner.items()
                if rid in memory.known_ids
                and rid not in memory.fetched_ids
                and rid not in memory.rejected_ids
                and rid not in memory.relation_types
                and owner[1] not in {"host", "windows_user", "linux_user", "linux_group"}
                and (owner[0] in memory.focus_ids or owner[0] in memory.fetched_ids)
            ]
            if unknown:
                rid = min(unknown)[1]
                candidate = Inspection(
                    Lead(
                        "get_relation",
                        {
                            "relation_id": rid,
                            "reasoning": "Resolve the actual unseen actor/action/target relation before final "
                            "analysis.",
                        },
                        "resolve previously unknown relation type",
                        8,
                    ),
                    "Provenance: identify a returned but untyped relation",
                    "causal-acquisition",
                )
        if candidate is not None:
            # Strong last-minute hypotheses justify a few extra lookups, but
            # generic inventory associations must not use the entire budget.
            lead = candidate.lead
            if lead.tool in {"get_entity", "get_relation", "get_ad_object_info"}:
                ident = next((v for k, v in lead.arguments.items() if k.endswith("_id")), None)
                if not isinstance(ident, str) or ident not in memory.known_ids:
                    candidate = None
            if candidate is not None:
                key = memory.cache_key(lead.tool, lead.arguments)
                if key in memory.cache:
                    candidate = None
        if candidate is not None:
            self.move("ACQUIRE")
            return candidate
        self.move("DECIDE")
        return None

    # ------------------------------------------------------------------ risk
    def risk_profile(self, memory: Any) -> RiskProfile:
        initial = self._baseline_risk_profile(memory)
        findings = self.engine.findings(memory)
        # A service spawning an interpreter from Temp as ANOTHER account is a
        # concrete cross-identity execution chain, not ordinary baseline.
        # Requires a *joined graph* detector, not matching a filename alone.
        high = {f.name for f in findings if f.severity >= 7}
        if high & {
            "service_cross_identity_execution",
            "staged_process_changed_data",
            "write_execute_chain",
            "remote_control_attribution",
            "nonstandard_remote_session",
        }:
            return RiskProfile("corroborate", 10, 15, tuple(sorted(high)[:7]))
        return initial

    def _baseline_risk_profile(self, memory: Any) -> RiskProfile:
        findings = self.engine.findings(memory)
        serious = sorted({f.name for f in findings if f.severity >= 8})
        if serious:
            return RiskProfile("corroborate", 10, 15, tuple(serious[:7]))
        meaningful = {k.lower() for k, _, _ in memory.graph_edges.values()}
        remote = bool(
            meaningful
            & {
                "accepted_connection_from",
                "opened_share_session",
                "remote_wmi_exec",
                "tunneled_via",
                "connected_to",
                "received_data_from",
            }
        )
        actors = []
        for nid, node in memory.observed_nodes.items():
            if nid not in memory.focus_ids and nid not in memory.fetched_ids:
                continue
            props = node.get("properties") or {}
            if not isinstance(props, dict):
                continue
            actors.append(
                " ".join(
                    str(props.get(k) or "")[:400] for k in ("image_path", "cmdline", "cmdline_decoded", "script_text")
                )
            )
        text = " ".join(actors).lower()
        remote_context = remote or any(
            x in text
            for x in (
                "wsmprovhost",
                "winrs",
                "new-pssession",
                "psexesvc",
                "net use ",
                "\\\\admin$",
                "-credential",
                "iphlpsvc",
                "portproxy",
            )
        )
        if remote_context:
            return RiskProfile("attribute", 9, 13, ("remote execution/source attribution",))
        if meaningful & {"wrote_file", "created_file", "set_registry_value", "created_service"}:
            return RiskProfile("effects", 8, 12, ("confirm modification and downstream behavior",))
        return RiskProfile("baseline", 6, 11, ())

    # ---------------------------------------------------------------- pivots
    def _semantic_pivot(self, memory: Any, tools: set[str]) -> Inspection | None:
        if "search" not in tools or self.pivots_done:
            return None
        # A script-block identifier is exact evidence for a more informative
        # PowerShell query than repeating low-value inventory edges.
        for nid, _typ, props in examined_facts(memory):
            block = str(props.get("script_block_id", "")).strip()
            if not (3 <= len(block) <= 100 and re.fullmatch(r"[A-Za-z0-9_\-.]+", block)):
                continue
            if not any(
                k.lower() in ("invoked_cmdlet", "executed_script") and dst == nid and rid in memory.fetched_ids
                for rid, (k, src, dst) in memory.graph_edges.items()
            ):
                continue
            # Do not search every block in legitimate scripts; only ones for
            # which the cmdlet is too generic to explain behavior (Out-Null etc.).
            cmd = str(props.get("command_name", "")).lower()
            if cmd not in ("out-null", "write-output", "select-object", "out-string"):
                continue
            query = block
            arg = {
                "query": query,
                "reasoning": "Find the actual script block associated with a fetched low-information "
                "PowerShell cmdlet. Matches are leads, not proof of execution or authorization.",
            }
            if memory.cache_key("search", arg) in memory.cache:
                continue
            self.pivots_done.add(query)
            return Inspection(
                Lead("search", arg, "grounded script-block semantics", 14),
                "Find originating script of otherwise uninformative cmdlet",
                "semantic-attribution",
            )
        return None

    def _peer_pivot(self, memory: Any, tools: set[str]) -> Inspection | None:
        if "search" not in tools or len(self.attribution_pivots) >= 1:
            return None
        casebook = ThreatCasebook()
        urgent = {
            "smb_source",
            "relay_surface",
            "credentialed_share",
            "cross_identity_share",
            "remote_control_pipe",
            "network_bridge",
        }
        actions = [a for a in casebook.observed_actions(memory) if a.category in urgent]
        for a in actions:
            # Search only an EXACT IP present in the FETCHED target of an
            # alert-connected causal edge; never synthesize a host or account.
            for nodeid in (a.target, a.actor):
                if nodeid not in memory.fetched_ids:
                    continue
                p = (memory.observed_nodes.get(nodeid) or {}).get("properties") or {}
                direction = str(p.get("direction") or "").lower()
                relation_kind = str(memory.graph_edges.get(a.relation_id, ("", "", ""))[0]).lower()
                # Direction can be absent in the network object; verify its edge.
                inbound = direction == "inbound" or relation_kind == "accepted_connection_from"
                keys = ("src_ip",) if inbound else ("dst_ip",)
                for key in keys:
                    ip = str(p.get(key) or "").strip()
                    try:
                        addr = ipaddress.ip_address(ip)
                    except ValueError:
                        continue
                    if addr.version != 4 or addr.is_loopback or addr.is_multicast or addr.is_unspecified:
                        continue
                    if ip in self.attribution_pivots:
                        continue
                    args = {
                        "query": ip,
                        "reasoning": "Attribute the exact observed network peer to a process/account, "
                        "then verify linked actions. A search hit is NOT confirmed execution.",
                    }
                    if memory.cache_key("search", args) in memory.cache:
                        continue
                    self.attribution_pivots.add(ip)
                    return Inspection(
                        Lead("search", args, "peer-source evidence pivot", 13),
                        "Attribute verified remote peer IP",
                        "threat-attribution",
                    )
        return None

    def _bridge_configuration_followup(self, memory: Any, tools: set[str]) -> Inspection | None:
        """Verify a discovered forwarding command on the actual affected host.

        A search hit is a lead, NOT evidence. This pivot opens at most one
        high-specificity process or registry artifact on an alert-connected
        host. The node must match a verified bridge, not a cached keyword in
        an unrelated enterprise machine.
        """
        if "get_entity" not in tools:
            return None
        bridges = [a for a in ThreatCasebook().observed_actions(memory) if a.category == "network_bridge"]
        if not bridges:
            return None
        host_ids = {((memory.observed_nodes.get(a.actor) or {}).get("host_id")) for a in bridges}
        host_ids.discard(None)
        candidates = []
        for nid, node in memory.observed_nodes.items():
            if nid in memory.fetched_ids or nid in memory.rejected_ids:
                continue
            if not isinstance(node, dict) or node.get("type") != "windows_process":
                continue
            if node.get("host_id") not in host_ids:
                continue
            props = node.get("properties") or {}
            if not isinstance(props, dict):
                continue
            cmd = str(props.get("cmdline") or "")
            if re.search(r"\bnetsh\b.{0,100}\binterface\s+portproxy\s+(?:add|set)\b", cmd, re.I):
                candidates.append(nid)
        if not candidates:
            return None
        nid = sorted(candidates, key=lambda n: memory.discovery_order.get(n, 999999))[0]
        return Inspection(
            Lead(
                "get_entity",
                {
                    "entity_id": nid,
                    "reasoning": "Verify on this incident host the exact discovered portproxy "
                    "configuration and compare it with observed inbound and outbound "
                    "connections. A search result alone does not prove modification.",
                },
                "verified forwarding configuration pivot",
                24,
            ),
            "Resolve search-discovered forwarding configuration",
            "bridge-configuration",
        )

    # ------------------------------------------------------------- reviews
    def mark_reviewed(self, memory: Any) -> None:
        self.verified_revision = self.revision(memory)
        self.move("VERIFY")

    def review_current(self, memory: Any) -> bool:
        return self.verified_revision == self.revision(memory)

    def challenge_current(self, memory: Any) -> bool:
        return self.challenge_revision == self.revision(memory)

    def mark_challenged(self, memory: Any) -> None:
        self.challenge_revision = self.revision(memory)

    def _stage_instructions(self, memory: Any) -> str:
        findings = self.engine.findings(memory)
        high = [f.text() for f in findings if f.severity >= 7][:7]
        return (
            "V20 DECISION STAGE. The data collection stage is complete or bounded "
            "by information gain; do not pretend unknown facts are absent. "
            "Compare H_attack and H_normal against the same verified source/action/target "
            "chain. If claiming legitimate authorized use, identify the actual checked "
            "behavior and its target; SYSTEM, signer, internal IP and a friendly path "
            "alone are not proof. Do not label a suspicious indicator malicious without "
            "supported effects and causality. Cite existing entity/relation IDs and actual "
            "property fields. Return finish_investigation.\n"
            "Observed SOC hypotheses (NOT predetermined verdicts):\n"
            + ("\n".join(high) if high else "No high-priority rule fired; use the observed graph.")
        )

    def decision_instructions(self, memory: Any) -> str:
        """Decision-stage instructions with the risk dossier, fidelity rules and casebook."""
        profile = self.risk_profile(memory)
        text = (
            self._stage_instructions(memory)
            + "\nV21 RISK DOSSIER: "
            + profile.tier
            + "; "
            + ", ".join(profile.reasons)
            + ". For remote control, identify initiator and precise command/effect, not "
            "merely a signed destination service. For in-memory execution, analyze "
            "the actual loaded and invoked code path: no exfiltration is NOT proof "
            "the execution was authorized. An unexplained anomaly is NOT an "
            "automatic malicious label."
        )
        text += (
            "\nV22 EVIDENCE FIDELITY: For observed connected_to and "
            "accepted_connection_from actions, distinguish a retrieved "
            "network endpoint from an unread endpoint; internal addressing "
            "or a signed process is not authorization. For a service "
            "running a Temp interpreter under another identity, explicitly "
            "compare its actual command and downstream effects with the "
            "normal-workflow hypothesis. Do not infer absence of attack "
            "from an unexamined downstream graph."
        )
        text += (
            "\nV23 SEMANTIC FIDELITY: "
            "Separate observed operation from inferred intent and UNKNOWN authorization. "
            "Identify the actual evidence for scheduled-task origin, remote-session approval, "
            "authentication outcome and service purpose if claiming them. "
            "If evidence does not support a precise statement, do not invent it. "
            "When a prior submission was rejected, do NOT resubmit the identical benign conclusion."
        )
        return text + "\n" + ThreatCasebook().dossier(memory, limit=12)
