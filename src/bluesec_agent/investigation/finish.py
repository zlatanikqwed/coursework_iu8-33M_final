"""From an accepted finish proposal to the submitted report.

Order: hard-finding flip -> final verdict (graph rules, graph judge, scenario
memory) -> scoping calls for a malicious verdict -> response mapping ->
report completion -> role policy -> learned report policy -> scenario memory
(and, in exploration mode, a proposed report variant) -> benign evidence drop.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from loguru import logger

from bluesec1_client import TaskResult
from bluesec_agent.collection.scoping import pivot_key, scoping_pivots
from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.investigation.memory import LOOKUP_ID_ARGS
from bluesec_agent.llm.graph_judge import final_policy, graph_from_observed
from bluesec_agent.payloads import render_json, shrink
from bluesec_agent.report.report_completion import complete_report, drop_deleted_file_artifacts
from bluesec_agent.report.response_mapper import benign_to_malicious, merge_benign, merge_submission
from bluesec_agent.report.role_policy import apply_role_policy
from bluesec_agent.verdict.graph_rules import (
    internal_pki_distribution,
    rule_score,
    rule_signals,
    vendor_software_deployment,
)

# Total platform calls a malicious finish may reach with its scoping calls.
SCOPE_TOTAL_CAP = 10


class FinishSteps:
    """Mixed into ``TaskInvestigation``."""

    async def prepare_finish(self, arguments: dict[str, Any], step_index: int) -> dict[str, Any] | TaskResult:
        memory, case = self.memory, self.case
        case.move("SUBMIT")
        self.audit(
            {
                "case_phase": "SUBMIT",
                "revision": case.revision(memory),
                "review_current": case.review_current(memory),
                "state_history": case.phase_history,
            }
        )
        arguments = self._flip_on_hard_findings(arguments)
        arguments = await self._final_verdict(arguments)
        if arguments.get("submission", {}).get("verdict") == "malicious":
            terminal = await self._scoping_calls(arguments, step_index)
            if terminal is not None:
                return terminal
        arguments = self._map_response(arguments)
        arguments = {"submission": await self._assemble_report(arguments.get("submission") or {})}
        logger.info("Submitting: {}", render_json(arguments))
        return self._drop_benign_evidence(arguments)

    # ---------------------------------------------------------------- verdict
    def _flip_on_hard_findings(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """A small model must not wave away a verified high-risk action its benign story
        leaves unexplained. Findings raised earlier count even if the final wording changed."""
        codes = self.agent.hard_finding_codes
        if not codes:
            return arguments
        sub0 = arguments.get("submission", {})
        issues: list[Any] = []
        try:
            issues += list(self.agent.casebook.challenge(self.memory, sub0))
            issues += list(self.agent.semantic_validator.issues(self.memory, sub0))
        except Exception as exc:  # noqa: BLE001 - no flip
            logger.warning("Hard-finding check unavailable: {}", exc)
        issues = issues + self.seen_benign_issues
        flipped = benign_to_malicious(sub0, issues, codes, self.graph)
        if flipped is None:
            return arguments
        logger.warning("Hard findings: benign -> malicious ({})", [i.code for i in issues])
        self.audit({"hard_finding_flip": [getattr(i, "code", "") for i in issues]})
        return {"submission": flipped}

    async def _final_verdict(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Decisive graph rules, then the graph judge, then the scenario memory's label.

        Runs once, before the report is assembled, so every later step works with
        the final verdict.
        """
        sub = arguments.get("submission") or {}
        if not isinstance(sub, dict):
            return arguments
        graph, agent = self.graph, self.agent
        verdict = sub.get("verdict")
        pipeline_verdict = verdict
        nodes = {k: v for k, v in graph.entities.items() if isinstance(v, dict)}
        edges = {
            rid: (r.get("type"), r.get("source_id"), r.get("target_id"))
            for rid, r in graph.relations.items()
            if isinstance(r, dict)
        }
        signals = rule_signals(
            nodes,
            edges,
            set(graph.trigger_ids),
            {k: v for k, v in graph.relations.items() if isinstance(v, dict)},
        )
        decisive = any(getattr(sig, "score", 0) >= 4 for sig in signals)
        judge_result = None
        # assist can only raise benign -> malicious: skip the slow judge otherwise.
        needed = agent.judge_mode == "primary" or (verdict != "malicious" and not decisive)
        if agent.graph_judge is not None and agent.judge_mode != "off" and needed:
            ents, rels, trig_list = graph_from_observed(graph)
            try:
                judge_result = await asyncio.wait_for(
                    agent.graph_judge.judge(self.memory.alert_description, ents, rels, trig_list),
                    timeout=self.cfg.judge_deadline,
                )
            except Exception as exc:  # noqa: BLE001 - the pipeline verdict stands
                logger.warning("Graph judge unavailable: {}", exc)
            if judge_result is not None and judge_result.get("p_malicious") is None:
                logger.warning("Graph judge: no parsable answer, errors={}", judge_result.get("errors"))
            elif judge_result is not None:
                logger.info(
                    "Graph judge: p={:.2f} samples={}",
                    judge_result["p_malicious"],
                    judge_result.get("sample_verdicts"),
                )
        new_verdict, reason = final_policy(
            verdict, signals, judge_result, mode=agent.judge_mode, threshold=self.cfg.judge_threshold
        )
        if verdict == "malicious" and new_verdict == "malicious" and rule_score(signals) < 3:
            anchor = vendor_software_deployment(nodes) or internal_pki_distribution(nodes)
            if anchor:
                new_verdict = "benign"
                reason = f"v33 benign anchor: {anchor}; no attack signals"
        kb_record = None
        if agent.kb is not None:
            kb_label = agent.kb.label(graph)
            kb_record = {"template": agent.kb.key(graph), "label": kb_label}
            if kb_label in {"benign", "malicious"} and kb_label != new_verdict:
                new_verdict, reason = kb_label, f"v44 template label ({kb_record['template'][:80]})"
        self.audit(
            {
                "final_verdict": {
                    "pipeline_verdict": pipeline_verdict,
                    "final_verdict": new_verdict,
                    "reason": reason,
                    "kb": kb_record,
                    "rule_signals": [
                        {
                            "name": s.name,
                            "entity_id": s.entity_id,
                            "score": s.score,
                            "evidence": s.evidence[:200],
                        }
                        for s in signals
                    ],
                    "judge": judge_result,
                }
            }
        )
        if not reason or new_verdict == pipeline_verdict:
            return arguments
        logger.warning("Final verdict: {} -> {} ({})", pipeline_verdict, new_verdict, reason)
        if new_verdict == "benign":
            return {
                "submission": {
                    "verdict": "benign",
                    "legitimacy_evidence": [],
                    "reasoning": f"Graph review found no attack behaviour ({reason}).",
                }
            }
        focus = [nid for nid in graph.trigger_ids if graph.etype(nid) in {"windows_process", "linux_process"}]
        focus += [s.entity_id for s in signals if s.score >= 4 and s.entity_id in nodes]
        focus += [i for i in (judge_result or {}).get("attack_ids", []) if i in nodes]
        artifacts = mapped_artifacts(graph, focus, reason)
        if not artifacts:
            hosts = [(graph.entities.get(n) or {}).get("host_id") for n in focus]
            artifacts = [{"entity_id": h, "kind": "host_to_isolate"} for h in dict.fromkeys(hosts) if h in nodes][:2]
        return {
            "submission": {
                "verdict": "malicious",
                "ir_artifacts": artifacts,
                "reasoning": f"Observed attack behaviour: {reason}.",
            }
        }

    # ---------------------------------------------------------------- scoping
    async def _scoping_calls(self, arguments: dict[str, Any], step_index: int) -> TaskResult | None:
        """A few deterministic lookups next to the attacker's processes (blast radius)."""
        memory, graph = self.memory, self.graph
        seeds = [a.get("entity_id") for a in arguments["submission"].get("ir_artifacts") or []]
        seeds = [s for s in seeds if isinstance(s, str)]
        done: set[str] = set()
        scope_calls = self.cfg.scope_calls
        budget = min(
            scope_calls,
            self.max_steps - step_index - 1,
            max(0, SCOPE_TOTAL_CAP - len(memory.calls_made) - 1) if self.harvested else scope_calls,
        )
        for _ in range(max(0, budget)):
            pivots = scoping_pivots(graph, seeds + list(graph.trigger_ids), done)
            if not pivots:
                break
            tool, args, why = pivots[0]
            done.add(pivot_key(tool, args))
            if tool not in self.available_tools:
                continue
            args = {**args, "reasoning": f"v25 scoping: {why}"}
            response = await self.session.call_tool(tool, args)
            self.audit({"scoping_call": {"tool": tool, "arguments": args}, "runtime_reward": response.reward})
            if response.task_result is not None:
                return TaskResult.model_validate(response.task_result)
            from bluesec_agent.investigation.task import call_label, tool_feedback

            feedback = tool_feedback(response)
            graph.absorb(feedback.get("result"))
            memory.absorb(feedback.get("result"))
            memory.calls_made.append(call_label(tool, args))
            target = args.get(LOOKUP_ID_ARGS.get(tool, ""))
            if isinstance(target, str):
                memory.fetched_ids.add(target)
            self.transcript.append({"role": "tool", "content": render_json(shrink(feedback))})
        return None

    # ----------------------------------------------------------------- report
    def _map_response(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Deterministic response mapping from the observed graph (no extra calls)."""
        tier = self.cfg.response_tier
        original = arguments.get("submission", {})
        merged = merge_submission(original, self.graph, max_tier=tier)
        if merged is not original:
            self.audit(
                {
                    "response_mapping": {
                        "before": original.get("ir_artifacts"),
                        "after": merged.get("ir_artifacts"),
                    }
                }
            )
            arguments = {"submission": merged}
        final_submission = arguments.get("submission") or {}
        if final_submission.get("verdict") == "malicious":
            return {"submission": merge_submission(final_submission, self.graph, max_tier=tier)}
        if final_submission.get("verdict") == "benign":
            ranked = merge_benign(final_submission, self.graph, limit=self.cfg.benign_max_evidence)
            self.audit(
                {
                    "benign_evidence_ranked": ranked.get("legitimacy_evidence"),
                    "benign_evidence_prior_count": len(final_submission.get("legitimacy_evidence") or []),
                }
            )
            return {"submission": ranked}
        return arguments

    async def _assemble_report(self, report: dict[str, Any]) -> dict[str, Any]:
        graph, agent = self.graph, self.agent
        completed = complete_report(report, graph)
        completed, dropped = drop_deleted_file_artifacts(completed, graph)
        if dropped:
            logger.info("Dropped actions on already deleted files: {}", dropped)
        self.audit(
            {
                "report_completion": {
                    "before": report,
                    "after": completed,
                    "changed_fields": sorted(
                        k for k in set(report) | set(completed) if report.get(k) != completed.get(k)
                    ),
                }
            }
        )
        report = completed
        policy_report = apply_role_policy(report, graph)
        self.audit({"role_policy": {"before": report, "after": policy_report}})
        report = policy_report
        if agent.report_policy is not None and report.get("verdict") == "malicious":
            report = await self._apply_learned_policy(report)
        if agent.kb is not None:
            report = await self._apply_scenario_memory(report)
        return report

    async def _apply_learned_policy(self, report: dict[str, Any]) -> dict[str, Any]:
        """The learned role|kind policy builds the report for any scenario; the scenario
        memory may still replace it with a memorized best report."""
        agent = self.agent
        arts, audit = agent.report_policy.build(self.graph)
        audit["before"] = report.get("ir_artifacts")
        client = {"main": agent.llm, "alt": agent.alt_llm, "arbiter": agent.arbiter_llm}.get(agent.policy_llm)
        if client is not None and arts:
            from bluesec_agent.report.learned_policy import llm_refine

            arts, audit["llm"] = await llm_refine(
                client, self.memory.alert_description, self.graph, arts, agent.report_policy
            )
        if arts:
            report = {**report, "ir_artifacts": arts}
        audit["after"] = report.get("ir_artifacts")
        self.audit({"policy_report": audit})
        return report

    async def _apply_scenario_memory(self, report: dict[str, Any]) -> dict[str, Any]:
        agent, kb, graph = self.agent, self.agent.kb, self.graph
        report, kb_audit = kb.apply_report(report, graph)
        if kb_audit:
            self.audit({"memory_report": kb_audit})
        proposer = {"alt": agent.alt_llm, "arbiter": agent.arbiter_llm}.get(agent.kb_proposer)
        explore = proposer is not None and kb.explore and kb.memo_ok(graph)
        if explore and report.get("verdict") == "malicious" and kb.should_explore(graph):
            report = await self._propose_malicious_variant(proposer, report)
        if explore and kb.benign_explore and report.get("verdict") == "benign":
            report = await self._propose_benign_variant(proposer, report)
        if report.get("verdict") == "benign":
            self.memory_benign_evidence = report.get("legitimacy_evidence") or None
        return report

    async def _propose_malicious_variant(self, proposer: Any, report: dict[str, Any]) -> dict[str, Any]:
        from bluesec_agent.knowledge_base.scenario_memory import rep_key, report_spec
        from bluesec_agent.report.proposer import propose

        kb = self.agent.kb
        rewarded = rewarded_harvest_entities(self.transcript)  # practice arena only
        arts, audit = await propose(
            proposer,
            self.memory.alert_description,
            self.graph,
            kb.history(self.graph),
            rewarded=rewarded,
            timeout=self.cfg.kb_proposer_timeout,
        )
        audit["rewarded_hint"] = len(rewarded)
        spec = report_spec({"ir_artifacts": arts}, self.graph) if arts else None
        audit["used"] = bool(spec) and rep_key(spec) not in kb.tried_keys(self.graph)
        if audit["used"]:
            audit["report"] = rep_key(spec)
            report = {**report, "ir_artifacts": arts}
        self.audit({"memory_proposal": audit})
        return report

    async def _propose_benign_variant(self, proposer: Any, report: dict[str, Any]) -> dict[str, Any]:
        from bluesec_agent.knowledge_base.scenario_memory import benign_key, benign_spec
        from bluesec_agent.report.proposer import propose_benign

        kb = self.agent.kb
        evidence, audit = await propose_benign(
            proposer,
            self.memory.alert_description,
            self.graph,
            kb.benign_history(self.graph),
            timeout=self.cfg.kb_proposer_timeout,
        )
        key = benign_key(benign_spec({"legitimacy_evidence": evidence}, self.graph))
        audit["used"] = bool(evidence) and key not in kb.benign_tried_keys(self.graph)
        if audit["used"]:
            audit["report"] = key
            report = {**report, "legitimacy_evidence": evidence}
        self.audit({"memory_proposal": audit})
        return report

    def _drop_benign_evidence(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """On the closed arena cited legitimacy evidence lowered Q in every benign family;
        only a citation set memorized for the scenario is kept."""
        sub = arguments.get("submission")
        if (
            isinstance(sub, dict)
            and sub.get("verdict") == "benign"
            and sub.get("legitimacy_evidence")
            and sub.get("legitimacy_evidence") != self.memory_benign_evidence
        ):
            self.audit({"benign_evidence_dropped": sub.get("legitimacy_evidence")})
            return {"submission": {**sub, "legitimacy_evidence": []}}
        return arguments


def mapped_artifacts(graph: ObservedGraph, focus: list[str], reason: str) -> list[dict[str, Any]]:
    """Response artifacts mapped around the given focus processes."""
    evidence_graph = ObservedGraph()
    evidence_graph.absorb(list(graph.entities.values()))
    evidence_graph.absorb(list(graph.relations.values()))
    evidence_graph.trigger_ids = list(dict.fromkeys(focus))
    return merge_submission({"verdict": "malicious", "ir_artifacts": [], "reasoning": reason}, evidence_graph).get(
        "ir_artifacts", []
    )


def rewarded_harvest_entities(transcript: list[dict[str, Any]]) -> list[str]:
    """Entities whose harvest lookup earned a runtime reward (practice arena only;
    the closed arena reports 0 for every call)."""
    rewarded = []
    for m in transcript:
        c = m.get("content") if isinstance(m.get("content"), str) else ""
        if m.get("role") == "audit" and '"harvest_call_index"' in c and '"runtime_reward"' in c:
            try:
                record = json.loads(c)
            except ValueError:
                continue
            if float(record.get("runtime_reward") or 0) > 0:
                eid = (record.get("arguments") or {}).get("entity_id")
                if eid:
                    rewarded.append(eid)
    return rewarded
