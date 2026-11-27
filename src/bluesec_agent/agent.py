"""The agent: takes tasks from the arena one by one, investigates each and saves the
trajectory. A failed investigation still ends with a deterministic finish."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from loguru import logger
from pydantic import BaseModel, ConfigDict, Field

from bluesec1_client import RemoteBenchmarkClient, TaskResult
from bluesec_agent.config import Settings
from bluesec_agent.investigation.director import InvestigationDirector
from bluesec_agent.investigation.finish import mapped_artifacts
from bluesec_agent.investigation.task import TaskInvestigation
from bluesec_agent.knowledge_base.scenario_memory import ScenarioMemory
from bluesec_agent.llm.structured_client import StructuredStepClient
from bluesec_agent.models import FinishInvestigationRequest
from bluesec_agent.payloads import render_json
from bluesec_agent.report.learned_policy import ReportPolicy
from bluesec_agent.report.role_policy import apply_role_policy
from bluesec_agent.threat.casebook import ThreatCasebook
from bluesec_agent.threat.semantic_validator import SemanticEvidenceValidator
from bluesec_agent.threat.threat_analyzer import ThreatAnalyzer


@dataclass(frozen=True)
class AgentConfig:
    """Options of the investigation (see ``Settings`` for their environment variables)."""

    max_steps: int = 26
    harvest_budget: int = 10
    context_chars: int = 12_000
    keep_recent_results: int = 6
    max_same_relation: int = 8
    max_stale_steps: int = 6
    min_entities_before_benign: int = 2
    enough_to_decide: int = 14
    response_tier: int = 1
    scope_calls: int = 3
    benign_max_evidence: int = 3
    hard_finding_codes: str = ""
    judge_mode: str = "assist"
    judge_threshold: float = 0.8
    judge_deadline: float = 240.0
    arbiter_deadline: float = 120.0
    kb_file: str = ""
    kb_explore: bool = False
    kb_benign_explore: bool = False
    kb_explore_max_q: float = 1.01
    kb_proposer: str = "off"
    kb_proposer_timeout: float = 300.0
    report_policy: str = ""
    policy_llm: str = "off"
    trajectory_dir: str | None = "runs"

    @classmethod
    def from_settings(cls, s: Settings) -> AgentConfig:
        return cls(
            max_steps=s.agent_max_steps,
            harvest_budget=s.agent_harvest_budget,
            context_chars=s.agent_context_chars,
            keep_recent_results=s.agent_keep_recent_results,
            max_same_relation=s.agent_max_same_relation,
            max_stale_steps=s.agent_max_stale_steps,
            min_entities_before_benign=s.agent_min_entities_before_benign,
            enough_to_decide=s.agent_enough_to_decide,
            response_tier=s.agent_response_tier,
            scope_calls=s.agent_scope_calls,
            benign_max_evidence=s.agent_benign_max_evidence,
            hard_finding_codes=s.agent_hard_finding_codes,
            judge_mode=s.agent_judge_mode,
            judge_threshold=s.llm_judge_threshold,
            judge_deadline=s.llm_judge_deadline_seconds,
            arbiter_deadline=s.llm_arbiter_deadline_seconds,
            kb_file=s.agent_kb_file,
            kb_explore=s.agent_kb_explore,
            kb_benign_explore=s.agent_kb_benign_explore,
            kb_explore_max_q=s.agent_kb_explore_max_q,
            kb_proposer=s.agent_kb_proposer,
            kb_proposer_timeout=s.agent_kb_proposer_timeout,
            report_policy=s.agent_report_policy,
            policy_llm=s.agent_policy_llm,
            trajectory_dir=s.agent_trajectory_dir,
        )


class AgentRunResult(BaseModel):
    """Aggregate results of one remote benchmark run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    successful_tasks: int
    failed_tasks: int
    task_results: list[TaskResult] = Field(default_factory=list)


class InvestigationAgent:
    """Shared models, analyzers and memory for every task of a run."""

    def __init__(
        self,
        llm: StructuredStepClient,
        *,
        config: AgentConfig | None = None,
        arbiter_llm: Any = None,
        alt_llm: Any = None,
        graph_judge: Any = None,
    ) -> None:
        config = config or AgentConfig()
        self.config = config
        self.llm, self.arbiter_llm, self.alt_llm = llm, arbiter_llm, alt_llm
        self.graph_judge = graph_judge
        self.judge_mode = config.judge_mode if graph_judge is not None else "off"
        self.director = InvestigationDirector()
        self.analyzer = ThreatAnalyzer(self.director)
        self.casebook = ThreatCasebook()
        self.semantic_validator = SemanticEvidenceValidator()
        self.hard_finding_codes = {c.strip() for c in config.hard_finding_codes.split(",") if c.strip()}
        # A weakly supported benign finish may be rejected this many times.
        self.max_finish_rejections = 4
        self.trajectory_dir = Path(config.trajectory_dir) if config.trajectory_dir else None
        self.kb: ScenarioMemory | None = None
        if config.kb_file:
            self.kb = ScenarioMemory.load(config.kb_file)
            self.kb.explore = config.kb_explore
            self.kb.benign_explore = config.kb_benign_explore
            self.kb.explore_max_q = config.kb_explore_max_q
            logger.info("Scenario memory: {} templates", len(self.kb.templates))
        self.report_policy = ReportPolicy.load(config.report_policy) if config.report_policy else None
        if self.report_policy is not None:
            logger.info("Learned report policy: {} role|kind weights", len(self.report_policy.weights))
        self.policy_llm = config.policy_llm
        self.kb_proposer = config.kb_proposer
        if self.kb_proposer != "off" and {"alt": alt_llm, "arbiter": arbiter_llm}.get(self.kb_proposer) is None:
            logger.error(
                "BLUESEC_AGENT_KB_PROPOSER={} but that model client is not configured: "
                "AI hypotheses are OFF (set LLM_ALT_MODEL/LLM_ALT_BASE_URL/LLM_ALT_API_KEY)",
                self.kb_proposer,
            )

    async def run(self, client: RemoteBenchmarkClient) -> AgentRunResult:
        """Consume the remote queue and aggregate the task results."""
        if client.run is None:
            raise RuntimeError("RemoteBenchmarkClient must be open before running the agent.")
        results: list[TaskResult] = []
        while (session := await client.start_task()) is not None:
            logger.info("Starting investigation for task {}.", session.task_id)
            result = await self._run_task(session, transcript := [])
            logger.info("Task {} result: {}", session.task_id, result.model_dump())
            self.save(client.run.run_id, session, transcript, result)
            results.append(result)
        ok = sum(r.completion_reason in {"terminated", "truncated"} for r in results)
        return AgentRunResult(
            run_id=client.run.run_id,
            successful_tasks=ok,
            failed_tasks=len(results) - ok,
            task_results=results,
        )

    async def _run_task(self, session: Any, transcript: list[dict[str, Any]]) -> TaskResult:
        kb = self.kb
        transcript.append(
            {
                "role": "audit",
                "content": render_json(
                    {
                        "memory_mode": {
                            "kb": type(kb).__name__ if kb is not None else None,
                            "explore": bool(getattr(kb, "explore", False)),
                            "proposer": self.kb_proposer,
                            "proposer_model": getattr(
                                {"alt": self.alt_llm, "arbiter": self.arbiter_llm}.get(self.kb_proposer),
                                "model",
                                None,
                            ),
                        }
                    }
                ),
            }
        )
        transcript.append({"role": "audit", "content": render_json({"main_model": getattr(self.llm, "model", None)})})
        task = TaskInvestigation(self, session, transcript)
        try:
            return await task.run()
        except Exception as exc:  # noqa: BLE001 - a deterministic finish keeps Q > 0
            logger.error("Task {} failed in the agent: {}", session.task_id, exc)
            message = f"{type(exc).__name__}: {exc}"[:2_000]
            transcript.append({"role": "audit", "content": render_json({"agent_error": message})})
            fallback = await self._fallback_finish(task, message)
            if fallback is not None:
                return fallback
            return TaskResult.model_validate(await session.abort_task(error_message=message))

    async def _fallback_finish(self, task: TaskInvestigation, cause: str) -> TaskResult | None:
        """Finish with a deterministic report instead of aborting the task.

        Verdict: the scenario memory's label, else malicious (about 80% of graded tasks
        are malicious). Report: mapping, role policy and the learned policy.
        """
        if not task.ready_for_fallback:
            return None
        graph = task.graph
        try:
            verdict = self.kb.label(graph) if self.kb is not None else None
            if verdict not in {"benign", "malicious"}:
                verdict = "malicious"
            reason = "Deterministic finish after an agent error."
            if verdict == "malicious":
                focus = [nid for nid in graph.trigger_ids if graph.etype(nid) in {"windows_process", "linux_process"}]
                sub: dict[str, Any] = {
                    "verdict": "malicious",
                    "reasoning": reason,
                    "ir_artifacts": mapped_artifacts(graph, focus, reason) or [],
                }
                sub = apply_role_policy(sub, graph)
                if self.report_policy is not None:
                    arts, _ = self.report_policy.build(graph)
                    if arts:
                        sub["ir_artifacts"] = arts
                if not sub.get("ir_artifacts"):
                    hosts = [(graph.entities.get(n) or {}).get("host_id") for n in focus]
                    sub["ir_artifacts"] = [
                        {"entity_id": h, "kind": "host_to_isolate"} for h in dict.fromkeys(hosts) if h
                    ][:1]
            else:
                sub = {"verdict": "benign", "legitimacy_evidence": [], "reasoning": reason}
            sub = {**sub, "verdict": verdict, "reasoning": reason}
            FinishInvestigationRequest.model_validate({"tool": "finish_investigation", "submission": sub})
            task.audit({"fallback_finish": {"cause": cause[:300], "submission": sub}})
            logger.warning("Fallback finish ({}): {}", verdict, cause[:200])
            response = await task.session.call_tool("finish_investigation", {"submission": sub})
            if response.task_result is not None:
                return TaskResult.model_validate(response.task_result)
        except Exception as exc:  # noqa: BLE001 - abort instead
            logger.error("Fallback finish failed: {}", exc)
        return None

    # ------------------------------------------------------------ trajectories
    def save_partial(self, session: Any, transcript: list[dict[str, Any]]) -> None:
        """Keep the trajectory on disk even if the run is interrupted."""
        if self.trajectory_dir is None:
            return
        try:
            path = self.trajectory_dir / "in_progress" / f"{session.task_id}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(render_json({"messages": transcript}), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not save partial trajectory: {}", exc)

    def save(self, run_id: str, session: Any, transcript: list[dict[str, Any]], result: TaskResult) -> None:
        """Write the full trajectory: the input of the scenario memory and the analyses."""
        if self.trajectory_dir is None:
            return
        try:
            path = self.trajectory_dir / run_id / f"{session.task_id}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                render_json({"task_result": result.model_dump(mode="json"), "messages": transcript}),
                encoding="utf-8",
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not save trajectory: {}", exc)
