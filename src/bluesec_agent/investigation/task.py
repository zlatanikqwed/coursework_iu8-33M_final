"""One task from alert to ``finish_investigation``.

1. Setup: decode the alert, build the observed graph, apply scenario-memory limits.
2. Harvest: deterministic evidence collection (and a census for known-malicious
   scenarios).
3. Step loop: the case state either plans a grounded lookup or asks the model to
   decide; a proposed finish goes through reviews and checks (``reviews.py``).
4. Finish: final verdict and report assembly (``finish.py``), then the arena call.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from loguru import logger

from bluesec1_client import TaskResult
from bluesec_agent.collection.census import census
from bluesec_agent.collection.harvester import EvidenceHarvester
from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.investigation.finish import FinishSteps
from bluesec_agent.investigation.memory import HUB_TYPES, LOOKUP_ID_ARGS, InvestigationMemory
from bluesec_agent.investigation.prompts import GPT_OSS_GUIDANCE, HARVEST_DONE, SYSTEM_PROMPT
from bluesec_agent.investigation.reviews import ReviewSteps
from bluesec_agent.investigation.submission_checks import (
    local_check,
    reconcile_final,
    recover_duplicate,
    route_lookup,
)
from bluesec_agent.models import NextStep, SearchRequest
from bluesec_agent.payloads import (
    compact,
    decode_encoded_commands,
    parse_json_strings,
    public_evidence,
    render_json,
    shrink,
)
from bluesec_agent.threat.case_state import CaseState
from bluesec_agent.threat.corroboration import corroborated_submission
from bluesec_agent.verdict.attack_signals import detect_attack_signals, signal_context

if TYPE_CHECKING:
    from bluesec_agent.agent import InvestigationAgent

# Tools whose arguments the model sees (the runtime catalog repeats a 45 KB schema).
TOOL_ARGUMENTS = {
    "get_entity": ["entity_id", "reasoning"],
    "get_relation": ["relation_id", "reasoning"],
    "get_ad_object_info": ["ad_object_id", "reasoning"],
    "search": ["query", "reasoning", "page_id?", "scope?", "time_window?", "sort_order?"],
    "finish_investigation": ["submission"],
}


class TaskInvestigation(ReviewSteps, FinishSteps):
    """State and steps of one leased task."""

    def __init__(self, agent: InvestigationAgent, session: Any, transcript: list[dict[str, Any]]):
        cfg = agent.config
        self.agent, self.cfg, self.session, self.transcript = agent, cfg, session, transcript
        self.llm, self.director, self.analyzer = agent.llm, agent.director, agent.analyzer
        self.memory = InvestigationMemory()
        self.graph = ObservedGraph()
        # Per-task limits: the scenario memory may tighten them.
        self.max_steps = cfg.max_steps
        self.harvest_budget = cfg.harvest_budget
        self.census_budget = 0
        self.messages: list[dict[str, Any]] = []
        self.available_tools: set[str] = set()
        self.harvested = False
        self.memory_benign_evidence: list[dict[str, Any]] | None = None
        # Detector findings raised against any benign proposal in this task.
        self.seen_benign_issues: list[Any] = []
        self.case = CaseState(self.analyzer)
        # loop state
        self.finish_rejections = 0
        self.duplicate_streak = 0
        self.stale_steps = 0
        self.low_information_steps = 0
        self.last_notes = "(no notes yet)"
        self.reviewed_finish = False
        self.fact_challenged = False
        self.semantic_challenge_revision: str | None = None
        self.behavior_challenge_revision: str | None = None
        self.recent_rejection = ""
        # The fallback finish needs a decoded alert graph.
        self.ready_for_fallback = False

    def audit(self, record: dict[str, Any]) -> None:
        self.transcript.append({"role": "audit", "content": render_json(record)})

    # ------------------------------------------------------------------ setup
    async def run(self) -> TaskResult:
        observation = self.session.task.observation
        tool_specs = tool_specs_from(observation)
        self.available_tools = {s["name"] for s in tool_specs if isinstance(s.get("name"), str)}
        if "finish_investigation" not in self.available_tools:
            raise ValueError("The runtime did not advertise finish_investigation.")
        self.ready_for_fallback = True
        public_observation = public_evidence(
            compact(
                decode_encoded_commands(
                    parse_json_strings({k: v for k, v in observation.items() if k != "available_tools"})
                )
            )
        )
        # The graph gets the same decoded evidence as the investigator.
        self.graph.absorb_alert(public_observation)
        self._apply_memory_limits()
        self._absorb_alert(public_observation)
        self.messages = [
            {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + GPT_OSS_GUIDANCE},
            {
                "role": "user",
                "content": render_json(
                    {
                        "instruction": "Investigate this alert and submit the correct response.",
                        "initial_observation": public_observation,
                        "available_tools": concise_tool_catalog(tool_specs),
                        "step_budget": self.max_steps,
                    }
                ),
            },
        ]
        self.transcript.extend(self.messages)
        terminal = await self._harvest(observation)
        if terminal is not None:
            return terminal
        return await self._step_loop()

    def _apply_memory_limits(self) -> None:
        kb = self.agent.kb
        if kb is None:
            return
        # Templates whose optimum is below our usual call count get a tighter
        # budget: total calls incl. finish (E = 1 while n - 1 <= optimum).
        cap = kb.call_cap(self.graph)
        if cap:
            self.harvest_budget = max(3, min(self.harvest_budget, cap - 1))
            self.max_steps = max(self.harvest_budget + 1, min(self.max_steps, cap))
            self.audit({"call_cap": cap})
        deep = (kb.entry(self.graph) or {}).get("census")
        if deep:
            self.census_budget = int(deep)
            self.audit({"census_budget": int(deep)})

    def _absorb_alert(self, public_observation: dict[str, Any]) -> None:
        memory = self.memory
        memory.absorb(public_observation)
        memory.trigger_ids = set(memory.known_ids)
        alert = public_observation.get("alert_text", {})
        if isinstance(alert, dict):
            memory.alert_description = str(alert.get("alert_description", ""))[:500]
            # Hosts and identities are hubs: as graph centres they promote background activity.
            anchors = [
                e for e in alert.get("trigger_entities", []) if isinstance(e, dict) and isinstance(e.get("id"), str)
            ]
            specific = {e["id"] for e in anchors if e.get("type") not in HUB_TYPES}
            memory.focus_ids = specific or {e["id"] for e in anchors}
            # Trigger relations already have their full type and endpoints in the alert.
            memory.fetched_ids.update(
                e["id"]
                for e in alert.get("trigger_relations", [])
                if isinstance(e, dict) and isinstance(e.get("id"), str)
            )

    # ---------------------------------------------------------------- harvest
    def _on_harvest_evidence(self, tool: str, args: dict[str, Any], response: Any) -> None:
        memory = self.memory
        self._harvest_calls += 1
        feedback = tool_feedback(response)
        public_result = public_evidence(decode_encoded_commands(feedback.get("result")))
        self.graph.absorb(public_result)
        memory.absorb(public_result)
        if tool == "search":
            # search exposes full properties: its hits need not be re-opened.
            memory.fetched_ids.update(self.graph.entities)
            memory.fetched_ids.update(self.graph.relations)
        target = args.get(LOOKUP_ID_ARGS.get(tool, ""))
        if isinstance(target, str):
            memory.fetched_ids.add(target)
        if tool == "get_relation" and isinstance(target, str):
            memory.opened_rel_types[memory.relation_types.get(target, "")] += 1
        memory.calls_made.append(call_label(tool, args))
        memory.cache[InvestigationMemory.cache_key(tool, args)] = {**feedback, "result": public_result}
        # Offline diagnostics only: the reward goes to the trajectory, never to decisions.
        category = harvest_category(tool, args)
        self.audit(
            {
                "phase": "evidence_harvest",
                "tool": tool,
                "harvest_call_index": self._harvest_calls,
                "harvest_category": category,
                "arguments": args,
                "result": public_result,
                "runtime_reward": response.reward,
            }
        )
        self.agent.save_partial(self.session, self.transcript)

    async def _harvest(self, observation: dict[str, Any]) -> TaskResult | None:
        if "search" not in self.available_tools or self.max_steps < 3:
            return None
        self._harvest_calls = 0
        result = await EvidenceHarvester(budget=self.harvest_budget).collect(
            self.session, observation, self.available_tools, self._on_harvest_evidence
        )
        if result.terminal is not None:
            return TaskResult.model_validate(result.terminal)
        if self.census_budget > 0:
            # Leave room for the decision pipeline: a memory-fixed verdict needs only the finish.
            kb = self.agent.kb
            kb_fixed = kb is not None and kb.label(self.graph) is not None
            room = self.max_steps - len(self.memory.calls_made) - (2 if kb_fixed else 8)
            calls, terminal = await census(
                self.session,
                self.graph,
                max(0, min(self.census_budget, room)),
                self.available_tools,
                self._on_harvest_evidence,
            )
            logger.info("Census: {} calls", calls)
            if terminal is not None:
                return TaskResult.model_validate(terminal)
        self.harvested = result.completed and result.calls > 0
        if self.harvested:
            self.messages.append({"role": "user", "content": HARVEST_DONE.format(calls=result.calls) + result.digest})
            self.transcript.append(self.messages[-1])
            logger.info(
                "Harvest complete: {} calls, {} entities, {} relations",
                result.calls,
                result.discovered_entities,
                result.discovered_relations,
            )
        return None

    # -------------------------------------------------------------- step loop
    async def _step_loop(self) -> TaskResult:
        memory = self.memory
        known_before = len(memory.known_ids)
        for step_index in range(len(memory.calls_made) + 1, self.max_steps + 1):
            ready, _ = self.director.readiness(memory, steps_used=len(memory.calls_made))
            force_finish = (
                self.harvested
                or (ready and step_index >= 16)
                or (
                    self.duplicate_streak >= 3
                    or self.stale_steps >= self.cfg.max_stale_steps
                    or self.low_information_steps >= 4
                    or step_index >= max(2, int(0.88 * self.max_steps))
                )
            )
            request = self._request_messages(remaining_steps=self.max_steps - step_index + 1)
            if step_index in {12, 17, 21} and not force_finish and len(memory.graph_edges) >= 3:
                request.append(
                    {
                        "role": "user",
                        "content": self.director.decision_checkpoint(
                            memory, steps_used=step_index - 1, remaining_steps=self.max_steps - step_index + 1
                        ),
                    }
                )
            step = await self._next_step(request, step_index, force_finish)
            if step.function.tool == "finish_investigation":
                step = await self._review_proposed_finish(step, step_index)
            tool_name = step.function.tool
            arguments = step.function.model_dump(mode="json", by_alias=True, exclude={"tool"}, exclude_none=True)
            tool_name, arguments, route_note = self._check_call(tool_name, arguments)
            notes = step.current_state.strip()
            notes_changed = bool(notes) and notes != "(no notes)" and notes != self.last_notes
            if notes_changed:
                self.last_notes = notes
            self.stale_steps = 0 if notes_changed or len(memory.known_ids) > known_before else self.stale_steps + 1
            known_before = len(memory.known_ids)
            tool_call_id = f"step_{step_index}"
            assistant = {
                "role": "assistant",
                "content": f"{self.last_notes}\nNext: {step.plan_remaining_steps_brief[0]}",
                "tool_calls": [
                    {
                        "type": "function",
                        "id": tool_call_id,
                        "function": {"name": tool_name, "arguments": render_json(arguments)},
                    }
                ],
            }
            self.messages.append(assistant)
            self.transcript.append(assistant)
            feedback = await self._execute(tool_name, arguments, step_index)
            if isinstance(feedback, TaskResult):
                return feedback
            self._append_feedback(feedback, route_note, step_index, tool_call_id)
        raise RuntimeError(f"Agent hit the {self.max_steps}-step limit without finish_investigation.")

    async def _next_step(self, request: list[dict[str, Any]], step_index: int, force_finish: bool) -> NextStep:
        """A grounded lookup planned by the case state, else a decision of the model."""
        memory, case = self.memory, self.case
        case.update(memory)
        if not case.review_current(memory):
            self.reviewed_finish = False
        if not case.challenge_current(memory):
            self.fact_challenged = False
        planned = case.select_acquisition(
            memory,
            self.available_tools,
            step_index=step_index,
            max_steps=self.max_steps,
            force_finish=force_finish,
        )
        if planned is not None:
            self.audit(
                {
                    "acquisition_plan": {
                        "risk_tier": case.risk_profile(memory).tier,
                        "consequence_first": planned.phase == "consequence-first",
                        "semantic_pivot": planned.phase == "semantic-attribution",
                        "minimum_acquisitions": case.minimum_acquisitions,
                        "observed_findings": [f.name for f in self.analyzer.findings(memory)[:5]],
                    }
                }
            )
            lead = planned.lead
            step = NextStep.model_validate(
                {
                    "current_state": ("V19 forensic acquisition: " + planned.question)[:1100],
                    "plan_remaining_steps_brief": [
                        "Inspect the grounded evidence, then evaluate H_attack versus H_normal."
                    ],
                    "task_completed": False,
                    "function": {"tool": lead.tool, **lead.arguments},
                }
            )
            self.audit(
                {
                    "case_phase": case.stage,
                    "revision": case.revision(memory),
                    "acquisition": planned.question,
                    "phase": planned.phase,
                    "next_tool": lead.tool,
                    "next_arguments": lead.arguments,
                }
            )
            logger.info("Grounded acquisition: {} -> {}", lead.reason, lead.tool)
            return step
        step = await self._decide(request)
        # An unresolved effect may be readable by one targeted search before finishing.
        if (
            step.function.tool == "finish_investigation"
            and step_index <= self.max_steps - 6
            and "search" in self.available_tools
        ):
            lead = self.director.targeted_content_search(memory)
            if lead is not None:
                query, rationale = lead
                memory.targeted_content_searches += 1
                step.function = SearchRequest(tool="search", query=query, reasoning=rationale)
                step.task_completed = False
                logger.info("Investigating unresolved effect via targeted search: {}", query)
        return step

    def _check_call(self, tool_name: str, arguments: dict[str, Any]) -> tuple[str, dict[str, Any], str | None]:
        """Route lookups to the right tool, vet a finish, and avoid repeated calls."""
        memory, tools = self.memory, self.available_tools
        tool_name, arguments, route_note = route_lookup(tool_name, arguments, memory, tools)
        if tool_name == "finish_investigation":
            sub, removed = self.analyzer.sanitize(arguments.get("submission", {}), memory)
            arguments = {"submission": sub}
            if removed:
                logger.warning("Removed {} unsupported final evidence references.", removed)
                self.audit({"evidence_sanitized": removed})
            arguments, assessment = reconcile_final(arguments, memory, external_graph=self.graph)
            if assessment:
                logger.warning("Incident guard: {}", assessment)
            vetted, removed = self.analyzer.sanitize(arguments.get("submission", {}), memory)
            if removed:
                arguments = {"submission": vetted}
                logger.warning("Post-guard validation removed {} unsupported references.", removed)
            replacement = corroborated_submission(memory, self.analyzer, arguments.get("submission", {}))
            if replacement is not None:
                vetted, removed = self.analyzer.sanitize(replacement, memory)
                if vetted.get("ir_artifacts"):
                    arguments = {"submission": vetted}
                    self.audit(
                        {
                            "corroborated_execution": vetted.get("reasoning", ""),
                            "artifact_count": len(vetted["ir_artifacts"]),
                            "invalid_references": removed,
                        }
                    )
                    logger.warning("Corroborated executed memory payload; rejecting unsupported benign narrative")
        if route_note:
            logger.info(route_note)
        tool_name, arguments, effect_note = self._prefer_effect_endpoint(tool_name, arguments)
        if effect_note:
            route_note = f"{route_note or ''} {effect_note}".strip()
            logger.info(effect_note)
        tool_name, arguments, recovery_note = recover_duplicate(tool_name, arguments, memory, tools)
        if recovery_note:
            route_note = f"{route_note or ''} {recovery_note}".strip()
            logger.info(recovery_note)
        return tool_name, arguments, route_note

    def _prefer_effect_endpoint(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> tuple[str, dict[str, Any], str | None]:
        """Redirect low-information relation enumeration toward a REAL effect.

        Only after four relations of the same owner were opened and a stronger
        observed action supplies a specific unexplored participant.
        """
        memory, director = self.memory, self.director
        if tool_name != "get_relation":
            return tool_name, arguments, None
        rid = arguments.get("relation_id")
        owner = memory.relation_owner.get(rid)
        if owner is None or director.consequence_weight(memory.relation_types.get(rid, "")) >= 5:
            return tool_name, arguments, None
        opened = sum(
            1
            for candidate, own in memory.relation_owner.items()
            if own[0] == owner[0] and candidate in memory.fetched_ids
        )
        if opened < 4:
            return tool_name, arguments, None
        for candidate in director.rank_frontier(memory):
            if candidate.identifier == owner[0]:
                continue  # re-opening the already sampled owner adds little
            if candidate.tool not in {"get_entity", "get_ad_object_info"}:
                continue
            if candidate.tool not in self.available_tools:
                continue
            related = [kind for kind, src, dst in memory.graph_edges.values() if candidate.identifier in {src, dst}]
            is_directory = candidate.tool == "get_ad_object_info"
            if not is_directory and not any(director.consequence_weight(k) >= 5 for k in related):
                continue
            arg_name = "ad_object_id" if is_directory else "entity_id"
            return (
                candidate.tool,
                {arg_name: candidate.identifier, "reasoning": candidate.question},
                ("Prioritized an unexamined endpoint of a confirmed consequence over further relation enumeration."),
            )
        return tool_name, arguments, None

    # -------------------------------------------------------------- execution
    async def _execute(self, tool_name: str, arguments: dict[str, Any], step_index: int) -> dict[str, Any] | TaskResult:
        """Run (or locally answer) one call; a terminal arena response ends the task."""
        memory = self.memory
        feedback = local_check(
            tool_name,
            arguments,
            self.available_tools,
            memory,
            finish_guarded=self.finish_rejections < self.agent.max_finish_rejections,
            max_same_relation=self.cfg.max_same_relation,
            min_entities_before_benign=self.cfg.min_entities_before_benign,
            director=self.director,
        )
        if feedback is not None:
            if tool_name == "finish_investigation":
                self.finish_rejections += 1
                if "strong observed attack indicators" in str(feedback.get("message", "")):
                    self.recent_rejection = str(feedback.get("message", ""))
                    self.audit(
                        {
                            "finish_rejected": self.recent_rejection[:950],
                            "rejection_count": self.finish_rejections,
                        }
                    )
            return feedback
        key = InvestigationMemory.cache_key(tool_name, arguments)
        if key in memory.cache:
            self.duplicate_streak += 1
            feedback = dict(memory.cache[key])
            feedback["note"] = (
                f"DUPLICATE #{self.duplicate_streak}: you already made this exact call, "
                "the result is repeated above. Do NOT call it again. Open an id "
                "from 'Not yet explored ids' or call finish_investigation."
            )
            if self.duplicate_streak >= 3:
                feedback["note"] += (
                    " You are looping. Call finish_investigation NOW with the evidence you already have."
                )
            logger.info("Served duplicate {} from cache.", tool_name)
            return feedback
        if tool_name == "finish_investigation":
            arguments = await self.prepare_finish(arguments, step_index)
            if isinstance(arguments, TaskResult):
                return arguments
        response = await self.session.call_tool(tool_name, arguments)
        # Offline diagnostics: the runtime's per-call signal and, after the last call,
        # the full terminal response. Decisions never depend on them.
        self.audit(
            {
                "runtime_reward": response.reward,
                "runtime_info_keys": sorted((response.info or {}).keys()),
                **(
                    {
                        "finish_observation": response.observation,
                        "finish_info": response.info,
                        "finish_task_result": response.task_result.model_dump()
                        if response.task_result is not None
                        else None,
                    }
                    if tool_name == "finish_investigation"
                    else {}
                ),
            }
        )
        if response.task_result is not None:
            self.transcript.append({"role": "tool", "content": "terminal"})
            return TaskResult.model_validate(response.task_result)
        self.duplicate_streak = 0
        feedback = tool_feedback(response)
        self.graph.absorb(feedback.get("result"))
        before = (len(memory.observed_nodes), len(memory.graph_edges))
        memory.absorb(feedback.get("result"))
        after = (len(memory.observed_nodes), len(memory.graph_edges))
        self.low_information_steps = self.low_information_steps + 1 if after == before else 0
        feedback = shrink(feedback)
        memory.cache[key] = feedback
        target = arguments.get(LOOKUP_ID_ARGS.get(tool_name, ""))
        if isinstance(target, str):
            memory.fetched_ids.add(target)
        if tool_name == "get_relation":
            memory.opened_rel_types[memory.relation_types.get(target, "")] += 1
        memory.calls_made.append(call_label(tool_name, arguments))
        logger.info("Tool {} returned {}.", tool_name, feedback.get("status"))
        return feedback

    def _append_feedback(
        self, feedback: dict[str, Any], route_note: str | None, step_index: int, tool_call_id: str
    ) -> None:
        memory = self.memory
        feedback = dict(feedback)
        if route_note:
            feedback["note"] = f"{route_note} {feedback.get('note', '')}".strip()
        feedback["budget"] = f"{step_index}/{self.max_steps} steps used"
        if self.low_information_steps >= 2:
            feedback["information_gain_warning"] = (
                "Repeated observations added no new graph objects or relations. "
                "Change the causal question or finish; do not enumerate a hub."
            )
        explored = len(memory.fetched_ids - memory.trigger_ids)
        if step_index >= 0.75 * self.max_steps:
            feedback["warning"] = "Budget almost spent: finish NOW with what you have."
        elif explored >= self.cfg.enough_to_decide:
            feedback["warning"] = (
                f"You have opened {explored} graph objects around the trigger — that is "
                "enough to decide. Review your playbook checklist and call "
                "finish_investigation unless a specific lead is still open."
            )
        elif self.stale_steps >= self.cfg.max_stale_steps // 2:
            feedback["warning"] = (
                f"Your notes have not changed for {self.stale_steps} steps: these calls add "
                "nothing. Change direction or finish."
            )
        tool_message = {"role": "tool", "content": render_json(feedback), "tool_call_id": tool_call_id}
        self.messages.append(tool_message)
        self.transcript.append(tool_message)
        self._elide()
        self.agent.save_partial(self.session, self.transcript)

    # ---------------------------------------------------------------- context
    def _request_messages(self, *, remaining_steps: int) -> list[dict[str, Any]]:
        """Verified behavioural evidence and adaptive questions, not a UUID inventory."""
        memory = self.memory
        signals = signal_context(detect_attack_signals(memory.observed_nodes, memory.graph_edges, memory.trigger_ids))
        context = [self.director.situation(memory, remaining_steps=remaining_steps)]
        if signals:
            context.append("Observed candidate signals (verify intent/causality):\n" + signals)
        context.append(self.analyzer.dossier(memory, limit=7))
        if memory.graph_edges and len(memory.calls_made) < 10:
            context.append("Confirmed graph relations:\n" + memory.evidence_text(limit=17))
        if memory.calls_made:
            context.append("Recent executed calls (do not repeat):\n" + "\n".join(memory.calls_made[-12:]))
        # A compact case file beats the investigator's own earlier assertions: keep the
        # alert, the last few assistant/tool pairs and a freshly rebuilt evidence ledger.
        selected = self.messages
        keep = self.cfg.keep_recent_results
        if len(memory.calls_made) >= 10:
            if len(self.messages) > 2 + 2 * keep:
                selected = self.messages[:2] + self.messages[-2 * keep :]
            context.append(
                "Verified compact case file: keep ACTUAL scripts, task "
                "payloads and AD account scope, not just process names. "
                "Unlinked search hits are not causal proof:\n" + self.director.review_dossier(memory, ledger_limit=11)
            )
        return [*selected, {"role": "user", "content": "\n\n".join(context)}]

    def _elide(self) -> None:
        """Replace the oldest tool results with stubs when the context grows too large."""
        messages = self.messages
        total = sum(len(str(m.get("content", ""))) for m in messages[2:])
        tool_positions = [i for i, m in enumerate(messages) if m["role"] == "tool"]
        for i in tool_positions[: -self.cfg.keep_recent_results or None]:
            if total <= self.cfg.context_chars:
                break
            old = str(messages[i]["content"])
            if old.startswith('{"elided"'):
                continue
            stub = '{"elided": true, "note": "Old result removed; rely on your notes."}'
            messages[i] = {**messages[i], "content": stub}
            total -= len(old) - len(stub)


# ------------------------------------------------------------------- helpers
def tool_specs_from(observation: dict[str, Any]) -> list[dict[str, Any]]:
    """Decode the runtime tool catalog from the current observation."""
    raw = observation.get("available_tools")
    if not isinstance(raw, str):
        raise ValueError("Observation has no JSON-encoded available_tools field.")
    try:
        specs = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("available_tools is not valid JSON.") from exc
    if not isinstance(specs, list) or not all(isinstance(s, dict) for s in specs):
        raise ValueError("available_tools must encode a list of tool specifications.")
    return [dict(s) for s in specs]


def concise_tool_catalog(tool_specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Only the actionable tool contracts, not the duplicated JSON schema."""
    out = []
    for spec in tool_specs:
        name = spec.get("name")
        if not isinstance(name, str):
            continue
        fields = TOOL_ARGUMENTS.get(name)
        if fields is None:
            fields = list(((spec.get("parameters") or {}).get("properties") or {}).keys())
        out.append({"name": name, "arguments": fields})
    return out


def tool_feedback(response: Any) -> dict[str, Any]:
    """The result of one call for the model.

    The runtime returns the whole observation and puts this call's result into
    ``last_tool_result`` as a JSON string.
    """
    raw = response.info.get("tool_result")
    if raw is None:
        observation = response.observation or {}
        raw = observation.get("last_tool_result", observation)
        if isinstance(raw, dict):
            raw = {k: v for k, v in raw.items() if k not in {"alert_text", "available_tools"}}
    raw = decode_encoded_commands(parse_json_strings(raw))
    return compact(
        {
            "tool_name": response.tool_name,
            "status": response.info.get("tool_status", "unknown"),
            "result": raw,
            "error": response.info.get("error"),
            "terminated": response.terminated,
            "truncated": response.truncated,
        }
    )


def call_label(tool_name: str, arguments: dict[str, Any]) -> str:
    args = {k: v for k, v in arguments.items() if k != "reasoning"}
    return f"{tool_name}({json.dumps(args, ensure_ascii=False, default=str)[:160]})"


def harvest_category(tool: str, args: dict[str, Any]) -> str:
    """Offline label of a harvest call, from its scope and reasoning prefix."""
    scope = (args.get("scope") or {}).get("type") if tool == "search" else None
    reason = str(args.get("reasoning") or "").casefold()
    if reason.startswith("census"):
        return "census"
    if reason.startswith("child:"):
        return "child_process"
    if reason.startswith("effect:"):
        return "effect_" + reason.split(":", 2)[1]
    if tool == "search" and not scope and "id" in reason:
        return "id"
    if scope in {"windows_process", "logged_on_to"}:
        return "session"
    if scope == "windows_user":
        return "identity"
    if scope in {"windows_file", "linux_file"} or "file" in reason or "payload" in reason:
        return "files"
    if scope == "host":
        return "peers"
    if scope == "network_connection" or "connection" in reason:
        return "connections"
    if scope == "windows_service":
        return "service"
    if tool == "search" and not scope:
        return "id"
    return "endpoint" if tool == "get_entity" else "other"
