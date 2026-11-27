"""Model decisions and the independent reviews of a proposed finish.

Separation of duties: the investigator proposes a conclusion; a blind auditor
(without the proposal) decides again; disagreements go to the arbiter. Then
three deterministic detectors challenge what the proposal leaves unexplained:
unmet technique findings, unsupported semantic claims and unaccounted security
actions. A challenger's answer replaces the proposal only when it is grounded.
"""

from __future__ import annotations

import asyncio
from typing import Any

from loguru import logger

from bluesec_agent.investigation.prompts import (
    BEHAVIOR_EXAMINER_SYSTEM,
    BEHAVIOR_EXAMINER_TAIL,
    FACT_CHALLENGE_SYSTEM,
    FACT_CHALLENGE_TAIL,
    FRESH_ADJUDICATOR,
    RECOVERY_SYSTEM,
    RECOVERY_USER,
    REJECTED_FINISH_FEEDBACK,
    SEMANTIC_VALIDATOR_SYSTEM,
)
from bluesec_agent.llm.structured_client import NextStepRequestError
from bluesec_agent.models import FinishInvestigationRequest, NextStep
from bluesec_agent.payloads import render_json


def submission_of(step: NextStep) -> dict[str, Any]:
    return step.function.model_dump(mode="json", by_alias=True, exclude={"tool"}, exclude_none=True).get(
        "submission", {}
    )


class ReviewSteps:
    """Mixed into ``TaskInvestigation``; uses its memory, analyzer, director and transcript."""

    # ---------------------------------------------------------------- decide
    async def _decide(self, request: list[dict[str, Any]]) -> NextStep:
        """Ask the model for a finish_investigation on the collected evidence."""
        memory, case = self.memory, self.case
        case.move("DECIDE")
        decision_request = [
            *request,
            {
                "role": "user",
                "content": case.decision_instructions(memory) + "\n" + self.analyzer.dossier(memory, limit=12),
            },
        ]
        if self.recent_rejection:
            feedback_question = REJECTED_FINISH_FEEDBACK.format(rejection=self.recent_rejection[:950])
            if self.finish_rejections >= 2:
                # A repeatedly rejected answer anchors on its earlier benign narrative:
                # a NEW compact case review is safer than replaying that transcript.
                decision_request = [
                    {"role": "system", "content": FRESH_ADJUDICATOR},
                    {
                        "role": "user",
                        "content": (
                            self.director.review_dossier(memory, ledger_limit=13)[:9000]
                            + "\n"
                            + self.analyzer.dossier(memory, limit=9)[:4000]
                            + "\n"
                            + feedback_question
                        ),
                    },
                ]
                self.audit(
                    {
                        "fresh_review_after_rejections": self.finish_rejections,
                        "revision": case.revision(memory),
                    }
                )
            else:
                decision_request.append({"role": "user", "content": feedback_question})
            self.recent_rejection = ""
        try:
            step = await self.llm.next_step(decision_request, finish_only=True)
        except NextStepRequestError as exc:
            step = await self._recover_structured_step(exc)
        case.decision_attempts += 1
        self.audit(
            {
                "case_phase": "DECIDE",
                "revision": case.revision(memory),
                "decision_attempts": case.decision_attempts,
            }
        )
        return step

    async def _recover_structured_step(self, error: NextStepRequestError) -> NextStep:
        """A fresh, bounded final assessment after an unparseable model reply.

        The alert and verified graph remain; the corrupted reply and earlier opinions
        are absent. A failed recovery raises rather than fabricating a result.
        """
        logger.warning("Structured model step failed; retrying with compact verified evidence: {}", error)
        self.audit({"recovery": "structured_output_error", "cause": str(error)[:300]})
        compact_review = self.director.review_dossier(self.memory, ledger_limit=10)
        for max_chars in (8500, 4800):  # the second attempt is even smaller
            messages = [
                {"role": "system", "content": RECOVERY_SYSTEM},
                {"role": "user", "content": RECOVERY_USER.format(review=compact_review[:max_chars])},
            ]
            try:
                result = await self.llm.next_step(messages, finish_only=True)
                if result.function.tool == "finish_investigation":
                    logger.info("Recovered malformed LLM step with compact final review.")
                    return result
            except NextStepRequestError:
                logger.warning("Bounded structured recovery attempt failed (limit {}).", max_chars)
        raise error

    async def _arbitrate(self, messages: list[dict[str, Any]], label: str) -> NextStep:
        """Settle a verdict disagreement with the arbiter model (main model if it fails)."""
        arbiter = self.agent.arbiter_llm
        if arbiter is None:
            return await self.llm.next_step(list(messages), finish_only=True)
        record: dict[str, Any] = {"arbiter_call": label, "arbiter_model": getattr(arbiter, "model", None)}
        try:
            # Hard wall-clock limit: a hung external API must not drop the whole run.
            step = await asyncio.wait_for(
                arbiter.next_step(list(messages), finish_only=True), timeout=self.cfg.arbiter_deadline
            )
            record["source"] = "arbiter"
        except Exception as exc:  # noqa: BLE001 - the main model arbitrates instead
            logger.warning("Arbiter model unavailable ({}); main model arbitrates.", exc or type(exc).__name__)
            record["source"] = "fallback_main"
            record["error"] = str(exc)[:300]
            step = await self.llm.next_step(list(messages), finish_only=True)
        record["verdict"] = getattr(getattr(step.function, "submission", None), "verdict", None)
        logger.info("Arbitration ({}): {} via {}.", label, record.get("verdict"), record["source"])
        self.audit(record)
        return step

    # --------------------------------------------------------------- reviews
    async def _review_proposed_finish(self, step: NextStep, step_index: int) -> NextStep:
        if not self.reviewed_finish and step.function.tool == "finish_investigation":
            step = await self._blind_audit(step, step_index)
        if not self.fact_challenged and step.function.tool == "finish_investigation":
            step = await self._fact_challenge(step)
        if step.function.tool == "finish_investigation":
            step = await self._semantic_challenge(step)
        if step.function.tool == "finish_investigation":
            step = await self._behavior_challenge(step)
        return step

    async def _blind_audit(self, step: NextStep, step_index: int) -> NextStep:
        """A blind reviewer decides again; agreement is merged, disagreement arbitrated."""
        memory, director = self.memory, self.director
        self.reviewed_finish = True
        self.case.mark_reviewed(memory)
        self.audit({"case_phase": "VERIFY", "revision": self.case.revision(memory)})
        proposed = submission_of(step)
        audit_request = director.independent_review_messages(memory, remaining_steps=self.max_steps - step_index)
        audit_request.append({"role": "user", "content": self.analyzer.dossier(memory, limit=9)})
        try:
            # The blind reviewer does not see the proposal, only graph facts.
            revised = await self.llm.next_step(audit_request, finish_only=True)
            review_sub = submission_of(revised)
            logger.info("Blind independent audit: {} vs {}.", proposed.get("verdict"), review_sub.get("verdict"))
            self.audit({"proposed_submission": proposed, "blind_review": review_sub})
            if proposed.get("verdict") != review_sub.get("verdict"):
                return await self._arbitrate_disagreement(step, proposed, review_sub)
            # Agreement is not enough when both cite only trusted parents/accounts while
            # an observed modification stays unexplained: reopen with a fresh challenge.
            gaps = director.benign_evidence_gaps(memory, proposed) if proposed.get("verdict") == "benign" else []
            gaps += director.benign_evidence_gaps(memory, review_sub) if review_sub.get("verdict") == "benign" else []
            gaps = list(dict.fromkeys(gaps))[:4]
            if gaps:
                return await self._challenge_agreed_benign(step, proposed, gaps)
            # An agreeing reviewer corroborates; it must not discard the investigator's citations.
            step.function = FinishInvestigationRequest.model_validate(
                {
                    "tool": "finish_investigation",
                    "submission": self._merge_agreed_evidence(proposed, review_sub),
                }
            )
        except Exception as exc:  # noqa: BLE001 - the proposal stands
            logger.warning("Independent verdict audit unavailable: {}", exc)
        return step

    async def _arbitrate_disagreement(
        self, step: NextStep, proposed: dict[str, Any], review_sub: dict[str, Any]
    ) -> NextStep:
        try:
            arbitration = self.director.arbitration_messages(self.memory, proposed, review_sub)
            revised = await self._arbitrate(arbitration, "disagreement")
            self.audit({"arbitration": revised.function.model_dump(mode="json")})
            logger.info("Independent arbitration resolved disagreement.")
            return revised
        except Exception as exc:  # noqa: BLE001 - neither answer has priority in a tie
            logger.warning("Disagreement arbitration unavailable: {}", exc)
            return step

    async def _challenge_agreed_benign(self, step: NextStep, proposed: dict[str, Any], gaps: list[str]) -> NextStep:
        logger.info("Agreed benign review omitted {} causal considerations; checking.", len(gaps))
        try:
            challenger = await self.llm.next_step(
                self.director.agreed_benign_challenge_messages(self.memory, gaps), finish_only=True
            )
            challenge_sub = submission_of(challenger)
            self.audit({"unexplained_consequences": gaps, "challenge": challenge_sub})
            if challenge_sub.get("verdict") != proposed.get("verdict"):
                arbitration = self.director.arbitration_messages(self.memory, proposed, challenge_sub)
                step = await self._arbitrate(arbitration, "consequence")
                self.audit({"consequence_arbitration": step.function.model_dump(mode="json")})
                logger.info("Consequence-focused arbitration resolved a benign disagreement.")
            else:
                step.function = FinishInvestigationRequest.model_validate(
                    {
                        "tool": "finish_investigation",
                        "submission": self._merge_agreed_evidence(proposed, challenge_sub),
                    }
                )
        except Exception as exc:  # noqa: BLE001 - the proposal stands
            logger.warning("Consequence check unavailable: {}", exc)
        return step

    async def _fact_challenge(self, step: NextStep) -> NextStep:
        """Challenge benign reasoning that leaves observed techniques unaddressed."""
        memory, analyzer = self.memory, self.analyzer
        self.fact_challenged = True
        self.case.mark_challenged(memory)
        proposed = submission_of(step)
        missing = analyzer.unmet(memory, proposed)
        forensic_gaps = analyzer.benign_gaps(memory, proposed)
        if not (missing or forensic_gaps):
            return step
        self.audit({"fact_challenge": [f.text() for f in missing], "benign_gaps": forensic_gaps})
        try:
            challenge = [
                {"role": "system", "content": FACT_CHALLENGE_SYSTEM},
                {
                    "role": "user",
                    "content": (
                        self.director.review_dossier(memory, ledger_limit=12)
                        + "\n"
                        + analyzer.dossier(memory, limit=12)
                        + "\nORIGINAL PROPOSAL (untrusted interpretation):\n"
                        + render_json(proposed)[:2400]
                        + "\nUNRESOLVED CLAIMS:\n"
                        + "\n".join(f.text() for f in missing)
                        + "\n"
                        + "\n".join(forensic_gaps)
                        + FACT_CHALLENGE_TAIL
                    ),
                },
            ]
            reviewed = await self.llm.next_step(challenge, finish_only=True)
            if reviewed.function.tool == "finish_investigation":
                candidate = submission_of(reviewed)
                sanitized, _ = analyzer.sanitize(candidate, memory)
                required = "ir_artifacts" if candidate.get("verdict") == "malicious" else "legitimacy_evidence"
                # An alternative verdict founded on invented evidence is rejected.
                if sanitized.get(required):
                    step = reviewed
                else:
                    logger.warning("Fact challenge supplied no grounded evidence; retaining original proposal.")
            logger.info("Independent fact challenge completed ({} gaps).", len(missing))
        except Exception as exc:  # noqa: BLE001 - the proposal stands
            logger.warning("Independent fact challenge unavailable: {}", exc)
        return step

    async def _semantic_challenge(self, step: NextStep) -> NextStep:
        """One source-grounded critique of claims (approval, absence, outcome) per revision."""
        memory, analyzer, validator = self.memory, self.analyzer, self.agent.semantic_validator
        revision = self.case.revision(memory)
        proposed = submission_of(step)
        issues = validator.issues(memory, proposed)
        if proposed.get("verdict") == "benign":
            self.seen_benign_issues.extend(issues)
        critical = [i for i in issues if i.weight >= 5]
        if not critical or self.semantic_challenge_revision == revision:
            return step
        self.semantic_challenge_revision = revision
        self.audit({"semantic_issues": [x.text() for x in critical[:5]], "evidence_revision": revision})
        try:
            prompt = [
                {"role": "system", "content": SEMANTIC_VALIDATOR_SYSTEM},
                {
                    "role": "user",
                    "content": (
                        self.director.review_dossier(memory, ledger_limit=13)[:8500]
                        + "\nCONFIRMED SOC FINDINGS:\n"
                        + analyzer.dossier(memory, limit=9)[:3800]
                        + "\nUNVERIFIED ORIGINAL CLAIMS:\n"
                        + validator.check_text(memory, proposed)
                        + "\nORIGINAL CONCLUSION (untrusted):\n"
                        + render_json(proposed)[:2100]
                        + "\nGive a grounded revised submission, without made-up IDs."
                    ),
                },
            ]
            revised = await self.llm.next_step(prompt, finish_only=True)
            sanitized, _ = analyzer.sanitize(submission_of(revised), memory)
            required = "ir_artifacts" if sanitized.get("verdict") == "malicious" else "legitimacy_evidence"
            remaining = validator.issues(memory, sanitized)
            # Accept a repaired claim or a grounded alternative, never nonexistent evidence.
            if sanitized.get(required) and len([i for i in remaining if i.weight >= 5]) < len(critical):
                step = revised
                self.audit(
                    {
                        "semantic_revised_verdict": sanitized.get("verdict"),
                        "semantic_remaining_issues": [i.code for i in remaining],
                    }
                )
        except Exception as exc:  # noqa: BLE001 - the proposal stands
            logger.warning("Semantic validation unavailable: {}", exc)
        return step

    async def _behavior_challenge(self, step: NextStep) -> NextStep:
        """Independent behavioural review: every verified security action must be explained."""
        memory, analyzer, casebook = self.memory, self.analyzer, self.agent.casebook
        revision = self.case.revision(memory)
        proposal = submission_of(step)
        missing = casebook.challenge(memory, proposal)
        if proposal.get("verdict") == "benign":
            self.seen_benign_issues.extend(missing)
        if not missing or self.behavior_challenge_revision == revision:
            return step
        self.behavior_challenge_revision = revision
        self.audit(
            {
                "behavior_audit": [i.text() for i in missing[:5]],
                "verified_actions": len(casebook.observed_actions(memory)),
                "behavior_revision": revision,
            }
        )
        try:
            examination = [
                {"role": "system", "content": BEHAVIOR_EXAMINER_SYSTEM},
                {
                    "role": "user",
                    "content": (
                        casebook.dossier(memory, limit=12)[:6800]
                        + "\nVERIFIED INCIDENT HYPOTHESES:\n"
                        + analyzer.dossier(memory, limit=8)[:4300]
                        + "\nUNACCOUNTED ACTIONS:\n"
                        + "\n".join(i.text() for i in missing[:5])
                        + "\nPRIOR CANDIDATE (NOT AUTHORITATIVE):\n"
                        + render_json(proposal)[:1600]
                        + BEHAVIOR_EXAMINER_TAIL
                    ),
                },
            ]
            correction = await self.llm.next_step(examination, finish_only=True)
            fixed, _ = analyzer.sanitize(submission_of(correction), memory)
            still = casebook.challenge(memory, fixed)
            if fixed.get("verdict") == "malicious":
                artifacts = fixed.get("ir_artifacts") or []
                actions = casebook.observed_actions(memory)
                anchors = {a.actor for a in actions} | {a.target for a in actions}
                # A new malicious theory must cite a participant of a verified action.
                grounded = any(isinstance(a, dict) and a.get("entity_id") in anchors for a in artifacts)
                critical_claims = self.agent.semantic_validator.issues(memory, fixed)
                accept = bool(artifacts and grounded and not any(i.weight >= 5 for i in critical_claims))
            else:
                accept = bool(fixed.get("legitimacy_evidence")) and len(still) < len(missing)
            if accept:
                step = correction
                self.audit(
                    {
                        "behavior_revised_verdict": fixed.get("verdict"),
                        "behavior_remaining_gaps": [i.code for i in still],
                    }
                )
        except Exception as exc:  # noqa: BLE001 - the proposal stands
            logger.warning("Behavioral review unavailable: {}", exc)
        return step

    # ----------------------------------------------------------------- merge
    def _merge_agreed_evidence(self, investigator: dict[str, Any], reviewer: dict[str, Any]) -> dict[str, Any]:
        """Keep grounded primary citations when two independent verdicts agree.

        Merges corroborated *observed* references without changing the verdict
        or inventing entities.
        """
        memory = self.memory
        result = dict(investigator)
        verdict = result.get("verdict")
        if verdict not in {"malicious", "benign"} or reviewer.get("verdict") != verdict:
            return result
        field = "ir_artifacts" if verdict == "malicious" else "legitimacy_evidence"
        originals = result.get(field) or []
        additions = reviewer.get(field) or []
        combined: list[dict[str, Any]] = []
        seen: set[str] = set()
        distances = self.director.causal_distance(memory)
        for item in [*originals, *additions]:
            if not isinstance(item, dict):
                continue
            anchor = item.get("anchor", "entity")
            entity_id = item.get("entity_id") if anchor == "entity" else item.get("relation_id")
            if not isinstance(entity_id, str) or entity_id not in memory.observed_nodes:
                continue
            if verdict == "malicious" and entity_id in memory.relation_ids:
                continue
            if verdict == "benign":
                if anchor not in {"entity", "relation"}:
                    continue
                if (anchor == "entity") == (entity_id in memory.relation_ids):
                    continue
                node = memory.observed_nodes[entity_id]
                props = node.get("properties") or {}
                fields = item.get("property_fields") or []
                available = set(node) | (set(props) if isinstance(props, dict) else set())
                if not fields or any(f not in available for f in fields):
                    continue
            # A newly suggested item must be a real participant of the alert subgraph.
            corroborated = entity_id in distances
            if not corroborated and anchor == "relation" and entity_id in memory.graph_edges:
                _, source, target = memory.graph_edges[entity_id]
                corroborated = source in distances or target in distances
            if item in additions and item not in originals and not corroborated:
                continue
            key = f"{anchor}:{entity_id}"
            if key not in seen:
                seen.add(key)
                combined.append(item)
            if len(combined) == 10:
                break
        if combined:
            result[field] = combined
        return result
