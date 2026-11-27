"""Whole pipeline on recorded worlds with deterministic fake models, no network."""

from __future__ import annotations

import dataclasses
import json

import pytest
from fakes import FakeClient, FakeJudge, FakeStepLLM
from test_config import REQUIRED

from bluesec_agent.agent import AgentConfig, InvestigationAgent
from bluesec_agent.config import Settings
from bluesec_agent.llm.structured_client import NextStepRequestError
from bluesec_agent.models import NextStep


def _agent(env, tmp_path, *, fail_every: int = 0, **extra) -> tuple[InvestigationAgent, list]:
    for key, value in {**REQUIRED, **extra}.items():
        env.setenv(key, value)
    settings = Settings(_env_file=None)
    calls: list = []
    cfg = dataclasses.replace(AgentConfig.from_settings(settings), trajectory_dir=str(tmp_path))
    agent = InvestigationAgent(
        FakeStepLLM("main", calls, NextStep, NextStepRequestError, fail_every=fail_every),
        config=cfg,
        arbiter_llm=FakeStepLLM("arbiter", calls, NextStep, NextStepRequestError),
        graph_judge=FakeJudge(calls),
    )
    return agent, calls


def _audits(tmp_path) -> list[dict]:
    out = []
    for path in tmp_path.rglob("*.json"):
        if "in_progress" in path.parts:
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        msgs = doc.get("messages") or doc.get("transcript") or []
        out.append([json.loads(m["content"]) for m in msgs if m.get("role") == "audit"])
    return out


@pytest.mark.asyncio
async def test_every_task_is_finished_exactly_once(clean_env, tmp_path, worlds):
    agent, calls = _agent(clean_env, tmp_path)
    arena: dict = {}
    result = await agent.run(FakeClient(worlds, arena))

    assert result.successful_tasks == len(worlds)
    assert result.failed_tasks == 0
    for log in arena.values():
        finishes = [c for c in log if c.get("call") == "finish_investigation"]
        assert len(finishes) == 1
        sub = finishes[0]["args"]["submission"]
        assert sub["verdict"] in {"benign", "malicious"}
    assert any(c.get("llm") == "main" for c in calls)


@pytest.mark.asyncio
async def test_trajectories_are_saved_with_audit_records(clean_env, tmp_path, worlds):
    agent, _ = _agent(clean_env, tmp_path)
    await agent.run(FakeClient(worlds[:1], {}))
    audits = _audits(tmp_path)
    assert len(audits) == 1
    keys = {k for record in audits[0] for k in record}
    assert {"memory_mode", "main_model", "final_verdict"} <= keys


@pytest.mark.asyncio
async def test_model_failures_still_end_in_a_valid_report(clean_env, tmp_path, worlds):
    # Every main-model call fails schema validation: the agent must not abort.
    agent, _ = _agent(clean_env, tmp_path, fail_every=1)
    arena: dict = {}
    result = await agent.run(FakeClient(worlds, arena))
    assert result.successful_tasks == len(worlds)
    assert all(not any("abort" in c for c in log) for log in arena.values())


@pytest.mark.asyncio
async def test_step_budget_is_respected(clean_env, tmp_path, worlds):
    agent, _ = _agent(clean_env, tmp_path, BLUESEC_AGENT_MAX_STEPS="5")
    arena: dict = {}
    await agent.run(FakeClient(worlds, arena))
    for log in arena.values():
        assert len(log) <= 28


class _CrashingLLM(FakeStepLLM):
    async def next_step(self, messages, *, finish_only=False):
        raise RuntimeError("provider down")


@pytest.mark.asyncio
async def test_crash_after_harvest_uses_fallback_finish(clean_env, tmp_path, worlds):
    agent, _ = _agent(clean_env, tmp_path)
    agent.llm = _CrashingLLM("main", [], NextStep, NextStepRequestError)
    arena: dict = {}
    result = await agent.run(FakeClient(worlds[:1], arena))
    assert result.successful_tasks == 1
    (log,) = arena.values()
    assert [c["call"] for c in log if c.get("call") == "finish_investigation"] == ["finish_investigation"]
    keys = {k for record in _audits(tmp_path)[0] for k in record}
    assert {"agent_error", "fallback_finish"} <= keys
