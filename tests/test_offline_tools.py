from __future__ import annotations

import json

import pytest
from conftest import FIXTURES
from fakes import FakeClient
from test_agent_end_to_end import _agent

from bluesec_agent.knowledge_base.scenario_memory import ScenarioMemory
from bluesec_agent.offline.run_scores import parse_scores_text
from bluesec_agent.offline.trajectories import audit_records, iter_episodes, rebuild_graph, submission_of, task_id_of
from bluesec_agent.report.learned_policy import ReportPolicy

DATA = FIXTURES.parent.parent / "data" / "kb"


@pytest.mark.asyncio
async def test_saved_trajectory_round_trips(clean_env, tmp_path, worlds):
    agent, _ = _agent(clean_env, tmp_path)
    arena: dict = {}
    await agent.run(FakeClient(worlds[:1], arena))
    ((source, data),) = list(iter_episodes([str(tmp_path)]))

    assert task_id_of(source) == worlds[0].task_id
    sent = next(c["args"]["submission"] for c in arena[worlds[0].task_id] if c.get("call") == "finish_investigation")
    assert submission_of(data) == sent
    graph = rebuild_graph(data)
    assert graph is not None
    assert set(graph.trigger_ids) <= set(graph.entities)


def test_legacy_audit_keys_are_renamed():
    data = {
        "messages": [
            {"role": "audit", "content": json.dumps({"v33_final": {"verdict": "benign"}})},
            {"role": "audit", "content": json.dumps({"kb_mode": {"kb": None}})},
            {"role": "user", "content": "ignored"},
        ]
    }
    assert [list(r) for r in audit_records(data)] == [["final_verdict"], ["memory_mode"]]


def test_run_page_text_is_parsed():
    run = "11111111-1111-1111-1111-111111111111"
    task = "22222222-2222-2222-2222-222222222222"
    text = f"https://bluesec.team/runs/{run}\n{run}\n{task}\n0.75\n0.90\n0.675\nВызовы инструментов 17\n"
    assert parse_scores_text(text) == {task: {"quality": 0.75, "efficiency": 0.9, "score": 0.675, "tool_calls": 17.0}}


@pytest.mark.parametrize("name", ["kb.json", "kb_practice.json"])
def test_bundled_memory_loads_and_labels(name, worlds):
    from bluesec_agent.graph.observed_graph import ObservedGraph

    memory = ScenarioMemory.load(str(DATA / name))
    graph = ObservedGraph()
    obs = worlds[0].observation
    graph.absorb_alert(json.loads(obs["alert_text"]) if isinstance(obs.get("alert_text"), str) else obs)
    assert memory.label(graph) in {None, "benign", "malicious"}


@pytest.mark.parametrize("name", ["report_policy.json", "report_policy_practice.json"])
def test_bundled_policy_loads(name):
    policy = ReportPolicy.load(str(DATA / name))
    assert policy is not None
