from __future__ import annotations

from bluesec_agent.payloads import public_evidence


def test_grader_metadata_never_reaches_the_agent():
    raw = {
        "results": [{"type": "host", "log_sources": ["ground_truth_only"], "properties": {"ip": "10.2.3.4"}}],
        "runtime_reward": 42,
    }
    assert public_evidence(raw) == {"results": [{"type": "host", "properties": {"ip": "10.2.3.4"}}]}


def test_nested_lists_are_cleaned():
    assert public_evidence([[{"reward": 1, "id": "a"}]]) == [[{"id": "a"}]]
