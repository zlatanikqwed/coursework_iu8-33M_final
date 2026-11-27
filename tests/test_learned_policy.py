from bluesec_agent.graph.observed_graph import ObservedGraph
from bluesec_agent.models import FinishInvestigationRequest
from bluesec_agent.report.learned_policy import ReportPolicy, apply_edits, policy_roles, report_features

W = {
    "trigger_host|host_to_isolate": 0.03,
    "trigger_user|identity_to_rotate": 0.026,
    "trigger_user|identity_observed": -0.002,
    "external_host|network_block": 0.023,
    "staged_payload|file_to_delete": 0.058,
    "trigger_process|process_observed": -0.006,
    "written_exec|file_to_delete": 0.02,
    "deleted_file|file_observed": -0.013,
}


def _policy(**kw) -> ReportPolicy:
    return ReportPolicy({"weights": W, "support": {k: 50 for k in W}, **kw})


def _graph() -> ObservedGraph:
    g = ObservedGraph()
    g.absorb_alert(
        {
            "alert_text": {
                "trigger_entities": [
                    {
                        "id": "P",
                        "type": "windows_process",
                        "host_id": "H",
                        "properties": {"image_path": "C:\\Windows\\System32\\cmd.exe", "cmdline": "cmd /c x.bat"},
                    }
                ]
            }
        }
    )
    g.absorb(
        [
            {"id": "H", "type": "host", "properties": {"hostname": "WS1", "ip": "10.0.0.5"}},
            {"id": "U", "type": "windows_user", "properties": {"username": "bob"}},
            {"id": "X", "type": "host", "properties": {"ip": "8.8.4.4"}},
            {"id": "F", "type": "windows_file", "properties": {"path": "C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe"}},
            {"id": "D", "type": "windows_file", "properties": {"path": "C:\\Users\\bob\\AppData\\Local\\Temp\\d.exe"}},
            {"id": "S", "type": "windows_file", "properties": {"path": "C:\\ProgramData\\upd\\svc.dll"}},
            {"id": "r1", "type": "hosts", "source_id": "H", "target_id": "P"},
            {"id": "r2", "type": "runs_process", "source_id": "U", "target_id": "P"},
            {"id": "r3", "type": "wrote_file", "source_id": "P", "target_id": "F"},
            {"id": "r4", "type": "deleted_file", "source_id": "P", "target_id": "D"},
        ]
    )
    return g


def test_roles_include_staged_payload_outside_chain():
    roles = policy_roles(_graph())
    assert roles["H"] == "trigger_host" and roles["U"] == "trigger_user"
    assert roles["F"] == "written_exec" and roles["D"] == "deleted_file"
    assert roles["S"] == "staged_payload"


def test_build_keeps_positive_roles_only_and_is_valid():
    g = _graph()
    arts, audit = _policy().build(g)
    got = {(a["entity_id"], a["kind"]) for a in arts}
    assert ("H", "host_to_isolate") in got
    assert ("U", "identity_to_rotate") in got  # best of the two kinds for the role
    assert ("X", "network_block") in got
    assert ("S", "file_to_delete") in got and ("F", "file_to_delete") in got
    assert not any(e == "P" for e, _ in got)  # negative weight: trigger process not reported
    assert not any(e == "D" for e, _ in got)  # deleted file never reported
    FinishInvestigationRequest.model_validate(
        {"tool": "finish_investigation", "submission": {"verdict": "malicious", "ir_artifacts": arts, "reasoning": "x"}}
    )
    assert audit["items"][0]["role"] == "staged_payload"  # strongest first


def test_low_support_weights_are_ignored():
    pol = ReportPolicy({"weights": W, "support": {k: (50 if k.startswith("trigger_host") else 3) for k in W}})
    arts, _ = pol.build(_graph())
    assert arts == [{"entity_id": "H", "kind": "host_to_isolate"}]


def test_features_match_training_encoding():
    g = _graph()
    f = report_features(
        {
            "ir_artifacts": [
                {"entity_id": "H", "kind": "host_to_isolate"},
                {"entity_id": "S", "kind": "file_to_delete"},
                {"entity_id": "zzz", "kind": "other"},
            ]
        },
        g,
    )
    assert f == {"trigger_host|host_to_isolate": 1, "staged_payload|file_to_delete": 1, "norole|other": 1}


def test_llm_edits_are_guarded():
    g = _graph()
    pol = _policy()
    arts, _ = pol.build(g)
    alias = {"E1": "H", "E2": "P", "E3": "D", "E4": "X", "E5": "U"}
    new, log = apply_edits(
        arts,
        [
            {"op": "drop", "id": "E1", "reason": "x"},  # trigger host: refused
            {"op": "add", "id": "E3", "kind": "file_to_delete", "reason": "x"},  # deleted file: refused
            {"op": "drop", "id": "E4", "reason": "benign CDN"},  # ok
            {"op": "kind", "id": "E5", "kind": "identity_observed", "reason": "x"},  # 4th edit: ignored
        ],
        g,
        policy_roles(g),
        pol,
        alias,
    )
    assert [x["applied"].split(":")[0] for x in log] == ["rejected", "rejected", "ok"]
    assert ("H", "host_to_isolate") in {(a["entity_id"], a["kind"]) for a in new}
    assert not any(a["entity_id"] == "X" for a in new)


def test_strongly_negative_kind_cannot_be_added():
    g = _graph()
    pol = ReportPolicy({"weights": {**W, "trigger_process|process_observed": -0.05}, "support": {k: 50 for k in W}})
    new, log = apply_edits(
        [], [{"op": "add", "id": "E2", "kind": "process_observed", "reason": "x"}], g, policy_roles(g), pol, {"E2": "P"}
    )
    assert new == [] and log[0]["applied"].startswith("rejected: learned value")


def test_llm_refine_with_fake_client():
    import asyncio
    import json
    from types import SimpleNamespace

    from bluesec_agent.report.learned_policy import llm_refine

    class Completions:
        async def create(self, **kw):
            text = kw["messages"][1]["content"]
            # drop the external host, whatever alias the renderer gave it
            alias = next(line.split()[0] for line in text.splitlines() if "role=external_host" in line)
            body = json.dumps({"edits": [{"op": "drop", "id": alias, "reason": "test"}]})
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=body))])

    client = SimpleNamespace(model="fake", _client=SimpleNamespace(chat=SimpleNamespace(completions=Completions())))
    g = _graph()
    pol = _policy()
    arts, _ = pol.build(g)
    new, audit = asyncio.run(llm_refine(client, "alert", g, arts, pol))
    assert audit["edits"][0]["applied"] == "ok"
    assert not any(a["entity_id"] == "X" for a in new) and len(new) == len(arts) - 1
