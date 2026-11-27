from __future__ import annotations

from bluesec_agent.agent import AgentConfig
from bluesec_agent.config import Settings

REQUIRED = {
    "SCENARIO_RUNTIME_TOKEN": "token",
    "LLM_BASE_URL": "http://localhost:1234/v1",
    "LLM_API_KEY": "key",
    "LLM_DEFAULT_MODEL": "openai/gpt-oss-20b",
}


def _settings(env, **extra) -> Settings:
    for key, value in {**REQUIRED, **extra}.items():
        env.setenv(key, value)
    return Settings(_env_file=None)


def test_defaults_match_final_configuration(clean_env):
    s = _settings(clean_env)
    assert s.agent_max_steps == 26
    assert s.agent_judge_mode == "assist"
    assert s.llm_judge_threshold == 0.8
    assert s.agent_response_tier == 1
    assert s.agent_scope_calls == 3
    assert s.agent_kb_explore is False


def test_legacy_versioned_variable_names_are_accepted(clean_env):
    s = _settings(
        clean_env,
        BLUESEC_AGENT_V33_JUDGE_MODE="off",
        BLUESEC_AGENT_V25_RESPONSE_TIER="2",
        BLUESEC_AGENT_V25_SCOPE_CALLS="5",
    )
    assert (s.agent_judge_mode, s.agent_response_tier, s.agent_scope_calls) == ("off", 2, 5)


def test_new_names_win_over_legacy(clean_env):
    s = _settings(clean_env, BLUESEC_AGENT_JUDGE_MODE="primary", BLUESEC_AGENT_V33_JUDGE_MODE="off")
    assert s.agent_judge_mode == "primary"


def test_agent_config_follows_settings(clean_env):
    s = _settings(clean_env, BLUESEC_AGENT_MAX_STEPS="12", BLUESEC_AGENT_TRAJECTORY_DIR="out")
    cfg = AgentConfig.from_settings(s)
    assert cfg.max_steps == 12
    assert str(cfg.trajectory_dir) == "out"
