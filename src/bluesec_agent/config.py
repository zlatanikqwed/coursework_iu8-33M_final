"""Settings from environment variables and ``.env`` (environment variables win).

Defaults reproduce the configuration of the best graded run. Older variable names
(``BLUESEC_AGENT_V25_*``, ``BLUESEC_AGENT_V33_JUDGE_MODE``) are still accepted.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_FILE = Path(__file__).resolve().parents[2] / ".env"

DEFAULT_HARD_FINDING_CODES = (
    "smb_authentication_outcome_unverified,smb_source_purpose_unverified,"
    "unaccounted_cross_identity_share,unaccounted_credentialed_share,"
    "material_remote_action_not_authorized,unaccounted_network_bridge,"
    "unaccounted_relay_surface,unaccounted_smb_source"
)

ResponseMode = Literal["schema", "json_object", "none"]


def _alias(*names: str) -> AliasChoices:
    return AliasChoices(*names)


class Settings(BaseSettings):
    """Arena connection, model providers and agent options."""

    model_config = SettingsConfigDict(
        env_file=ENV_FILE, env_file_encoding="utf-8", extra="ignore", populate_by_name=True
    )

    # ---- competition arena -------------------------------------------------
    scenario_runtime_endpoint: str = Field(
        default="127.0.0.1:50051", min_length=1, validation_alias="SCENARIO_RUNTIME_ENDPOINT"
    )
    scenario_runtime_token: SecretStr = Field(min_length=1, validation_alias="SCENARIO_RUNTIME_TOKEN")
    scenario_runtime_verify_tls: bool = Field(default=True, validation_alias="SCENARIO_RUNTIME_VERIFY_TLS")
    scenario_runtime_arena: str | None = Field(
        default=None, min_length=1, max_length=64, validation_alias="SCENARIO_RUNTIME_ARENA"
    )
    remote_run_label: str = Field(default="bluesec-agent", min_length=1, validation_alias="REMOTE_RUN_LABEL")
    agent_name: str = Field(default="bluesec-agent", min_length=1, max_length=255, validation_alias="AGENT_NAME")

    # ---- main (investigator) model ----------------------------------------
    llm_base_url: str = Field(min_length=1, validation_alias="LLM_BASE_URL")
    llm_api_key: SecretStr = Field(min_length=1, validation_alias="LLM_API_KEY")
    llm_default_model: str = Field(min_length=1, validation_alias="LLM_DEFAULT_MODEL")
    llm_timeout_seconds: float = Field(default=120.0, gt=0, validation_alias="LLM_TIMEOUT_SECONDS")
    llm_max_completion_tokens: int = Field(default=8192, gt=0, validation_alias="LLM_MAX_COMPLETION_TOKENS")
    llm_max_step_retries: int = Field(default=3, ge=1, le=5, validation_alias="LLM_MAX_STEP_RETRIES")
    llm_disable_thinking: bool = Field(default=False, validation_alias="LLM_DISABLE_THINKING")
    llm_inline_schema_refs: bool = Field(default=True, validation_alias="LLM_INLINE_SCHEMA_REFS")
    llm_http_retries: int = Field(default=3, ge=0, le=20, validation_alias="LLM_HTTP_RETRIES")
    llm_min_interval_seconds: float = Field(default=0.0, ge=0.0, le=120.0, validation_alias="LLM_MIN_INTERVAL_SECONDS")
    llm_extra_body: str = Field(
        default="", validation_alias="LLM_EXTRA_BODY", description="JSON merged into each chat request."
    )
    llm_response_mode: ResponseMode = Field(default="schema", validation_alias="LLM_RESPONSE_MODE")

    # ---- arbiter: settles investigator / blind-auditor disagreements -------
    llm_arbiter_model: str = Field(default="", validation_alias="LLM_ARBITER_MODEL")
    llm_arbiter_base_url: str = Field(default="", validation_alias="LLM_ARBITER_BASE_URL")
    llm_arbiter_api_key: SecretStr = Field(default=SecretStr(""), validation_alias="LLM_ARBITER_API_KEY")
    llm_arbiter_max_completion_tokens: int = Field(
        default=8192, ge=256, validation_alias="LLM_ARBITER_MAX_COMPLETION_TOKENS"
    )
    llm_arbiter_inline_schema_refs: bool = Field(default=True, validation_alias="LLM_ARBITER_INLINE_SCHEMA_REFS")
    llm_arbiter_disable_thinking: bool = Field(default=False, validation_alias="LLM_ARBITER_DISABLE_THINKING")
    llm_arbiter_extra_body: str = Field(
        default="", validation_alias="LLM_ARBITER_EXTRA_BODY", description="Empty: reuse LLM_EXTRA_BODY."
    )
    llm_arbiter_response_mode: ResponseMode = Field(default="schema", validation_alias="LLM_ARBITER_RESPONSE_MODE")
    llm_arbiter_deadline_seconds: float = Field(default=120.0, ge=10.0, validation_alias="LLM_ARBITER_DEADLINE_SECONDS")

    # ---- graph judge: final verdict check ----------------------------------
    agent_judge_mode: Literal["off", "assist", "primary"] = Field(
        default="assist",
        validation_alias=_alias("BLUESEC_AGENT_JUDGE_MODE", "BLUESEC_AGENT_V33_JUDGE_MODE"),
        description="assist: the judge may only raise benign to malicious; off without LLM_JUDGE_MODEL.",
    )
    llm_judge_model: str = Field(default="", validation_alias="LLM_JUDGE_MODEL")
    llm_judge_base_url: str = Field(default="", validation_alias="LLM_JUDGE_BASE_URL")
    llm_judge_api_key: SecretStr = Field(default=SecretStr(""), validation_alias="LLM_JUDGE_API_KEY")
    llm_judge_extra_body: str = Field(default="", validation_alias="LLM_JUDGE_EXTRA_BODY")
    llm_judge_samples: int = Field(default=1, ge=1, le=9, validation_alias="LLM_JUDGE_SAMPLES")
    llm_judge_temperature: float = Field(default=1.0, ge=0.0, le=2.0, validation_alias="LLM_JUDGE_TEMPERATURE")
    llm_judge_threshold: float = Field(default=0.8, ge=0.0, le=1.0, validation_alias="LLM_JUDGE_THRESHOLD")
    llm_judge_max_chars: int = Field(default=40000, ge=4000, validation_alias="LLM_JUDGE_MAX_CHARS")
    llm_judge_max_tokens: int = Field(default=8192, ge=256, validation_alias="LLM_JUDGE_MAX_TOKENS")
    llm_judge_json_mode: bool = Field(default=False, validation_alias="LLM_JUDGE_JSON_MODE")
    llm_judge_deadline_seconds: float = Field(default=240.0, ge=10.0, validation_alias="LLM_JUDGE_DEADLINE_SECONDS")

    # ---- alternative model: report proposer / optional policy refinement ---
    llm_alt_model: str = Field(default="", validation_alias="LLM_ALT_MODEL")
    llm_alt_base_url: str = Field(default="", validation_alias="LLM_ALT_BASE_URL")
    llm_alt_api_key: SecretStr = Field(default=SecretStr(""), validation_alias="LLM_ALT_API_KEY")
    llm_alt_response_mode: ResponseMode = Field(default="json_object", validation_alias="LLM_ALT_RESPONSE_MODE")
    llm_alt_extra_body: str = Field(default="", validation_alias="LLM_ALT_EXTRA_BODY")
    llm_alt_disable_thinking: bool = Field(default=False, validation_alias="LLM_ALT_DISABLE_THINKING")

    # ---- investigation -----------------------------------------------------
    agent_max_steps: int = Field(default=26, ge=3, le=28, validation_alias="BLUESEC_AGENT_MAX_STEPS")
    agent_harvest_budget: int = Field(default=10, ge=1, le=12, validation_alias="BLUESEC_AGENT_HARVEST_BUDGET")
    agent_context_chars: int = Field(default=12_000, ge=5_000, validation_alias="BLUESEC_AGENT_CONTEXT_CHARS")
    agent_keep_recent_results: int = Field(default=6, ge=1, validation_alias="BLUESEC_AGENT_KEEP_RECENT_RESULTS")
    agent_max_same_relation: int = Field(default=8, ge=1, validation_alias="BLUESEC_AGENT_MAX_SAME_RELATION")
    agent_max_stale_steps: int = Field(default=6, ge=2, validation_alias="BLUESEC_AGENT_MAX_STALE_STEPS")
    agent_min_entities_before_benign: int = Field(
        default=2, ge=0, validation_alias="BLUESEC_AGENT_MIN_ENTITIES_BEFORE_BENIGN"
    )
    agent_enough_to_decide: int = Field(default=14, ge=3, validation_alias="BLUESEC_AGENT_ENOUGH_TO_DECIDE")
    agent_trajectory_dir: str = Field(default="runs", validation_alias="BLUESEC_AGENT_TRAJECTORY_DIR")

    # ---- response report ---------------------------------------------------
    agent_response_tier: int = Field(
        default=1,
        ge=1,
        le=3,
        validation_alias=_alias("BLUESEC_AGENT_RESPONSE_TIER", "BLUESEC_AGENT_V25_RESPONSE_TIER"),
    )
    agent_scope_calls: int = Field(
        default=3,
        ge=0,
        le=20,
        validation_alias=_alias("BLUESEC_AGENT_SCOPE_CALLS", "BLUESEC_AGENT_V25_SCOPE_CALLS"),
    )
    agent_hard_finding_codes: str = Field(
        default=DEFAULT_HARD_FINDING_CODES,
        validation_alias=_alias("BLUESEC_AGENT_HARD_FINDING_CODES", "BLUESEC_AGENT_V25_HARD_CODES"),
    )
    agent_benign_max_evidence: int = Field(
        default=3,
        ge=1,
        le=3,
        validation_alias=_alias("BLUESEC_AGENT_BENIGN_MAX_EVIDENCE", "BLUESEC_AGENT_V25_BENIGN_MAX_EVIDENCE"),
    )
    agent_report_policy: str = Field(default="", validation_alias="BLUESEC_AGENT_REPORT_POLICY")
    agent_policy_llm: Literal["off", "main", "alt", "arbiter"] = Field(
        default="off", validation_alias="BLUESEC_AGENT_POLICY_LLM"
    )

    # ---- scenario memory (knowledge base) ----------------------------------
    agent_kb_file: str = Field(default="", validation_alias="BLUESEC_AGENT_KB_FILE")
    agent_kb_explore: bool = Field(default=False, validation_alias="BLUESEC_AGENT_KB_EXPLORE")
    agent_kb_benign_explore: bool = Field(default=False, validation_alias="BLUESEC_AGENT_KB_BENIGN_EXPLORE")
    agent_kb_explore_max_q: float = Field(default=1.01, validation_alias="BLUESEC_AGENT_KB_EXPLORE_MAX_Q")
    agent_kb_proposer: Literal["off", "alt", "arbiter"] = Field(
        default="off", validation_alias="BLUESEC_AGENT_KB_PROPOSER"
    )
    agent_kb_proposer_timeout: float = Field(
        default=300.0, ge=10.0, validation_alias="BLUESEC_AGENT_KB_PROPOSER_TIMEOUT"
    )
