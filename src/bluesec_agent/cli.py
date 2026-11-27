"""Command line: ``bluesec-agent --arena practice|graded`` runs the agent on the arena."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import sys
from typing import Any

import truststore
from pydantic import ValidationError

from bluesec1_client import (
    CompetitionClosedError,
    RemoteAuthenticationError,
    RemoteBenchmarkClient,
    RemoteRateLimitError,
    RemoteUnavailableError,
    RunCapacityExceededError,
)
from bluesec_agent.agent import AgentConfig, InvestigationAgent
from bluesec_agent.config import Settings
from bluesec_agent.llm.graph_judge import JudgeClient
from bluesec_agent.llm.structured_client import OpenAIStructuredStepClient


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the SOC investigation agent on the competition arena.")
    parser.add_argument("--endpoint", help="Override SCENARIO_RUNTIME_ENDPOINT.")
    parser.add_argument("--token", help="Override SCENARIO_RUNTIME_TOKEN.")
    parser.add_argument("--run-label", help="Override REMOTE_RUN_LABEL.")
    parser.add_argument("--agent-name", help="Override AGENT_NAME.")
    parser.add_argument("--arena", help="Override SCENARIO_RUNTIME_ARENA (practice or graded).")
    parser.add_argument(
        "--verify-tls",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Override SCENARIO_RUNTIME_VERIFY_TLS.",
    )
    return parser


def _json(text: str) -> dict[str, Any] | None:
    return json.loads(text) if text.strip() else None


def build_clients(s: Settings) -> tuple[Any, Any, Any, Any]:
    """Main, arbiter, alternative and graph-judge clients (unset models give None)."""
    common = dict(
        timeout_seconds=s.llm_timeout_seconds,
        max_retries=s.llm_max_step_retries,
        http_retries=s.llm_http_retries,
        min_interval_seconds=s.llm_min_interval_seconds,
    )
    main_key = s.llm_api_key.get_secret_value()
    llm = OpenAIStructuredStepClient(
        base_url=s.llm_base_url,
        api_key=main_key,
        model=s.llm_default_model,
        max_completion_tokens=s.llm_max_completion_tokens,
        disable_thinking=s.llm_disable_thinking,
        inline_schema_refs=s.llm_inline_schema_refs,
        extra_body=_json(s.llm_extra_body),
        response_mode=s.llm_response_mode,
        **common,
    )
    alt = None
    if s.llm_alt_model.strip():
        alt = OpenAIStructuredStepClient(
            base_url=s.llm_alt_base_url.strip() or s.llm_base_url,
            api_key=s.llm_alt_api_key.get_secret_value() or main_key,
            model=s.llm_alt_model.strip(),
            max_completion_tokens=s.llm_max_completion_tokens,
            disable_thinking=s.llm_alt_disable_thinking,
            inline_schema_refs=s.llm_inline_schema_refs,
            extra_body=_json(s.llm_alt_extra_body),
            response_mode=s.llm_alt_response_mode,
            **common,
        )
    arbiter = None
    if s.llm_arbiter_model.strip():
        arbiter = OpenAIStructuredStepClient(
            base_url=s.llm_arbiter_base_url.strip() or s.llm_base_url,
            api_key=s.llm_arbiter_api_key.get_secret_value() or main_key,
            model=s.llm_arbiter_model.strip(),
            max_completion_tokens=s.llm_arbiter_max_completion_tokens,
            disable_thinking=s.llm_arbiter_disable_thinking,
            inline_schema_refs=s.llm_arbiter_inline_schema_refs,
            extra_body=_json(s.llm_arbiter_extra_body or s.llm_extra_body),
            response_mode=s.llm_arbiter_response_mode,
            **{**common, "timeout_seconds": min(s.llm_timeout_seconds, s.llm_arbiter_deadline_seconds)},
        )
    judge = None
    if s.agent_judge_mode != "off" and s.llm_judge_model.strip():
        judge = JudgeClient(
            base_url=s.llm_judge_base_url.strip() or s.llm_base_url,
            api_key=s.llm_judge_api_key.get_secret_value() or main_key,
            model=s.llm_judge_model.strip(),
            samples=s.llm_judge_samples,
            temperature=s.llm_judge_temperature,
            threshold=s.llm_judge_threshold,
            max_chars=s.llm_judge_max_chars,
            max_tokens=s.llm_judge_max_tokens,
            extra_body=_json(s.llm_judge_extra_body),
            timeout=min(s.llm_timeout_seconds, s.llm_judge_deadline_seconds),
            json_mode=s.llm_judge_json_mode,
        )
    return llm, arbiter, alt, judge


async def run(args: argparse.Namespace) -> None:
    truststore.inject_into_ssl()
    s = load_settings()
    llm, arbiter, alt, judge = build_clients(s)
    agent_name = args.agent_name or s.agent_name
    verify_tls = s.scenario_runtime_verify_tls if args.verify_tls is None else args.verify_tls
    async with (
        llm,
        arbiter or contextlib.nullcontext(),
        alt or contextlib.nullcontext(),
        judge or contextlib.nullcontext(),
        RemoteBenchmarkClient(
            endpoint=args.endpoint or s.scenario_runtime_endpoint,
            token=args.token or s.scenario_runtime_token.get_secret_value(),
            verify_tls=verify_tls,
            run_label=args.run_label or s.remote_run_label,
            agent_name=agent_name,
            model_name=s.llm_default_model,
            arena=args.arena or s.scenario_runtime_arena,
            metadata={
                "agent": agent_name,
                "model": s.llm_default_model,
                "arbiter_model": s.llm_arbiter_model.strip() or None,
                "judge_model": judge.model if judge else None,
                "judge_mode": s.agent_judge_mode,
            },
        ) as client,
    ):
        agent = InvestigationAgent(
            llm, config=AgentConfig.from_settings(s), arbiter_llm=arbiter, alt_llm=alt, graph_judge=judge
        )
        result = await agent.run(client)
    print(json.dumps(result.model_dump(mode="json"), indent=2, sort_keys=True))


def load_settings() -> Settings:
    """Settings, with a readable message instead of a raw validation error."""
    try:
        return Settings()
    except ValidationError as error:
        missing = [str(item["loc"][0]) for item in error.errors() if item["type"] == "missing"]
        if not missing:
            raise
        print("Missing configuration: " + ", ".join(missing), file=sys.stderr)
        print("Copy .env.example to .env and fill it in (see README.md).", file=sys.stderr)
        raise SystemExit(1) from error


def _run_capacity_message(error: RunCapacityExceededError) -> str:
    if getattr(error, "reason", None) == "PROCESS_ACTIVE_RUN_LIMIT_REACHED":
        return "The runtime is at its overall capacity right now. This is not your limit."
    return (
        "You have reached your limit of concurrent runs.\n"
        "Wait for a running one to finish. If an agent was killed mid-run, its run stays "
        "open until it is released."
    )


def main() -> None:
    try:
        asyncio.run(run(build_parser().parse_args()))
    except RunCapacityExceededError as error:
        print(_run_capacity_message(error), file=sys.stderr)
        raise SystemExit(1) from error
    except CompetitionClosedError as error:
        print(
            "The selected competition arena is closed. Check SCENARIO_RUNTIME_ARENA or retry when the arena opens.",
            file=sys.stderr,
        )
        raise SystemExit(1) from error
    except RemoteRateLimitError as error:
        print("Run starts are temporarily rate-limited. Wait before starting another run.", file=sys.stderr)
        raise SystemExit(1) from error
    except RemoteAuthenticationError as error:
        print("The runtime rejected your key. Check SCENARIO_RUNTIME_TOKEN in .env.", file=sys.stderr)
        raise SystemExit(1) from error
    except RemoteUnavailableError as error:
        print(
            "Cannot reach the runtime. Check SCENARIO_RUNTIME_ENDPOINT and SCENARIO_RUNTIME_VERIFY_TLS in .env.",
            file=sys.stderr,
        )
        raise SystemExit(1) from error
