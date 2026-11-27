"""OpenAI-compatible client that returns one validated investigation step per call."""

import asyncio
import json
import time
from types import TracebackType
from typing import Any, Protocol, Self, cast

from loguru import logger
from openai import AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam
from openai.types.shared_params import ResponseFormatJSONSchema

from bluesec_agent.llm.context_overflow import (
    compact_overflow_messages,
    context_chars_to_free,
    is_context_overflow,
)
from bluesec_agent.llm.instructions import ENVIRONMENT_NOTE, STRUCTURED_OUTPUT_INSTRUCTION
from bluesec_agent.llm.reply_parsing import (
    extract_raw_content,
    parse_next_step_payload,
    repair_message,
    response_total_tokens,
)
from bluesec_agent.models import (
    FINISH_STEP_RESPONSE_FORMAT,
    NEXT_STEP_RESPONSE_FORMAT,
    NextStep,
)
from bluesec_agent.models import (
    inline_schema_refs as inline_schema_refs_fn,
)


class NextStepRequestError(RuntimeError):
    """Raised when an LLM cannot produce a valid structured step."""


class StructuredStepClient(Protocol):
    """Narrow async contract consumed by the investigation loop."""

    async def next_step(self, messages: list[dict[str, Any]], *, finish_only: bool = False) -> NextStep:
        """Generate and validate one investigation step."""
        ...


class OpenAIStructuredStepClient:
    """Portable structured-output client for OpenAI-compatible providers."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        timeout_seconds: float,
        max_completion_tokens: int,
        max_retries: int,
        client: AsyncOpenAI | None = None,
        disable_thinking: bool = False,
        inline_schema_refs: bool = False,
        extra_body: dict[str, Any] | None = None,
        http_retries: int = 0,
        min_interval_seconds: float = 0.0,
        response_mode: str = "schema",
    ) -> None:
        """Initialize an OpenAI-compatible structured step generator.

        Args:
            base_url: OpenAI-compatible API root.
            api_key: Provider credential.
            model: Provider model identifier.
            timeout_seconds: Timeout applied to each provider request.
            max_completion_tokens: Maximum generated tokens per attempt.
            max_retries: Maximum schema-generation attempts per step.
            client: Optional injected SDK client used by tests.
        """
        self.model = model
        self.max_completion_tokens = max_completion_tokens
        self.max_retries = max_retries
        self.disable_thinking = disable_thinking
        # Provider-specific request fields, e.g. OpenRouter routing/reasoning options.
        self.extra_body = dict(extra_body or {})
        # Free tiers: pace requests below the provider's RPM and retry 429/5xx with backoff.
        self.min_interval_seconds = max(0.0, min_interval_seconds)
        self._last_request_at = 0.0
        self.response_format = self._prepare(NEXT_STEP_RESPONSE_FORMAT, inline_schema_refs)
        self.finish_response_format = self._prepare(FINISH_STEP_RESPONSE_FORMAT, inline_schema_refs)
        # "schema" = strict json_schema (default); "json_object" or "none" for
        # providers whose reasoning models return empty content under a schema.
        self.response_mode = response_mode if response_mode in ("schema", "json_object", "none") else "schema"
        self._owns_client = client is None
        self._client = client or AsyncOpenAI(
            base_url=base_url,
            api_key=api_key,
            timeout=timeout_seconds,
            max_retries=max(0, http_retries),
        )

    async def __aenter__(self) -> Self:
        """Enter the async LLM client context."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close an internally owned provider client."""
        await self.aclose()

    async def _create_with_recovery(self, **kwargs: Any) -> Any:
        """Retry transient provider/engine failures instead of aborting the task.

        Local servers (e.g. LM Studio) sometimes answer HTTP 400 "Engine ... fetch failed"
        when the backend restarts; hosted providers answer 429/5xx when overloaded.
        """
        delays = (5, 15, 45)
        for attempt in range(len(delays) + 1):
            try:
                return await self._client.chat.completions.create(**kwargs)
            except Exception as exc:  # noqa: BLE001 - classified below
                status = getattr(exc, "status_code", None)
                text = str(exc).lower()
                # Context overflow is permanent until the request changes.
                # "Engine protocol" in the provider envelope does NOT make it
                # transient; next_step owns the bounded compaction/retry.
                if is_context_overflow(exc):
                    raise
                transient = (
                    status in {408, 409, 429, 500, 502, 503, 504}
                    or (status == 400 and ("engine" in text or "fetch failed" in text))
                    or type(exc).__name__ in {"APIConnectionError", "APITimeoutError"}
                )
                if not transient or attempt == len(delays):
                    raise
                logger.warning(
                    "Transient LLM error ({}), retry in {}s: {}",
                    status or type(exc).__name__,
                    delays[attempt],
                    str(exc)[:200],
                )
                await asyncio.sleep(delays[attempt])
        raise RuntimeError("unreachable")

    async def aclose(self) -> None:
        """Close the provider transport created by this wrapper."""
        if self._owns_client:
            await self._client.close()

    @staticmethod
    def _prepare(response_format: dict[str, Any], inline: bool) -> dict[str, Any]:
        if not inline:
            return response_format
        json_schema = dict(response_format["json_schema"])
        json_schema["schema"] = inline_schema_refs_fn(json_schema["schema"])
        return {"type": "json_schema", "json_schema": json_schema}

    async def next_step(self, messages: list[dict[str, Any]], *, finish_only: bool = False) -> NextStep:
        """Return one valid `NextStep`, repairing malformed replies when possible.

        Args:
            messages: Current investigation conversation.

        Returns:
            A locally validated structured investigation step.

        Raises:
            NextStepRequestError: If every provider reply violates the schema.
        """
        request_messages = list(messages)
        if request_messages and request_messages[0].get("role") == "system":
            first_message = dict(request_messages[0])
            first_message["content"] = (
                f"{first_message.get('content', '')}\n\n{ENVIRONMENT_NOTE}\n\n{STRUCTURED_OUTPUT_INSTRUCTION}"
            )
            if self.disable_thinking:
                first_message["content"] += "\n/no_think"
            if self.response_mode != "schema":
                # Providers without strict json_schema (DeepSeek, some NIM routes):
                # give the model the exact reply schema in the prompt instead.
                fmt = self.finish_response_format if finish_only else self.response_format
                schema = (fmt.get("json_schema") or {}).get("schema") if isinstance(fmt, dict) else None
                if schema:
                    first_message["content"] += "\n\nThe reply must validate against this JSON Schema:\n" + json.dumps(
                        schema, ensure_ascii=False, separators=(",", ":")
                    )
            request_messages[0] = first_message
        else:
            request_messages.insert(
                0,
                {"role": "system", "content": f"{ENVIRONMENT_NOTE}\n\n{STRUCTURED_OUTPUT_INSTRUCTION}"},
            )
        last_error: Exception | None = None

        for attempt in range(1, self.max_retries + 1):
            # Context overflows are deterministic, not rate-limit failures.
            # Retry at most three smaller, independent copies of this request.
            for context_attempt in range(4):
                wait = self._last_request_at + self.min_interval_seconds - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                self._last_request_at = time.monotonic()
                started_at = time.perf_counter()
                try:
                    if self.response_mode == "schema":
                        format_kwargs: dict[str, Any] = {
                            "response_format": cast(
                                ResponseFormatJSONSchema,
                                self.finish_response_format if finish_only else self.response_format,
                            )
                        }
                    elif self.response_mode == "json_object":
                        format_kwargs = {"response_format": {"type": "json_object"}}
                    else:
                        format_kwargs = {}
                    response = await self._create_with_recovery(
                        model=self.model,
                        messages=cast(list[ChatCompletionMessageParam], request_messages),
                        **format_kwargs,
                        max_completion_tokens=self.max_completion_tokens,
                        **({"extra_body": self.extra_body} if self.extra_body else {}),
                    )
                    break
                except Exception as exc:
                    if not is_context_overflow(exc) or context_attempt == 3:
                        raise
                    needed = context_chars_to_free(exc) * (context_attempt + 1)
                    reduced, freed = compact_overflow_messages(
                        request_messages,
                        needed,
                        finish_only=finish_only,
                    )
                    if freed < 200:
                        raise
                    request_messages = reduced
                    logger.warning(
                        "LLM context overflow: compacted {} chars for immediate retry ({}/3).",
                        freed,
                        context_attempt + 1,
                    )
            latency_ms = int((time.perf_counter() - started_at) * 1000)
            raw_content = extract_raw_content(response)
            total_tokens = response_total_tokens(response)

            try:
                step = parse_next_step_payload(raw_content)
            except ValueError as exc:
                last_error = exc
                logger.warning(
                    "Invalid structured LLM response on attempt {}/{}: {}",
                    attempt,
                    self.max_retries,
                    raw_content[:2000] or str(exc),
                )
                if attempt == self.max_retries:
                    break
                request_messages.extend(
                    [
                        {"role": "assistant", "content": raw_content or "<empty>"},
                        {"role": "user", "content": repair_message(raw_content, str(exc))},
                    ]
                )
                continue

            logger.info(
                "LLM selected {} in {} ms using {} tokens.",
                step.function.tool,
                latency_ms,
                total_tokens,
            )
            return step

        message = str(last_error or ValueError("Unable to parse model response."))
        raise NextStepRequestError(message) from last_error
