"""Parse and repair raw provider replies into a validated NextStep."""

import json
import re
from typing import Any

from pydantic import ValidationError

from bluesec_agent.llm.instructions import REPAIR_INSTRUCTION
from bluesec_agent.models import InvestigationFunction, NextStep, tool_signatures


def repair_message(raw_content: str, error: str = "") -> str:
    """Explain the concrete contract violation, including valid tool signatures."""
    hint = f"\nProblem: {error}" if error else ""
    try:
        payload = normalize_step_payload(json.loads(extract_json_object(raw_content)))
        tool = payload.get("function", {}).get("tool")
        hint += f"\nYou used tool {tool!r} with arguments {sorted(payload['function'])}."
    except Exception:
        hint += "\nYour reply was not a parseable JSON object."
    return f"{REPAIR_INSTRUCTION}{hint}\nValid tools and their argument names (? = optional):\n{tool_signatures()}"


def extract_message_text(message: Any) -> str:
    """Normalize string and multipart assistant content into plain text.

    Args:
        message: Provider-specific chat completion message.

    Returns:
        Concatenated textual message content.
    """
    content = getattr(message, "content", None)
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""

    text_parts: list[str] = []
    for part in content:
        if isinstance(part, dict) and part.get("type") == "text":
            text_parts.append(str(part.get("text", "")))
        elif getattr(part, "type", None) == "text":
            text_parts.append(str(getattr(part, "text", "")))
    return "".join(text_parts)


def extract_raw_content(response: Any) -> str:
    """Extract the first assistant message from a completion response.

    Args:
        response: OpenAI-compatible chat completion response.

    Returns:
        Raw assistant text.

    Raises:
        ValueError: If the provider response is missing a usable message.
    """
    choices = getattr(response, "choices", None)
    if not choices:
        raise ValueError("Model response is missing choices.")

    message = getattr(choices[0], "message", None)
    if message is None:
        raise ValueError("Model response is missing a message.")

    refusal = getattr(message, "refusal", None)
    if refusal:
        raise ValueError(f"Model refused structured output: {refusal}")
    text = extract_message_text(message)
    if not text.strip():
        # Some providers route the guided JSON of reasoning models into the
        # reasoning field and leave content empty. Use it only if it holds JSON.
        reasoning = extract_reasoning_text(message)
        if "{" in reasoning and "}" in reasoning:
            return reasoning
    return text


def extract_reasoning_text(message: Any) -> str:
    """Hidden reasoning text of a message, if the provider returned one."""
    for attr in ("reasoning_content", "reasoning"):
        value = getattr(message, attr, None)
        if isinstance(value, str) and value:
            return value
    extra = getattr(message, "model_extra", None) or {}
    value = extra.get("reasoning_content") or extra.get("reasoning")
    return value if isinstance(value, str) else ""


def extract_json_object(raw_content: str) -> str:
    """Return the first complete JSON object in a reply, ignoring prose and trailing junk.

    Args:
        raw_content: Untrusted assistant response text.

    Returns:
        Candidate JSON object text for local validation.
    """
    stripped = re.sub(r"<think>.*?</think>", "", raw_content, flags=re.DOTALL).strip()
    if not stripped:
        return ""
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped).strip()
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", stripped):
        try:
            value, end = decoder.raw_decode(stripped, match.start())
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return stripped[match.start() : end]
    match = re.search(r"\{.*\}", stripped, re.DOTALL)
    return match.group(0) if match is not None else stripped


TOOL_MODELS = {model.model_fields["tool"].annotation.__args__[0]: model for model in InvestigationFunction.__args__}


def normalize_step_payload(data: Any) -> Any:
    """Repair common shape mistakes of local models before strict validation.

    Handles the native tool-call shape {"name", "arguments"}, arguments nested in
    `function.arguments`/`function.parameters`, an empty or too long plan, missing
    notes and an inconsistent task_completed flag (it is derived from the tool).
    """
    if not isinstance(data, dict):
        return data
    data = dict(data)
    if "function" not in data and "name" in data:
        args = data.get("arguments") or data.get("parameters") or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {}
        data = {"function": {"tool": data["name"], **(args if isinstance(args, dict) else {})}}
    function = data.get("function")
    if isinstance(function, dict):
        function = dict(function)
        if "tool" not in function and "name" in function:
            function["tool"] = function.pop("name")
        for nested in ("arguments", "parameters"):
            if isinstance(function.get(nested), dict):
                inner = function.pop(nested)
                function = {**inner, **function}
        data["function"] = function
        data["task_completed"] = function.get("tool") == "finish_investigation"
    plan = data.get("plan_remaining_steps_brief")
    if isinstance(plan, str):
        plan = [plan]
    if not isinstance(plan, list) or not plan:
        plan = ["finish" if data.get("task_completed") else "continue"]
    data["plan_remaining_steps_brief"] = [str(item) for item in plan[:5]]
    if not isinstance(data.get("current_state"), str) or not data["current_state"]:
        data["current_state"] = "(no notes)"
    return data


def validation_summary(data: Any, limit: int = 6) -> str:
    """Precise errors for the branch matching the chosen tool, not the whole union."""
    if not isinstance(data, dict):
        return "the reply is not a JSON object"
    function = data.get("function") if isinstance(data.get("function"), dict) else {}
    model = TOOL_MODELS.get(function.get("tool"))
    if model is None:
        return f"unknown tool {function.get('tool')!r}"
    try:
        model.model_validate(function)
    except ValidationError as exc:
        return "; ".join(
            f"function.{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()[:limit]
        )
    return "top-level fields are invalid"


def parse_next_step_payload(raw_content: str) -> NextStep:
    """Validate one raw provider reply as a `NextStep` after shape normalization.

    Raises:
        ValueError: If JSON or schema are invalid; the message names the exact problems.
    """
    if not raw_content:
        raise ValueError("Model returned empty content for NextStep response.")

    normalized_content = extract_json_object(raw_content)
    try:
        data = json.loads(normalized_content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Model reply is not valid JSON: {exc}") from exc
    data = normalize_step_payload(data)
    try:
        return NextStep.model_validate(data)
    except ValidationError as exc:
        raise ValueError(f"Invalid NextStep: {validation_summary(data)}") from exc


def response_total_tokens(response: Any) -> int:
    """Read total token usage when the provider supplies it.

    Args:
        response: OpenAI-compatible chat completion response.

    Returns:
        Non-negative total token count, or zero when unavailable.
    """
    usage = getattr(response, "usage", None)
    total_tokens = getattr(usage, "total_tokens", 0)
    return total_tokens if isinstance(total_tokens, int) and total_tokens >= 0 else 0
