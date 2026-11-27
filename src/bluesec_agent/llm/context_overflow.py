"""Recover from provider context-window overflows by trimming the request."""

import json
import re
from typing import Any

_CONTEXT_ERROR_TERMS = (
    "exceed_context_size_error",
    "context_length_exceeded",
    "exceeds the available context size",
    "maximum context length",
    "context window exceeded",
    "prompt is too long",
)


def is_context_overflow(exc: Exception) -> bool:
    """Recognize permanent provider context failures, even when wrapped in Engine 400."""
    message = str(exc).lower()
    return any(phrase in message for phrase in _CONTEXT_ERROR_TERMS)


def context_chars_to_free(exc: Exception) -> int:
    """Calculate a conservative initial reduction from a provider token-limit error."""
    message = str(exc).lower()
    prompt = re.search(r'"n_prompt_tokens"\s*:\s*(\d+)', message)
    capacity = re.search(r'"n_ctx"\s*:\s*(\d+)', message)
    if prompt and capacity:
        extra_tokens = max(0, int(prompt.group(1)) - int(capacity.group(1)))
        return max(2400, 5 * (extra_tokens + 350))
    return 4000


def _keep_edges(content: str, chars_to_free: int) -> str:
    """Omit the middle of an oversized prompt, retaining lead and latest evidence."""
    if not content:
        return content
    marker = "\n[Earlier intermediate text omitted to fit LLM context; do not infer missing facts.]\n"
    saved = min(max(0, chars_to_free), max(0, len(content) - 400))
    if saved <= len(marker):
        return content
    keep = len(content) - saved - len(marker)
    front = max(200, int(keep * 0.60))
    back = keep - front
    if back < 100:
        return content
    return content[:front] + marker + content[-back:]


def compact_overflow_messages(
    messages: list[dict[str, Any]],
    chars_to_free: int,
    *,
    finish_only: bool,
) -> tuple[list[dict[str, Any]], int]:
    """Compact a request copy after an actual overflow; never edit the source history.

    Preserve the system prompt, the alert and the most recent verified case facts.
    First remove redundant finish-only tool catalogues and stale conversational
    text. Only then shorten a large user dossier, keeping its beginning and end.
    """
    result = [dict(msg) for msg in messages]
    before = sum(len(str(m.get("content", ""))) for m in result)
    # The finish-only JSON schema already fixes the tool to finish_investigation.
    # Repeating a full catalogue of navigation tools here is unnecessary.
    if finish_only:
        for i, msg in enumerate(result[1:], start=1):
            if msg.get("role") != "user":
                continue
            content = msg.get("content")
            if not isinstance(content, str) or '"available_tools"' not in content:
                continue
            try:
                data = json.loads(content)
            except (ValueError, TypeError):
                continue
            if not isinstance(data, dict) or "initial_observation" not in data:
                continue
            data.pop("available_tools", None)
            data.pop("step_budget", None)
            result[i]["content"] = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    saved = before - sum(len(str(m.get("content", ""))) for m in result)
    if saved >= chars_to_free:
        return result, saved

    # Stale assistant/tool messages are superseded by the latest case dossier.
    for i in range(2, max(2, len(result) - 1)):
        if saved >= chars_to_free:
            break
        msg = result[i]
        if msg.get("role") not in {"assistant", "tool"}:
            continue
        original = msg.get("content")
        if isinstance(original, str) and len(original) > 250:
            msg["content"] = "[Earlier step omitted; rely on the verified case dossier.]"
            saved += len(original) - len(msg["content"])
    # Preserve the alert (index 1) as long as possible; trim the newest case
    # dossier before the alert because the alert is the causal anchor.
    targets = [i for i in range(2, len(result)) if result[i].get("role") == "user"]
    if len(result) > 1 and result[1].get("role") == "user":
        targets.append(1)
    targets.sort(key=lambda i: (i == 1, -len(str(result[i].get("content", "")))))
    for i in targets:
        if saved >= chars_to_free:
            break
        content = result[i].get("content")
        if not isinstance(content, str):
            continue
        shortened = _keep_edges(content, chars_to_free - saved)
        saved += len(content) - len(shortened)
        result[i]["content"] = shortened
    return result, saved
