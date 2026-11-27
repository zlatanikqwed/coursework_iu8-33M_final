"""JSON helpers for tool payloads: decoding, compaction and rendering for the LLM."""

import base64
import contextlib
import json
import re
from typing import Any


def render_json(value: Any) -> str:
    """Serialize participant-visible context for an LLM message.

    Args:
        value: Public JSON-compatible value.

    Returns:
        Stable readable JSON text.
    """
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, default=str)


# A long base64 run anywhere in a command line (-enc, FromBase64String, raw blob).
# A long base64 run anywhere in a command line (-enc, FromBase64String, raw blob).
B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _try_b64(blob: str) -> str | None:
    blob += "=" * (-len(blob) % 4)
    for encoding in ("utf-16-le", "utf-8"):
        with contextlib.suppress(Exception):
            text = base64.b64decode(blob).decode(encoding)
            ascii_ratio = sum(c.isascii() and (c.isprintable() or c.isspace()) for c in text) / len(text)
            # Require mostly-ASCII and at least one letter: filters hashes/keys
            if ascii_ratio > 0.95 and any(c.isalpha() and c.isascii() for c in text):
                return text
    return None


def decode_encoded_commands(value: Any) -> Any:
    """Add `<field>_decoded` beside any command-line field carrying a base64 payload."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            out[key] = decode_encoded_commands(item)
            if isinstance(item, str) and len(item) > 24 and ("_decoded" not in key):
                best = max((m.group(0) for m in B64_RE.finditer(item)), key=len, default="")
                if len(best) >= 24 and (decoded := _try_b64(best)) is not None:
                    out[f"{key}_decoded"] = decoded
        return out
    if isinstance(value, list):
        return [decode_encoded_commands(item) for item in value]
    return value


def parse_json_strings(value: Any) -> Any:
    """Turn JSON-encoded string fields (like alert_text) into objects."""
    if isinstance(value, dict):
        return {k: parse_json_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [parse_json_strings(v) for v in value]
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        with contextlib.suppress(json.JSONDecodeError):
            return parse_json_strings(json.loads(value))
    return value


def shrink(value: Any, max_list: int = 25, max_str: int = 2000) -> Any:
    """Cap long lists and strings so one result cannot flood the context."""
    if isinstance(value, dict):
        return {k: shrink(v, max_list, max_str) for k, v in value.items()}
    if isinstance(value, list):
        head = [shrink(v, max_list, max_str) for v in value[:max_list]]
        if len(value) > max_list:
            head.append(
                f"... {len(value) - max_list} more items omitted; their ids are in "
                "'Not yet explored ids'. Use search with scope/time_window to filter."
            )
        return head
    if isinstance(value, str) and len(value) > max_str:
        return value[:max_str] + f"... [{len(value) - max_str} chars cut]"
    return value


def compact(value: Any) -> Any:
    """Drop null and empty fields recursively to save context tokens."""
    if isinstance(value, dict):
        out = {k: compact(v) for k, v in value.items()}
        return {k: v for k, v in out.items() if v not in (None, "", [], {})}
    if isinstance(value, list):
        return [compact(v) for v in value if v not in (None, "", [], {})]
    return value


# Runtime/evaluator fields that must never reach the model or the decision logic.
PRIVATE_METADATA = {
    "runtime_reward",
    "reward",
    "quality_score",
    "efficiency_score",
    "ground_truth_only",
    "evaluation",
    "log_sources",
}


def public_evidence(value: Any) -> Any:
    """Exclude evaluator-only fields; log source labels are not evidence."""
    if isinstance(value, list):
        return [public_evidence(v) for v in value]
    if isinstance(value, dict):
        return {k: public_evidence(v) for k, v in value.items() if k not in PRIVATE_METADATA}
    return value
