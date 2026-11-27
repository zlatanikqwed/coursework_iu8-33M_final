"""Graph judge: one compact rendering of the observed graph and one verdict prompt.

Used by the final verdict step (mode ``assist``: may only raise benign to malicious).
No scenario names, task ids or labels are used here.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

# Properties that carry no judgement signal but cost many tokens.
_SKIP_PROPS = {
    "md5",
    "sha1",
    "sha256",
    "imphash",
    "file_version",
    "product",
    "original_filename",
    "user_sid",
    "sid",
    "logon_guid",
    "process_guid",
    "ad_object_id",
    "os_version",
    "call_trace",
    "response_addresses",
}
_STRUCTURAL = {"hosts", "runs_process", "member_of"}


def _short(value: Any, limit: int) -> str:
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    else:
        text = str(value)
    text = re.sub(r"\s+", " ", text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


@dataclass
class RenderedGraph:
    text: str
    alias_to_id: dict[str, str] = field(default_factory=dict)
    id_to_alias: dict[str, str] = field(default_factory=dict)
    truncated: bool = False


def render_graph(
    alert: str,
    entities: list[dict[str, Any]],
    relations: list[dict[str, Any]],
    trigger_ids: list[str] | set[str] | None = None,
    *,
    max_chars: int = 40000,
    prop_chars: int = 400,
) -> RenderedGraph:
    """Alias every id (E1.., R1..), keep the trigger first, order events by time."""
    trig = [t for t in (trigger_ids or []) if t]
    ents = {e["id"]: e for e in entities if isinstance(e, dict) and e.get("id")}
    rels = [r for r in relations if isinstance(r, dict) and r.get("id")]
    degree: Counter[str] = Counter()
    for r in rels:
        if r.get("type") not in _STRUCTURAL:
            degree[r.get("source_id")] += 1
            degree[r.get("target_id")] += 1

    def rank(eid: str) -> tuple:
        e = ents[eid]
        return (0 if eid in trig else 1, 0 if e.get("type") == "host" else 1, -degree[eid], eid)

    order = sorted(ents, key=rank)
    out = RenderedGraph(text="")
    for i, eid in enumerate(order, 1):
        out.alias_to_id[f"E{i}"] = eid
        out.id_to_alias[eid] = f"E{i}"
    for eid in (r.get(k) for r in rels for k in ("source_id", "target_id")):
        if eid and eid not in out.id_to_alias:
            alias = f"X{len(out.id_to_alias) + 1}"  # endpoint never opened
            out.id_to_alias[eid] = alias
            out.alias_to_id[alias] = eid

    def ent_line(eid: str) -> str:
        e = ents[eid]
        props = e.get("properties") or {}
        parts = [f"{out.id_to_alias[eid]} {e.get('type')}"]
        host = e.get("host_id")
        if host:
            parts.append(f"host={out.id_to_alias.get(host, host[:8])}")
        if eid in trig:
            parts.append("[ALERT TRIGGER]")
        for k, v in props.items():
            if k in _SKIP_PROPS or v in (None, "", [], {}):
                continue
            parts.append(f"{k}={_short(v, prop_chars)}")
        return " ".join(parts)

    rel_sorted = sorted(rels, key=lambda r: (str(r.get("timestamp") or "~"), r.get("type") or ""))

    def rel_line(r: dict[str, Any]) -> str:
        ts = str(r.get("timestamp") or "")[:19].replace("T", " ")
        props = dict(r.get("properties") or {})
        if r.get("logon_properties"):
            props["logon"] = r["logon_properties"]
        extra = " ".join(
            f"{k}={_short(v, 160)}" for k, v in props.items() if k not in _SKIP_PROPS and v not in (None, "", [], {})
        )
        src = out.id_to_alias.get(r.get("source_id"), "?")
        dst = out.id_to_alias.get(r.get("target_id"), "?")
        return f"{ts or '-':19s} {src} -{r.get('type')}-> {dst} {extra}".rstrip()

    head = f"ALERT: {alert}\n\nENTITIES ({len(order)}):\n"
    ent_lines = [ent_line(e) for e in order]
    rel_lines = [rel_line(r) for r in rel_sorted if r.get("type") not in _STRUCTURAL]
    struct = [rel_line(r) for r in rel_sorted if r.get("type") in _STRUCTURAL]

    # Drop low-value lines until the budget fits: structural edges first, then
    # the least connected non-trigger entities.
    def assemble() -> str:
        return (
            head
            + "\n".join(ent_lines)
            + f"\n\nEVENTS (time ordered, {len(rel_lines)}):\n"
            + "\n".join(rel_lines)
            + ("\n\nSTRUCTURE:\n" + "\n".join(struct) if struct else "")
        )

    text = assemble()
    while len(text) > max_chars and struct:
        struct.pop()
        out.truncated = True
        text = assemble()
    while len(text) > max_chars and len(ent_lines) > 1:
        ent_lines.pop()
        out.truncated = True
        text = assemble()
    out.text = text[:max_chars]
    return out


JUDGE_SYSTEM_PROMPT = """You are a senior SOC analyst making the final triage decision for one alert.
You receive everything an automated collector observed around the alert: entities (processes,
users, hosts, files, connections, scripts, registry, AD objects) and time-ordered events between
them. Decide whether the activity is part of an ATTACK (malicious) or LEGITIMATE activity (benign).

How to decide:
1. Reconstruct the causal chain: who started what, from where, as which account, at what time,
   and what it changed (files written, accounts/groups changed, services/tasks/autoruns created,
   privileges gained, data sent, remote logons). The alert trigger itself is often innocent
   (explorer, lsass, a shell, an interpreter) - judge what happens AROUND it, upstream and
   downstream.
2. Typical attack evidence: execution from user-writable or staging paths (Users\\*, AppData,
   Temp, ProgramData, /tmp, /dev/shm, shares) of unknown binaries; web/service accounts reaching a
   shell or root; account creation or privileged group changes outside an interactive admin
   workflow (session 0, service/remote launcher, night time, right after creation);
   credential access; encoded or download-and-execute commands; discovery bursts; lateral
   movement (remote exec, RDP/SMB from unusual sources); persistence written by a new or
   unknown binary; tunnels, uploads or connections to non-corporate addresses; log or backup
   destruction.
3. Typical legitimate evidence: a coherent business workflow with matching actor, host role,
   time and tooling; vendor-signed software doing what that vendor's software does; software
   distribution from the vendor's own domain; reads (opened_handle, read_file) rather than
   writes; admin actions by administrators in an interactive session that match their role.
4. Names, signatures and account names alone prove nothing in either direction. Weigh the
   strongest discriminating facts, not the count of facts. Unknown stays unknown, but an
   unexplained state change by an unexplained actor is suspicious.

Answer with ONE JSON object and nothing else:
{"verdict": "malicious" | "benign",
 "confidence": <0.0-1.0, probability that the activity is malicious>,
 "attack_facts": ["E3", "E7", ...],
 "benign_facts": ["E2", ...],
 "summary": "<= 2 sentences"}
Use only aliases (E*, X*) that appear in the input."""


@dataclass
class Judgement:
    verdict: str | None
    p_malicious: float | None
    attack_ids: list[str]
    benign_ids: list[str]
    summary: str
    raw: str


def parse_judgement(text: str, rendered: RenderedGraph | None = None) -> Judgement:
    raw = text or ""
    # Reasoning models (Qwen3, DeepSeek) may inline their thinking, sometimes with
    # draft JSON inside it: drop <think> blocks and take the LAST valid answer object.
    body = re.sub(r"<think>.*?(?:</think>|$)", " ", raw, flags=re.S | re.I)
    if not body.strip():
        body = raw
    obj: dict[str, Any] | None = None
    for m in re.finditer(r"\{", body):
        depth = 0
        for j in range(m.start(), len(body)):
            if body[j] == "{":
                depth += 1
            elif body[j] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        cand = json.loads(body[m.start() : j + 1])
                    except ValueError:
                        break
                    if isinstance(cand, dict) and "verdict" in cand:
                        obj = cand
                    break
    raw_for_fallback = body
    if obj is None:
        v = None
        for v in re.finditer(r'"?verdict"?\s*[:=]\s*"?(malicious|benign)', raw_for_fallback, re.I):
            pass
        return Judgement(v.group(1).lower() if v else None, None, [], [], "", raw)
    verdict = str(obj.get("verdict") or "").lower()
    verdict = verdict if verdict in {"malicious", "benign"} else None
    try:
        p = float(obj.get("confidence"))
        p = min(1.0, max(0.0, p))
    except (TypeError, ValueError):
        p = None
    # Some models report confidence in their own verdict; normalise to P(malicious).
    if p is not None and ((verdict == "benign" and p > 0.5) or (verdict == "malicious" and p < 0.5)):
        p = 1.0 - p

    def ids(key: str) -> list[str]:
        vals = obj.get(key) or []
        if not isinstance(vals, list):
            return []
        res = []
        for a in vals:
            a = str(a).strip()
            if rendered is not None:
                a = rendered.alias_to_id.get(a, "")
            if a and a not in res:
                res.append(a)
        return res

    return Judgement(verdict, p, ids("attack_facts"), ids("benign_facts"), str(obj.get("summary") or "")[:400], raw)


def vote(judgements: list[Judgement], threshold: float = 0.5) -> tuple[str | None, float | None]:
    """Mean P(malicious) over samples (verdict as 1/0 when confidence is missing)."""
    ps = []
    for j in judgements:
        if j.p_malicious is not None and j.verdict is not None:
            ps.append(j.p_malicious)
        elif j.verdict is not None:
            ps.append(1.0 if j.verdict == "malicious" else 0.0)
    if not ps:
        return None, None
    p = sum(ps) / len(ps)
    return ("malicious" if p >= threshold else "benign"), p


def graph_from_observed(observed: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """(entities, relations, trigger_ids) from ``response_mapper.ObservedGraph``."""
    ents = [e for e in observed.entities.values() if isinstance(e, dict)]
    rels = [r for r in observed.relations.values() if isinstance(r, dict) and r.get("type")]
    trig = [t for t in observed.trigger_ids if (observed.entities.get(t) or {}).get("type") != "host"]
    return ents, rels, trig


class JudgeClient:
    """k-sample verdict over the rendered graph, any OpenAI-compatible endpoint."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        samples: int = 3,
        temperature: float = 1.0,
        threshold: float = 0.5,
        max_chars: int = 40000,
        max_tokens: int = 8192,
        timeout: float = 600.0,
        extra_body: dict[str, Any] | None = None,
        system_prompt: str | None = None,
        json_mode: bool = False,
    ) -> None:
        from openai import AsyncOpenAI

        self.client = AsyncOpenAI(base_url=base_url, api_key=api_key or "not-needed", timeout=timeout, max_retries=2)
        self.model = model
        self.samples = max(1, samples)
        self.temperature = temperature
        self.threshold = threshold
        self.max_chars = max_chars
        self.max_tokens = max_tokens
        self.retry_delay = 5.0
        self.extra_body = extra_body or None
        self.system_prompt = system_prompt or JUDGE_SYSTEM_PROMPT
        self.json_mode = json_mode

    async def __aenter__(self) -> JudgeClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.client.close()

    async def judge(
        self,
        alert: str,
        entities: list[dict[str, Any]],
        relations: list[dict[str, Any]],
        trigger_ids: list[str],
    ) -> dict[str, Any]:
        rendered = render_graph(alert, entities, relations, trigger_ids, max_chars=self.max_chars)
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": rendered.text},
        ]
        judgements: list[Judgement] = []
        errors: list[str] = []
        for _ in range(self.samples):
            kwargs: dict[str, Any] = dict(
                model=self.model,
                messages=messages,
                temperature=self.temperature,
                max_tokens=self.max_tokens,
                extra_body=self.extra_body,
            )
            if self.json_mode:
                kwargs["response_format"] = {"type": "json_object"}
            # Gateways (403/429/5xx HTML pages) fail transiently: two short retries.
            for attempt in range(3):
                try:
                    resp = await self.client.chat.completions.create(**kwargs)
                    msg = resp.choices[0].message
                    text = msg.content or ""
                    j = parse_judgement(text, rendered)
                    if j.verdict is None:
                        # empty / cut content: some NIM builds put the answer in reasoning_content
                        extra = getattr(msg, "reasoning_content", None) or ""
                        if extra:
                            j = parse_judgement(extra, rendered)
                    if j.verdict is None:
                        raise ValueError(f"no verdict in answer ({len(text)} chars)")
                    judgements.append(j)
                    break
                except Exception as exc:  # noqa: BLE001 - judge failure must not kill a task
                    errors.append(str(exc)[:300])
                    if attempt < 2:
                        await asyncio.sleep(self.retry_delay * (attempt + 1))
        verdict, p = vote(judgements, self.threshold)
        attack: list[str] = []
        benign: list[str] = []
        for j in judgements:
            attack += [i for i in j.attack_ids if i not in attack]
            benign += [i for i in j.benign_ids if i not in benign]
        return {
            "verdict": verdict,
            "p_malicious": p,
            "samples": len(judgements),
            "sample_verdicts": [j.verdict for j in judgements],
            "attack_ids": attack,
            "benign_ids": benign,
            "summary": judgements[0].summary if judgements else "",
            "errors": errors,
            "chars": len(rendered.text),
            "truncated": rendered.truncated,
        }


def final_policy(
    verdict: str | None,
    rule_signals: list[Any],
    judge: dict[str, Any] | None,
    *,
    mode: str = "off",
    threshold: float = 0.5,
) -> tuple[str | None, str | None]:
    """Combine pipeline verdict, decisive graph rules and the judge.  Returns (verdict, reason).

    * Decisive rule signals (score >= 4) always end as malicious: they are
      directly observed attack behaviour, not opinions.
    * ``assist``: the judge may only raise benign -> malicious (p >= threshold).
    * ``primary``: the judge's verdict replaces the pipeline verdict.
    A failed judge (no samples) leaves the pipeline verdict unchanged.
    """
    decisive = [s for s in rule_signals if getattr(s, "score", 0) >= 4]
    if decisive:
        if verdict != "malicious":
            names = ", ".join(dict.fromkeys(s.name for s in decisive))
            return "malicious", f"v33 rules: {names}"
        return verdict, None
    if not judge or judge.get("p_malicious") is None or mode == "off":
        return verdict, None
    p = float(judge["p_malicious"])
    jv = "malicious" if p >= threshold else "benign"
    if mode == "assist":
        if verdict == "benign" and jv == "malicious":
            return "malicious", f"v33 judge p={p:.2f}"
        return verdict, None
    if mode == "primary" and jv != verdict:
        return jv, f"v33 judge p={p:.2f}"
    return verdict, None
