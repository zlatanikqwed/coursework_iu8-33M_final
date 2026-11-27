"""Offline stand-ins for the competition arena and the LLM providers.

A ``World`` replays what a recorded trajectory revealed about one task's graph;
the fake models reply deterministically from a hash of the request, so a test
run is reproducible and needs no network.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from types import SimpleNamespace
from typing import Any

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()


# ----------------------------------------------------------------------------- arena
class World:
    """Everything one recorded trajectory revealed about the task's graph."""

    def __init__(self, task_id: str, observation: dict, entities: dict, relations: dict, recorded: dict):
        self.task_id, self.observation = task_id, observation
        self.entities, self.relations, self.recorded = entities, relations, recorded

    # -- emulated tools
    def get_entity(self, eid: str) -> Any:
        ent = self.entities.get(eid)
        if ent is None:
            return {"error": f"entity {eid} not found"}
        out = dict(ent)
        if "relation_ids" not in out:
            out["relation_ids"] = {
                "incoming": sorted(r for r, v in self.relations.items() if v.get("target_id") == eid),
                "outgoing": sorted(r for r, v in self.relations.items() if v.get("source_id") == eid),
            }
        return out

    def get_relation(self, rid: str) -> Any:
        return self.relations.get(rid) or {"error": f"relation {rid} not found"}

    def search(self, args: dict) -> Any:
        q = str(args.get("query") or "").casefold()
        scope = args.get("scope") or {}
        page = int(args.get("page_id") or 1)
        hits = []
        for kind, pool in (("entity", self.entities), ("relation", self.relations)):
            if scope.get("kind") and scope["kind"] != kind:
                continue
            for oid in sorted(pool):
                obj = pool[oid]
                if scope.get("type") and obj.get("type") != scope["type"]:
                    continue
                if q and q not in json.dumps(obj, ensure_ascii=False).casefold():
                    continue
                hits.append({**{k: v for k, v in obj.items() if k != "relation_ids"}, "kind": kind})
        chunk = hits[(page - 1) * 10 : page * 10]
        return {"current_page_id": page, "next_page_id": page + 1 if len(hits) > page * 10 else None, "results": chunk}

    def answer(self, tool: str, args: dict) -> Any:
        key = digest([tool, {k: v for k, v in args.items() if k != "reasoning"}])
        if key in self.recorded:
            return self.recorded[key]
        if tool == "get_entity":
            return self.get_entity(str(args.get("entity_id")))
        if tool == "get_relation":
            return self.get_relation(str(args.get("relation_id")))
        if tool == "search":
            return self.search(args)
        return {"error": f"{tool} unavailable offline"}


class FakeSession:
    def __init__(self, world: World, log: list):
        self.world, self.log = world, log
        self.task_id = world.task_id
        self.task = SimpleNamespace(observation=world.observation, task_id=world.task_id)
        self.finished = False

    async def call_tool(self, tool_name: str, arguments: dict) -> Any:
        from bluesec1_client import TaskResult, ToolCallResult

        self.log.append({"call": tool_name, "args": arguments})
        if tool_name == "finish_investigation":
            self.finished = True
            return ToolCallResult(
                task_id=self.task_id,
                tool_name=tool_name,
                observation={"last_tool_result": "Report accepted"},
                terminated=True,
                info={"tool_status": "ok", "tool_args": arguments},
                task_result=TaskResult(task_id=self.task_id, completion_reason="terminated", tool_calls=len(self.log)),
            )
        result = self.world.answer(tool_name, arguments)
        return ToolCallResult(
            task_id=self.task_id, tool_name=tool_name, observation={}, info={"tool_result": result, "tool_status": "ok"}
        )

    async def abort_task(self, *, error_message: str | None = None) -> Any:
        from bluesec1_client import TaskResult

        self.log.append({"abort": (error_message or "")[:80]})
        return TaskResult(task_id=self.task_id, completion_reason="aborted")


class FakeClient:
    def __init__(self, worlds: list[World], log: dict):
        self.run = SimpleNamespace(run_id="test-run")
        self._worlds = list(worlds)
        self.log = log

    async def start_task(self) -> FakeSession | None:
        if not self._worlds:
            return None
        w = self._worlds.pop(0)
        return FakeSession(w, self.log.setdefault(w.task_id, []))


# ----------------------------------------------------------------------------- models
KINDS = [
    "host_to_isolate",
    "identity_to_rotate",
    "file_to_delete",
    "process_observed",
    "network_block",
    "persistence_to_remove",
    "file_observed",
    "identity_observed",
]


class FakeStepLLM:
    """Deterministic structured-step model: the reply is a pure function of the request."""

    def __init__(self, salt: str, log: list, next_step_cls: Any, error_cls: Any, fail_every: int = 0):
        self.salt, self.log, self.fail_every = salt, log, fail_every
        self.NextStep, self.Error = next_step_cls, error_cls
        self.model = f"fake-{salt}"
        self._client = None

    async def next_step(self, messages: list[dict], *, finish_only: bool = False):
        h = digest([self.salt, messages, finish_only])
        self.log.append({"llm": self.salt, "req": h, "finish_only": finish_only})
        n = int(h[:8], 16)
        if self.fail_every and n % self.fail_every == 0:
            raise self.Error("fake schema failure")
        text = json.dumps(messages, ensure_ascii=False)
        ids = list(dict.fromkeys(UUID.findall(text)))
        if not finish_only and n % 5 == 0 and ids:
            fn = {"tool": "get_entity", "entity_id": ids[n % len(ids)], "reasoning": "fake lookup"}
        elif n % 3 == 0:
            ev = [
                {"anchor": "entity", "entity_id": ids[(n + i) % len(ids)], "property_fields": ["path"]}
                for i in range(min(2, len(ids)))
            ]
            fn = {
                "tool": "finish_investigation",
                "submission": {"verdict": "benign", "legitimacy_evidence": ev, "reasoning": "fake benign"},
            }
        else:
            arts = [
                {"entity_id": ids[(n + i) % len(ids)], "kind": KINDS[(n + i) % len(KINDS)]}
                for i in range(min(3, len(ids)))
            ]
            fn = {
                "tool": "finish_investigation",
                "submission": {"verdict": "malicious", "ir_artifacts": arts, "reasoning": "fake malicious"},
            }
        return self.NextStep.model_validate(
            {
                "current_state": f"fake state {h[:6]}",
                "plan_remaining_steps_brief": ["fake plan"],
                "task_completed": fn["tool"] == "finish_investigation",
                "function": fn,
            }
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None


class FakeJudge:
    model = "fake-judge"

    def __init__(self, log: list):
        self.log = log

    async def judge(self, alert: str, entities: list, rels: list, trig: list) -> dict:
        h = digest(["judge", alert, entities, rels, trig])
        self.log.append({"judge": h})
        p = int(h[:4], 16) / 0xFFFF
        attack = [e.get("id") for e in entities[:2] if isinstance(e, dict)]
        return {
            "verdict": "malicious" if p >= 0.8 else "benign",
            "p_malicious": p,
            "samples": 1,
            "sample_verdicts": ["x"],
            "attack_ids": attack,
            "errors": [],
        }


class FakeChatClient:
    """OpenAI-like raw client for the report proposer (explore mode)."""

    def __init__(self, log: list):
        self.log = log
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    async def _create(self, **kw):
        h = digest(["chat", kw.get("messages")])
        self.log.append({"chat": h})
        text = json.dumps(kw.get("messages"), ensure_ascii=False)
        aliases = list(dict.fromkeys(re.findall(r"\bE\d+\b", text)))[:3]
        body = {
            "hypothesis": "fake",
            "report": [{"id": a, "kind": KINDS[i]} for i, a in enumerate(aliases)],
            "evidence": [{"id": a, "fields": ["path"]} for a in aliases[:1]],
        }
        await asyncio.sleep(0)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(body)))])


def load_worlds(path) -> list[World]:
    with open(path, encoding="utf-8") as fh:
        return [World(**w) for w in json.load(fh)]
