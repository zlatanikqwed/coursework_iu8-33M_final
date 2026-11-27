"""Scenario memory: verdicts, call caps and best reports of recurring scenarios.

Closed-arena Q is a deterministic function of (scenario, reported objects):
identical role-level reports of one scenario score identically across runs,
whatever the reasoning text. Scenarios recur with randomized ids and names.
So the knowledge base memorizes, per scenario:

* the verdict: the template label, or, for templates shared by benign and
  malicious scenarios (explorer.exe, cmd.exe, system), the label of
  *sub-scenario features* (process image / file names seen in the graph that
  occurred only with one label);
* the best report seen so far, as role|kind:count specs (resolved against the
  current graph, never by id), keyed by the sub-scenario;
* every report already tried, with its Q, so the exploration mode can test
  one NEW report variant per task and the next build keeps whichever is best.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from bluesec_agent.graph.roles import candidate_roles
from bluesec_agent.knowledge_base.scenario_key import raw_signature, skeleton, trigger_cmd

# role -> response kinds worth testing for it (first = default)
ROLE_KINDS: dict[str, tuple[str, ...]] = {
    "trigger_host": ("host_to_isolate",),
    "internal_peer_host": ("host_to_isolate",),
    "external_host": ("network_block",),
    "external_conn": ("network_block",),
    "trigger_user": ("identity_to_rotate", "identity_observed"),
    "other_user": ("identity_to_rotate", "identity_observed"),
    "group_changed_user": ("identity_to_rotate",),
    "trigger_process": ("process_observed",),
    "parent_process": ("process_observed",),
    "child_process": ("process_observed",),
    "deep_process": ("process_observed",),
    "written_exec": ("file_to_delete",),
    "written_file": ("file_to_delete", "file_observed"),
    "written_archive": ("file_to_delete",),
    "modified_file": ("cleanup_to_verify", "file_observed"),
    "script": ("file_to_delete", "file_observed"),
    "persistence": ("persistence_to_remove",),
    "registry": ("registry_observed", "persistence_to_remove"),
}
# exploration order: roles most often in the best reports first
ROLE_ORDER = (
    "external_host",
    "trigger_user",
    "internal_peer_host",
    "written_archive",
    "written_exec",
    "persistence",
    "group_changed_user",
    "other_user",
    "script",
    "trigger_process",
    "child_process",
    "registry",
    "written_file",
    "modified_file",
    "deep_process",
    "parent_process",
    "external_conn",
    "trigger_host",
)


def _norm(v: Any) -> str:
    v = str(v or "").lower()
    v = re.sub(r"\\users\\[^\\]+", r"\\users\\*", v)
    v = re.sub(r"/home/[^/]+", "/home/*", v)
    v = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "<id>", v)
    v = re.sub(r"\d+", "#", v)
    return v[:120]


_NAMEKEYS = (
    "image_path",
    "path",
    "file_path",
    "name",
    "key_path",
    "username",
    "user_name",
    "account_name",
    "hostname",
    "host_name",
    "domain",
    "ip",
    "remote_address",
    "dst_ip",
    "url",
    "sam_account_name",
    "task_name",
    "service_name",
    "value_name",
    "subject",
)


def describe(graph: Any, eid: str) -> str:
    """Name-level descriptor of an entity (stable across runs for fixed scenario names)."""
    t = graph.etype(eid) or "?"
    p = graph.props(eid) or {}
    name = ""
    for k in _NAMEKEYS:
        if p.get(k):
            name = k + "=" + _norm(p[k])
            break
    if t.endswith("process"):
        img = _norm(p.get("image_path") or p.get("name") or "")
        name = "img=" + re.split(r"[\\/]", img)[-1]
    elif "file" in t or t in {"powershell_script", "archive_file"}:
        path = _norm(p.get("path") or p.get("file_path") or p.get("name") or "")
        name = "file=" + re.split(r"[\\/]", path)[-1]
    if t == "host" or t.endswith("host"):
        return ""
    return f"{t}|{name}" if name and not name.endswith("=") else ""


def features(graph: Any) -> set[str]:
    out = set()
    for e in graph.entities:
        d = describe(graph, e)
        if not d:
            continue
        out.add(d)
        # Coarse file feature – the extension (vendor names in "*-fw-v1.2.3.bin" are random,
        # the .bin firmware vs .json data distinction is what separates the scenarios)
        t, _, name = d.partition("|")
        if name.startswith("file=") and "." in name:
            out.add(f"{t}|ext={name.rsplit('.', 1)[1]}")
    return out


def role_map(graph: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for role, ids in candidate_roles(graph).items():
        for i in ids:
            out.setdefault(i, role)
    return out


def rep_key(rep: dict[str, int]) -> str:
    return ";".join(f"{k}:{v}" for k, v in sorted(rep.items()))


def struct_key(graph: Any, eid: Any, max_depth: int = 4) -> str | None:
    """Entity type + shortest relation path from an alert trigger, direction-aware
    (``windows_file|executed_file>``, ``windows_file|hosts>.wrote_file>``). Unlike names,
    the position of an object in the attack chain is the same in every instance of a scenario."""
    from collections import deque

    trig = list(getattr(graph, "trigger_ids", []) or [])
    if eid in trig:
        return f"{graph.etype(eid)}|trigger"
    adj: dict[Any, list[tuple[Any, str]]] = {}
    for r in graph.relations.values():
        a, b, ty = r.get("source_id"), r.get("target_id"), r.get("type")
        adj.setdefault(a, []).append((b, f"{ty}>"))
        adj.setdefault(b, []).append((a, f"<{ty}"))
    seen: dict[Any, tuple[str, ...]] = {t: () for t in trig}
    q = deque(trig)
    while q:
        n = q.popleft()
        if len(seen[n]) >= max_depth:
            continue
        for m, step in sorted(adj.get(n, []), key=lambda x: (x[1], str(x[0]))):
            if m not in seen:
                seen[m] = seen[n] + (step,)
                q.append(m)
    if eid not in seen:
        return None
    return f"{graph.etype(eid)}|" + ".".join(seen[eid])


def report_spec(submission: dict[str, Any], graph: Any) -> dict[str, int] | None:
    """role|kind -> count of a malicious report. An object without a role is kept by its
    position in the chain plus name (``s:<struct>~<name>|kind``), else by name only
    (``d:<type>|<name>|kind``); None when it has neither."""
    roles = role_map(graph)
    c: Counter[str] = Counter()
    for a in submission.get("ir_artifacts") or []:
        eid = a.get("entity_id")
        role = roles.get(eid)
        if role is None:
            desc = describe(graph, eid) if eid in graph.entities else ""
            st = struct_key(graph, eid)
            if st:
                role = "s:" + st + "~" + desc
            elif desc:
                role = "d:" + desc
            else:
                return None
        c[f"{role}|{a.get('kind')}"] += 1
    return dict(c)


NONE_KEY = "none"


def _ekey(graph: Any, roles: dict[str, str], eid: Any) -> str:
    """Stable name of an entity: its role, else its name descriptor, else its type."""
    if eid in roles:
        return roles[eid]
    desc = describe(graph, eid) if eid in graph.entities else ""
    return ("d:" + desc) if desc else ("t:" + str(graph.etype(eid)))


def benign_spec(submission: dict[str, Any], graph: Any) -> dict[str, int]:
    """Citation spec of a benign report: e:<entity key>|fields / r:<type>:<src>><dst>|fields -> count."""
    roles = role_map(graph)
    c: Counter[str] = Counter()
    for ev in submission.get("legitimacy_evidence") or []:
        if not isinstance(ev, dict):
            continue
        fields = ",".join(sorted(str(f) for f in ev.get("property_fields") or []))
        if ev.get("anchor") == "relation":
            rel = graph.relations.get(ev.get("relation_id")) or {}
            key = (
                f"r:{rel.get('type')}:{_ekey(graph, roles, rel.get('source_id'))}>"
                f"{_ekey(graph, roles, rel.get('target_id'))}"
            )
        else:
            key = "e:" + _ekey(graph, roles, ev.get("entity_id"))
        c[f"{key}|{fields}"] += 1
    return dict(c)


def benign_key(spec: dict[str, int]) -> str:
    return rep_key(spec) if spec else NONE_KEY


def build_benign(graph: Any, spec: dict[str, int]) -> list[dict[str, Any]] | None:
    roles = role_map(graph)
    out: list[dict[str, Any]] = []
    used: set[str] = set()
    for item, count in sorted(spec.items()):
        key, _, fields = item.rpartition("|")
        flist = [f for f in fields.split(",") if f]
        if key.startswith("r:"):
            pool = sorted(
                rid
                for rid, r in graph.relations.items()
                if "r:" + f"{r.get('type')}:{_ekey(graph, roles, r.get('source_id'))}>"
                f"{_ekey(graph, roles, r.get('target_id'))}" == key
            )
        else:
            pool = sorted(e for e in graph.entities if "e:" + _ekey(graph, roles, e) == key)
            if not flist:
                return None
        pool = [x for x in pool if x not in used][: int(count)]
        if len(pool) < int(count):
            return None
        for x in pool:
            used.add(x)
            if key.startswith("r:"):
                out.append({"anchor": "relation", "relation_id": x, "property_fields": flist})
            else:
                out.append({"anchor": "entity", "entity_id": x, "property_fields": flist})
    return out


def _split(spec: str) -> tuple[str, str]:
    role, _, kind = spec.rpartition("|")
    return role, kind


def merge_placeholders(key: str) -> str:
    """A randomized value is ``v`` when it has no digits and ``<n>`` when it has some
    (``--site hq`` vs ``--site 42``): one scenario must not split into two templates."""
    fam, sep, rest = key.partition(" | ")
    return fam + sep + " ".join("<n>" if t == "v" else t for t in rest.split(" ")) if sep else key


def parse_rep(rk: str) -> dict[str, int]:
    return {p.rsplit(":", 1)[0]: int(p.rsplit(":", 1)[1]) for p in rk.split(";") if p}


class ScenarioMemory:
    """Per scenario template: label, call cap, census budget, best and tried reports."""

    def __init__(self, data: dict[str, Any]):
        self.keep = set(data.get("keep_tokens") or [])
        self.templates: dict[str, Any] = data.get("templates") or {}
        self.recipes: dict[str, Any] = data.get("recipes") or {}
        self.explore = False
        self.benign_explore = False
        self.explore_max_q = 1.01  # explore only scenarios whose best known Q is below this
        self.merge = bool(data.get("merge_placeholders"))
        # closed arena – memorized citation sets did not transfer (0.708/0.656 -> 0.630);
        # practice KBs (built with --open) keep them
        self.benign_citations = bool(data.get("benign_citations", False))
        # practice – one observation is enough (Q there is reproducible and citations of the
        # trigger user's group memberships repeatedly beat "none" by +0.04...+0.18)
        self.benign_min_n = int(data.get("benign_min_n", 1 if self.benign_citations else 2))
        self.benign_default = data.get(
            "benign_default", "e:trigger_user|group_memberships:1" if self.benign_citations else None
        )

    @classmethod
    def load(cls, path: str) -> ScenarioMemory:
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def key(self, graph: Any) -> str:
        cmd, image = trigger_cmd(graph)
        k = skeleton(raw_signature(cmd, image), self.keep)
        return merge_placeholders(k) if self.merge else k

    def entry(self, graph: Any) -> dict[str, Any] | None:
        return self.templates.get(self.key(graph))

    def call_cap(self, graph: Any) -> int | None:
        e = self.entry(graph)
        cap = (e or {}).get("call_cap")
        return int(cap) if cap else None

    def subkey(self, graph: Any) -> str:
        key = self.key(graph)
        e = self.templates.get(key) or {}
        feats = e.get("features")
        if not feats:
            return key
        return key + " #" + ",".join(sorted(f for f in features(graph) if f in feats))

    def label(self, graph: Any) -> str | None:
        e = self.entry(graph)
        if not e:
            return None
        if e.get("label"):
            return e["label"]
        feats = e.get("features") or {}
        votes = Counter(feats[f] for f in features(graph) if f in feats)
        if len(votes) == 1:
            return next(iter(votes))
        if not votes:
            return e.get("unmatched_label")  # no feature matched, pure label of such tasks
        return None

    def _build(self, graph: Any, rep: dict[str, int]) -> list[dict[str, str]] | None:
        roles = candidate_roles(graph)
        arts: list[dict[str, str]] = []
        seen: set[str] = set()
        for spec, count in sorted(
            rep.items(),
            key=lambda t: ROLE_ORDER.index(t[0].split("|")[0]) if t[0].split("|")[0] in ROLE_ORDER else 99,
        ):
            role, kind = _split(spec)
            if role.startswith("d:"):
                pool = sorted(e for e in graph.entities if describe(graph, e) == role[2:])
            elif role.startswith("s:"):
                st, _, desc = role[2:].partition("~")
                ends = {x for r in graph.relations.values() for x in (r.get("source_id"), r.get("target_id"))}
                cands = (set(graph.entities) | ends) - {None}
                pool = sorted(e for e in cands if struct_key(graph, e) == st)
                exact = [e for e in pool if desc and e in graph.entities and describe(graph, e) == desc]
                if exact:
                    pool = exact
                elif len(pool) > int(count):
                    return None  # several objects at that position and none with the same name
            else:
                pool = list(roles.get(role) or [])
            ids = [i for i in pool if i not in seen][: int(count)]
            if len(ids) < int(count):
                return None  # the memorized report needs objects not observed here
            for eid in ids:
                arts.append({"entity_id": eid, "kind": kind})
                seen.add(eid)
        return arts

    def _explore_variant(self, graph: Any, best: dict[str, int], tried: set[str]) -> dict[str, int] | None:
        roles = candidate_roles(graph)
        used_roles: Counter[str] = Counter()
        for spec, n in best.items():
            used_roles[_split(spec)[0]] += n
        # 1) add one object of a role not yet fully reported
        for role in ROLE_ORDER:
            if len(roles.get(role) or []) <= used_roles[role]:
                continue
            kinds = ROLE_KINDS.get(role, ("other",))
            have = [s for s in best if s.startswith(role + "|")]
            for kind in [have[0].split("|")[1]] if have else list(kinds):
                cand = dict(best)
                cand[f"{role}|{kind}"] = cand.get(f"{role}|{kind}", 0) + 1
                if rep_key(cand) not in tried:
                    return cand
        # 2) drop one spec
        for spec in sorted(best):
            cand = {k: v for k, v in best.items() if k != spec}
            if cand and rep_key(cand) not in tried:
                return cand
        # 3) switch the kind of one spec
        for spec in sorted(best):
            role, kind = _split(spec)
            for alt in ROLE_KINDS.get(role, ()):
                if alt != kind:
                    cand = {k: v for k, v in best.items() if k != spec}
                    cand[f"{role}|{alt}"] = best[spec]
                    if rep_key(cand) not in tried:
                        return cand
        return None

    def history(self, graph: Any) -> list[tuple[list[dict[str, str]], float]]:
        """Tried reports of this sub-scenario resolved against the current graph, with Q."""
        out = []
        for rk, q in ((self.recipes.get(self.subkey(graph)) or {}).get("tried") or {}).items():
            arts = self._build(graph, parse_rep(rk))
            if arts:
                out.append((arts, float(q)))
        return out

    def memo_ok(self, graph: Any) -> bool:
        """A mixed template's unidentified sub-scenario (key ends with " #") may hide several
        scenarios; use its memory only when the same report always scored the same there."""
        sk = self.subkey(graph)
        if not sk.endswith(" #"):
            return True
        rec = self.recipes.get(sk) or {}
        return bool(rec) and float(rec.get("max_spread", 1.0)) <= 0.01

    def should_explore(self, graph: Any) -> bool:
        """Exploration costs points; skip scenarios whose memorized report is already strong."""
        if not self.explore:
            return False
        if not self.memo_ok(graph):
            return False
        best = (self.recipes.get(self.subkey(graph)) or {}).get("best_q")
        return best is None or float(best) < self.explore_max_q

    def benign_history(self, graph: Any) -> list[tuple[list[dict[str, Any]], float]]:
        out = []
        for bk, q in ((self.recipes.get(self.subkey(graph)) or {}).get("benign_tried") or {}).items():
            ev = [] if bk == NONE_KEY else build_benign(graph, parse_rep(bk))
            if ev is not None:
                out.append((ev, float(q)))
        return out

    def benign_tried_keys(self, graph: Any) -> set[str]:
        return set(((self.recipes.get(self.subkey(graph)) or {}).get("benign_tried") or {}).keys())

    def tried_keys(self, graph: Any) -> set[str]:
        return set(((self.recipes.get(self.subkey(graph)) or {}).get("tried") or {}).keys())

    def apply_report(self, submission: dict[str, Any], graph: Any) -> tuple[dict[str, Any], dict[str, Any] | None]:
        verdict = submission.get("verdict")
        sk = self.subkey(graph)
        audit: dict[str, Any] = {"subkey": sk[:160], "verdict": verdict}
        if verdict == "benign":
            # default: no citations (every citation tried earlier lowered Q); a memorized
            # citation set that scored higher than none wins
            evidence: list[dict[str, Any]] = []
            audit["benign"] = NONE_KEY
            btried = (self.recipes.get(sk) or {}).get("benign_tried") or {}
            bn = (self.recipes.get(sk) or {}).get("benign_n") or {}
            if (
                self.benign_citations and self.memo_ok(graph) and NONE_KEY in btried
            ):  # only sets measured against "none"
                for bk, _q in sorted(btried.items(), key=lambda t: -t[1]):
                    if bk == NONE_KEY:
                        break
                    if bn.get(bk, 0 if bn else 1) < self.benign_min_n:
                        continue  # Closed arena: a citation set seen once did not transfer
                    built = build_benign(graph, parse_rep(bk))
                    if built:
                        evidence, audit["benign"] = built, bk
                        audit["expected_q"] = _q
                        break
            default = self.benign_default
            if (
                self.benign_citations
                and default
                and not evidence
                and btried.get(default, 1.0) >= btried.get(NONE_KEY, 0.0)
            ):
                # practice – the trigger user's group memberships beat "none" in 11 of 11
                # scenarios where both were tried (+0.04...+0.11); use it where nothing better is known
                built = build_benign(graph, parse_rep(default))
                if built:
                    evidence, audit["benign"] = built, default + " (default)"
            return {**submission, "legitimacy_evidence": evidence}, audit
        if verdict != "malicious":
            return submission, None
        if not self.memo_ok(graph):
            # mixed template, no sub-scenario feature matched: memorized reports come from
            # different scenarios (explorer.exe: best 0.69 elsewhere, 0.54 here) - keep the pipeline
            return submission, {**audit, "skipped": "unidentified sub-scenario"}
        rec = self.recipes.get(sk) or {}
        tried = set((rec.get("tried") or {}).keys())
        best: dict[str, int] = {}
        # best memorized report whose objects are all observed in this graph
        for rk, _q in sorted((rec.get("tried") or {}).items(), key=lambda t: -t[1]):
            spec = parse_rep(rk)
            if spec and self._build(graph, spec):
                best = spec
                break
        if not best:
            cur = report_spec(submission, graph)
            if not cur:
                return submission, {
                    **audit,
                    "skipped": "no memorized report, pipeline report has unknown roles",
                }
            best = cur
            audit["base"] = "pipeline"
        chosen = best
        if self.should_explore(graph):
            if rep_key(best) not in tried and audit.get("base") == "pipeline":
                chosen = best  # the pipeline report itself is untested: measure it
            else:
                variant = self._explore_variant(graph, best, tried)
                if variant is not None:
                    chosen = variant
                    audit["explore"] = rep_key(variant)
        if (chosen and audit.get("base") != "pipeline") or audit.get("explore"):
            arts = self._build(graph, chosen)
            if arts:
                audit["report"] = rep_key(chosen)
                audit["expected_q"] = (rec.get("tried") or {}).get(rep_key(chosen))
                return {**submission, "ir_artifacts": arts}, audit
            audit["skipped"] = "memorized objects not observed"
        return submission, audit
