"""Ranking of unexplored graph objects by expected information gain."""

from __future__ import annotations

import re
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any

RELATION_TOPICS = (
    ("origin", re.compile(r"spawn|parent|created_process|launched|started|initiated|execute", re.I)),
    ("impact", re.compile(r"wrote|write|read|delete|rename|modif|file|registry|changed", re.I)),
    ("communications", re.compile(r"connect|dns|http|network|socket|listen|accept", re.I)),
    ("identity", re.compile(r"auth|logon|user|identity|group|ticket|credential|member|privilege", re.I)),
    ("persistence", re.compile(r"task|service|autorun|wmi|scheduled|persist", re.I)),
)

ENTITY_TOPICS = {
    "windows_process": "execution",
    "linux_process": "execution",
    "powershell_script": "execution",
    "powershell_cmdlet_invocation": "execution",
    "windows_file": "impact",
    "linux_file": "impact",
    "archive_file": "impact",
    "network_connection": "communications",
    "dns_query": "communications",
    "windows_user": "identity",
    "linux_user": "identity",
    "ad_object": "identity",
    "kerberos_ticket": "identity",
    "scheduled_task": "persistence",
    "windows_service": "persistence",
    "registry_key": "persistence",
    "registry_value": "persistence",
    "host": "environment",
}

BEHAVIOUR_FIELDS = (
    "cmdline",
    "command",
    "script_text",
    "script_block_text",
    "arguments",
    "command_line_decoded",
    "cmdline_decoded",
    "script_text_decoded",
    "operation",
    "action",
    "path",
    "target_path",
    "dst_ip",
    "dst_port",
    "remote_ip",
    "remote_port",
    "query",
    "task_name",
    "value_data",
    "parent_image",
    "user",
    "account",
    "target_user",
    "write_mode",
)

QUESTIONS = {
    "origin": "What caused the alerted action, and which parent or initiator can actually be observed?",
    "execution": "What command or script actually ran, and which child effects followed it?",
    "impact": "What files, settings or data were read or modified, by which process?",
    "communications": "Which process communicated with which peer, in what direction and to what end?",
    "identity": "Which identity performed the action and what authorization can the graph substantiate?",
    "persistence": "Did the action establish a recurring mechanism, and is it tied to the alert?",
}


@dataclass(frozen=True)
class RankedCandidate:
    identifier: str
    score: int
    question: str
    description: str
    tool: str = "get_relation"


class FrontierRanking:
    """Coverage of causal topics and the next most informative lookups."""

    @staticmethod
    def consequence_weight(relation_type: str) -> int:
        """How much does the event change the observed world?

        Generic event semantics, not process names, attack signatures or
        expected benchmark verdicts. Higher-value events deserve inspection
        ahead of routine process ancestry and host inventory relations.
        """
        kind = relation_type.lower()
        if kind in {"hosts", "runs_process", "member_of", "belongs_to"}:
            return 0
        if re.search(r"delete|remov|modif|writ|wrot|set_|chang|grant|revoke|encrypt|rename", kind):
            return 6
        if re.search(r"process_creat|process_spawn|spawned_process", kind):
            return 4
        if re.search(r"creat|add|access|dump|read|execut|logon|auth", kind):
            return 5
        if re.search(r"spawn|launch|process_creat", kind):
            return 4
        if re.search(r"connect|accept|dns|network|listen", kind):
            return 3
        return 2

    @staticmethod
    def is_directory_mutation(relation_type: str) -> bool:
        kind = relation_type.lower()
        # Different from mere LDAP traffic: changes to an identity, group or
        # policy object warrant opening their real endpoint.
        return bool(
            re.search(r"group|delegat|permission|privilege|acl|ad_object|attribute", kind)
            and re.search(r"add|remov|set|grant|revok|writ|chang|modif|updat|open", kind)
        )

    @staticmethod
    def relation_topic(relation_type: str) -> str:
        for topic, pattern in RELATION_TOPICS:
            if pattern.search(relation_type):
                return topic
        return "other"

    @staticmethod
    def entity_topic(entity_type: str) -> str:
        return ENTITY_TOPICS.get(entity_type, "other")

    def topics(self, memory: Any) -> Counter[str]:
        """Count actual collected evidence, not inference from an alert title."""
        counts: Counter[str] = Counter()
        for node in memory.observed_nodes.values():
            if not isinstance(node, dict):
                continue
            kind = str(node.get("type", ""))
            topic = self.entity_topic(kind)
            if topic not in {"environment", "other"}:
                counts[topic] += 1
        for typ, _, _ in memory.graph_edges.values():
            topic = self.relation_topic(typ)
            if topic != "other":
                counts[topic] += 1
        return counts

    @staticmethod
    def causal_distance(memory: Any) -> dict[str, int]:
        """Compute real shortest paths from alert entities (without inventing edges)."""
        neighbors: dict[str, set[str]] = {}
        for _, src, dst in memory.graph_edges.values():
            neighbors.setdefault(src, set()).add(dst)
            neighbors.setdefault(dst, set()).add(src)
        start = set(memory.focus_ids) or set(memory.trigger_ids & set(memory.entity_types))
        distances = {i: 0 for i in start}
        q = deque(start)
        while q:
            node = q.popleft()
            if distances[node] >= 4:
                continue
            # Never use a domain host/user as the intermediate hop for a
            # causal path: nearly every enterprise event shares those hubs.
            if ENTITY_TOPICS.get(memory.entity_types.get(node, "")) in {"identity", "environment"}:
                continue
            for target in neighbors.get(node, ()):
                if target not in distances:
                    distances[target] = distances[node] + 1
                    q.append(target)
        return distances

    def rank_frontier(self, memory: Any) -> list[RankedCandidate]:
        """Rank unexplored *known* ids by question relevance, diversity and cost.

        A relation-id has no known type before get_relation; we do not pretend
        otherwise. Owner/direction/encounter order are the only usable priors.
        """
        dist = self.causal_distance(memory)
        explored_per_owner = Counter(
            owner[0] for rid, owner in memory.relation_owner.items() if rid in memory.fetched_ids
        )
        exposure = Counter(owner[0] for rid, owner in memory.relation_owner.items() if rid not in memory.fetched_ids)
        counts = self.topics(memory)
        # The endpoints of a tool-confirmed relation are entity IDs. Prior v5
        # discarded them unless their type had already been fetched, producing
        # "relation roulette" instead of following a concrete causal effect.
        endpoints: dict[str, list[tuple[str, str, str]]] = {}
        for rid, (rel_type, src, dst) in memory.graph_edges.items():
            endpoints.setdefault(src, []).append((rid, rel_type, dst))
            endpoints.setdefault(dst, []).append((rid, rel_type, src))
        # A directory mutation may terminate at a user/group entity rather than
        # an ad_object entity. Once that participant is opened, its ad_object_id
        # is the precise object to query — not an unrelated host's AD id.
        directory_subjects: dict[str, tuple[str, str]] = {}
        for rid, (kind, src, dst) in memory.graph_edges.items():
            if not self.is_directory_mutation(kind):
                continue
            for target in (src, dst):
                node = memory.observed_nodes.get(target) or {}
                props = node.get("properties") or {}
                if isinstance(props, dict) and isinstance(props.get("ad_object_id"), str):
                    directory_subjects[props["ad_object_id"]] = (kind, target)
        ranked: list[RankedCandidate] = []
        for identifier in memory.known_ids:
            if identifier in memory.fetched_ids:
                continue
            owner = memory.relation_owner.get(identifier)
            if owner is not None:
                owner_id, owner_type, direction = owner
                if owner_type in {"host", "windows_user", "linux_user", "ad_object"}:
                    continue
                if explored_per_owner[owner_id] >= self.per_owner_limit:
                    continue
                # Distance is through *observed* relations, not guessed UUID order.
                d = dist.get(owner_id, 4)
                owner_topic = self.entity_topic(owner_type)
                if owner_topic in {"other", "environment"}:
                    owner_topic = "execution"
                topic = (
                    "origin" if direction == "incoming" else ("impact" if owner_topic == "execution" else owner_topic)
                )
                priority = 110 - 19 * d - explored_per_owner[owner_id] * 11
                priority += 12 if direction == "incoming" and counts["origin"] == 0 else 0
                priority += 9 if direction == "outgoing" and not counts["impact"] else 0
                if explored_per_owner[owner_id] >= 3 and len(memory.calls_made) >= 10:
                    priority -= 15  # favor following an effect rather than enumerating one process
                priority -= min(14, max(0, exposure[owner_id] - 12))
                desc = f"relation ({direction}) of {memory.index.get(owner_id, owner_type)[:96]}"
                tool = "get_relation"
            elif identifier in endpoints and identifier not in memory.relation_ids:
                # Follow actual endpoints of high-value events. An AD object
                # requires get_ad_object_info, not generic graph get_entity.
                related = sorted(
                    endpoints[identifier],
                    key=lambda item: (-self.consequence_weight(item[1]), dist.get(item[2], 4), item[0]),
                )
                rid, rel_type, neighbor = related[0]
                d = min(dist.get(identifier, 4), dist.get(neighbor, 4) + 1)
                topic = self.relation_topic(rel_type)
                priority = 126 - 18 * d + self.consequence_weight(rel_type) * 5
                if rel_type in {"hosts", "member_of", "runs_process"}:
                    priority -= 50  # generic directory/system hubs are low yield
                is_ad = identifier in memory.ad_object_ids or memory.entity_types.get(identifier) == "ad_object"
                if is_ad and self.is_directory_mutation(rel_type):
                    priority += 22
                    tool = "get_ad_object_info"
                elif is_ad:
                    # Ordinary host/domain inventory is not a reason to open an AD object.
                    continue
                else:
                    tool = "get_entity"
                desc = f"EVENT endpoint of observed {rel_type} from {neighbor[:12]} (edge {rid[:12]})"
            elif identifier in directory_subjects:
                kind, subject = directory_subjects[identifier]
                priority = 143 - 17 * dist.get(subject, 3)
                topic = "identity"
                desc = f"AD OBJECT of {subject[:12]} changed in observed {kind}"
                tool = "get_ad_object_info"
            elif identifier in memory.ad_object_ids:
                # Host AD identifiers without any observed directory operation
                # are not relevant leads.
                continue
            elif identifier in memory.entity_types:
                node_type = memory.entity_types[identifier]
                if node_type in {"host", "windows_user", "linux_user", "ad_object"}:
                    continue
                observed = memory.observed_nodes.get(identifier, {})
                # The initial alert often gives properties but not the relation
                # index. Re-fetch only when the link inventory is still unknown.
                if isinstance(observed.get("relation_ids"), dict):
                    continue
                topic = self.entity_topic(node_type)
                priority = 85 - 19 * dist.get(identifier, 4)
                desc = memory.index.get(identifier, "known entity")[:110]
                tool = "get_entity"
            else:
                # An unknown UUID from text is not a safe plan without a type.
                continue
            if identifier in memory.relation_ids and memory.relation_types.get(identifier) == "hosts":
                continue
            if identifier in memory.rejected_ids:
                continue
            order = memory.discovery_order.get(identifier, 999_999)
            # More recent identifiers do not automatically win; encounter order
            # only breaks close scores.
            priority -= min(order // 60, 8)
            question = QUESTIONS.get(topic, QUESTIONS["execution"])
            if identifier in endpoints and tool in {"get_entity", "get_ad_object_info"}:
                question = (
                    "Inspect the actual entity at this confirmed event endpoint. "
                    "What did it do, and what evidence explains its role in the alert?"
                )
            ranked.append(RankedCandidate(identifier, priority, question, desc, tool))
        ranked.sort(key=lambda c: (-c.score, memory.discovery_order.get(c.identifier, 999_999), c.identifier))
        # Preserve diversity across relation owners; a long list from one node
        # must not crowd out a different causal branch.
        selected: list[RankedCandidate] = []
        owner_count: Counter[str] = Counter()
        for c in ranked:
            owner = memory.relation_owner.get(c.identifier, (c.identifier,))[0]
            if owner_count[owner] >= 4:
                continue
            selected.append(c)
            owner_count[owner] += 1
            if len(selected) >= self.frontier_limit:
                break
        return selected

    def readiness(self, memory: Any, *, steps_used: int) -> tuple[bool, str]:
        """Evidence-based go/no-go gate for a compact final review.

        Hard minimum investigation depth is a guardrail, NOT a time-based verdict.
        Unopened endpoint of a high-effect event means we do not know the effect,
        so exploration continues. This stage never assigns attack labels.
        """
        if steps_used < 13:
            return False, "insufficient investigation depth"
        dist = self.causal_distance(memory)
        effects = [
            (kind, src, dst)
            for kind, src, dst in memory.graph_edges.values()
            if self.consequence_weight(kind) >= 4 and min(dist.get(src, 5), dist.get(dst, 5)) <= 2
        ]
        if len(effects) < 3:
            return False, "too few confirmed causal effects"
        types = self.topics(memory)
        if sum(bool(types[k]) for k in ("origin", "impact", "communications", "identity", "persistence")) < 2:
            return False, "missing independent evidence dimensions"
        pending: set[str] = set()
        for kind, src, dst in effects:
            if self.consequence_weight(kind) < 5:
                continue
            for node in (src, dst):
                if (
                    node not in memory.fetched_ids
                    and node not in memory.relation_ids
                    and memory.entity_types.get(node) not in {"host", "windows_user", "linux_user"}
                ):
                    # A missing endpoint can be a literal ID without a known type;
                    # resolve before claiming to have explained the observed action.
                    pending.add(node)
        if pending:
            return False, f"{len(pending)} effect participants not opened"
        return True, (f"{len(effects)} causal effects corroborated; no unexamined high-consequence endpoints")
