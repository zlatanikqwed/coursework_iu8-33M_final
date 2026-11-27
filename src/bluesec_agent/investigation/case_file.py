"""Compact, verified case-file texts built from the live evidence graph."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from bluesec_agent.investigation.frontier import BEHAVIOUR_FIELDS, QUESTIONS


class CaseFileWriter:
    """Evidence digests, action ledgers and review dossiers for the model prompts."""

    def evidence_digest(self, memory: Any, *, limit: int = 13) -> str:
        """Citable observations near the incident, avoiding the generic host hub."""
        distances = self.causal_distance(memory)
        evidence = []
        for nid, node in memory.observed_nodes.items():
            if nid in memory.relation_ids or node.get("type") == "host":
                continue
            props = node.get("properties") or {}
            if not isinstance(props, dict):
                continue
            # Distinguish evidence of execution/effect from low-value identity
            # metadata. Keep decoded payloads and operational fields prominent.
            actions = (
                "script_text_decoded",
                "cmdline_decoded",
                "script_block_text",
                "script_text",
                "command_line_decoded",
                "command",
                "cmdline",
                "operation",
                "action",
                "value_data",
                "target_path",
                "dst_ip",
                "path",
                "task_name",
            )
            selected = [k for k in actions if props.get(k) is not None]
            selected += [k for k in BEHAVIOUR_FIELDS if props.get(k) is not None and k not in selected]
            if not selected:
                continue
            fields = [f"{field}={str(props[field])[:300]}" for field in selected[:5]]
            d = distances.get(nid, 5)
            importance = (
                0
                if any(
                    k in selected
                    for k in (
                        "script_text_decoded",
                        "cmdline_decoded",
                        "script_text",
                        "script_block_text",
                        "operation",
                        "action",
                        "value_data",
                    )
                )
                else 1
            )
            priority = (
                d,
                importance,
                0 if nid in memory.focus_ids else 1,
                memory.discovery_order.get(nid, 99999),
            )
            evidence.append((priority, f"{nid} [{node.get('type')}]: " + "; ".join(fields)))
        evidence.sort()
        return "\n".join(e[1] for e in evidence[:limit])

    def causal_trace(self, memory: Any, *, limit: int = 9) -> str:
        """Actual directed events near alert entities, with no invented causal hops."""
        distances = self.causal_distance(memory)
        collected = []
        for rid, (relationship, source, target) in memory.graph_edges.items():
            d = min(distances.get(source, 5), distances.get(target, 5))
            if d > 2:
                continue
            src = memory.observed_nodes.get(source) or {}
            dst = memory.observed_nodes.get(target) or {}
            sp = src.get("properties") or {}
            tp = dst.get("properties") or {}
            src_label = next(
                (str(sp[k])[:65] for k in ("cmdline", "image_path", "hostname", "name") if sp.get(k)), source
            )
            dst_label = next(
                (str(tp[k])[:65] for k in ("cmdline", "image_path", "path", "dst_ip", "hostname", "name") if tp.get(k)),
                target,
            )
            edge = memory.observed_nodes.get(rid) or {}
            ts = edge.get("timestamp") or (edge.get("timestamps") or [""])[0]
            strength = self.consequence_weight(relationship)
            # Surface actual modifications and observed effects BEFORE a long
            # sequence of generic ancestry/host/connection relations.
            collected.append(
                (
                    (-strength, d, memory.discovery_order.get(rid, 999_999)),
                    relationship,
                    f"{src_label} [{source}] --{relationship}--> {dst_label} [{target}]" + (f" @{ts}" if ts else ""),
                )
            )
        collected.sort()
        chosen = []
        per_kind: Counter[str] = Counter()
        for _, kind, description in collected:
            if per_kind[kind] >= 3:
                continue
            chosen.append(description)
            per_kind[kind] += 1
            if len(chosen) >= limit:
                break
        return "\n".join(chosen)

    def situation(self, memory: Any, *, remaining_steps: int) -> str:
        counts = self.topics(memory)
        covered = [topic for topic in QUESTIONS if counts[topic]]
        missing = [topic for topic in ("origin", "impact", "communications", "identity") if not counts[topic]]
        candidates = self.rank_frontier(memory)
        lines = [
            "CASE DIRECTOR — use causal evidence, not reputation or templates.",
            "Competing hypotheses (both unproven until corroborated):",
            "  H_attack: an unauthorized actor/action explains the alert and its downstream effects.",
            "  H_normal: an authorized workflow explains those SAME effects, not just the binary/account name.",
            "For your next call, state in current_state the specific question and what result would discriminate "
            "H_attack/H_normal.",
            "FOLLOW THE EFFECT: after fetching a relation, identify its actual source and target entities. Fetch a "
            "still-unexplored endpoint before sampling unrelated relations; inspect what that endpoint actually did.",
            "Explain BEHAVIOR and EFFECT before TRUST: signatures, SYSTEM, group membership, normal software and "
            "familiar ports do not establish that an action was authorized.",
            "Missing evidence is UNKNOWN, not proof of absence. Do not infer an unseen graph edge.",
            f"Observed dimensions: {', '.join(covered) or 'none'}. "
            f"Unchecked dimensions: {', '.join(missing) or 'none'}. Remaining budget: {remaining_steps}.",
        ]
        chain = self.causal_trace(memory)
        if chain:
            lines.extend(("Observed directed event chain (only tool-confirmed edges):", chain))
        correlated = self.correlate_observed_effects(memory)
        if correlated:
            lines.extend(
                (
                    "Correlated facts across multiple tool observations (no inferred authorization/compromise):",
                    correlated,
                )
            )
        gaps = self.unresolved_consequences(memory, limit=3)
        if gaps:
            lines.append(
                "CONSEQUENCE QUESTIONS (observable actions need a behavioral explanation, not a trusted name):"
            )
            lines.extend("- " + item[1] for item in gaps)
        if remaining_steps >= 5:
            lead = self.targeted_content_search(memory)
            if lead:
                lines.append(f"USEFUL DISCRIMINATING CALL: search(query={lead[0]!r}) — {lead[1]}")
        digest = self.evidence_digest(memory)
        if digest:
            lines.extend(("Observed behavioral facts (actual node fields):", digest))
        if candidates:
            lines.append("Highest-value open evidence leads (choose one or justify another tool):")
            for c in candidates:
                lines.append(
                    f"- {c.tool}({c.identifier}) | priority={c.score} | {c.description} | QUESTION: {c.question}"
                )
        else:
            lines.append(
                "No strong unused local evidence leads; finish if a supported assessment is possible, else make a "
                "targeted search."
            )
        if len(covered) <= 1 and remaining_steps < 5:
            lines.append("Coverage remains narrow. Do not present unexamined activity as definitively normal.")
        return "\n".join(lines)

    def decision_checkpoint(self, memory: Any, *, steps_used: int, remaining_steps: int) -> str:
        """A go/no-go review based on causal coverage, not a fixed verdict.

        A checkpoint is advice to the language model. It NEVER auto-submits
        an investigation or predicts the expected answer to any scenario.
        """
        relevant = [edge for edge in memory.graph_edges.values() if self.consequence_weight(edge[0]) >= 2]
        observed_effects = [e for e in relevant if self.consequence_weight(e[0]) >= 4]
        counts = self.topics(memory)
        return (
            "DECISION CHECKPOINT — avoid using the entire tool budget by inertia. "
            f"Steps used: {steps_used}; left: {remaining_steps}; observed event links: "
            f"{len(relevant)}; effect/execution links: {len(observed_effects)}. "
            "Can you explain the specific behavior, its causal effects and a competing "
            "authorized explanation using OBSERVED facts? If YES, call finish_investigation "
            "now with precise evidence; another low-value edge reduces efficiency. "
            "If NO, choose exactly ONE missing discriminating fact, name it in current_state, "
            "and call the tool that will retrieve it. "
            "Do NOT mark benign solely because an executable is signed or an account is "
            "privileged. Do NOT mark malicious solely because a tool is unusual. "
            "Before stopping, explicitly reconcile the most consequential observed "
            "effect with BOTH explanations. If it changed a system, name the changed "
            "object, intended effect, initiator and what supports (or fails to support) "
            "authorization. If it was forensic/maintenance activity, identify the "
            "connected evidence for that context rather than assuming threat. "
            f"Coverage: {dict(counts)}.\n"
            "Correlated outcomes (not proof of intent):\n"
            + (self.correlate_observed_effects(memory) or "No correlated outcomes established")
            + "\nCritical observed events:\n"
            + self.action_ledger(memory, limit=5)
        )

    @staticmethod
    def _evidence_properties(node: dict[str, Any]) -> dict[str, Any]:
        """One view for graph entities AND AD lookups (whose fields live at top level).

        The BlueSec get_ad_object_info response is a typed object without the
        `properties` wrapper used by get_entity. Ignoring that difference hid
        account purpose/group scopes from the independent analyst.
        """
        important = {
            "cmdline",
            "command",
            "command_line",
            "command_name",
            "script_text",
            "script_text_decoded",
            "script_block_text",
            "cmdline_decoded",
            "parameter_binding",
            "action_target",
            "run_as_account",
            "trigger_type",
            "task_name",
            "operation",
            "action",
            "value_data",
            "path",
            "target_path",
            "image_path",
            "parent_image",
            "username",
            "user",
            "sam_account_name",
            "description",
            "member_of",
            "service_principal_names",
            "account",
            "target_user",
            "src_ip",
            "dst_ip",
            "dst_port",
            "status",
            "result",
            "auth_failed",
            "enabled",
            "integrity_level",
            "signer",
            "signed",
            "name",
            "ad_object_id",
            "group_memberships",
            "file_type",
            "write_mode",
            "granted_access",
            "source_ip",
        }
        props = {k: v for k, v in node.items() if k in important and v is not None}
        nested = node.get("properties")
        if isinstance(nested, dict):
            props.update(nested)
        return props

    @classmethod
    def _node_action_label(cls, memory: Any, identifier: str, *, limit: int = 210) -> str:
        """Preserve actions and AD scope, not only binary signatures and owner.

        Script bodies, scheduled task payloads and commandlet parameter bindings
        are first-class security evidence. The bounded representation does NOT
        infer whether the operation is authorized or malicious.
        """
        node = memory.observed_nodes.get(identifier) or {}
        props = cls._evidence_properties(node)
        preferred = (
            "script_text_decoded",
            "cmdline_decoded",
            "script_text",
            "script_block_text",
            "command_name",
            "parameter_binding",
            "action_target",
            "command",
            "cmdline",
            "value_data",
            "operation",
            "action",
            "path",
            "target_path",
            "task_name",
            "run_as_account",
            "trigger_type",
            "username",
            "sam_account_name",
            "user",
            "description",
            "group_memberships",
            "member_of",
            "service_principal_names",
            "ad_object_id",
            "src_ip",
            "dst_ip",
            "dst_port",
            "source_ip",
            "auth_failed",
            "status",
            "result",
            "image_path",
            "parent_image",
            "signed",
            "signer",
            "granted_access",
            "name",
            "file_type",
        )
        fields: list[str] = []
        for key in preferred:
            value = props.get(key)
            if value is None or value == "":
                continue
            if isinstance(value, (dict, list)):
                import json

                value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
            cap = (
                1000
                if key in {"script_text", "script_text_decoded", "script_block_text"}
                else (500 if key in {"cmdline", "cmdline_decoded", "command", "action_target"} else limit)
            )
            fields.append(f"{key}={str(value)[:cap]}")
            if len(fields) == 7:
                break
        return (
            f"{node.get('type', 'unknown')} {identifier}: " + "; ".join(fields)
            if fields
            else f"{node.get('type', 'unfetched')} {identifier}"
        )

    @staticmethod
    def _event_attributes(memory: Any, relation_id: str, *, max_chars: int = 520) -> str:
        """Preserve observed EVENT semantics, not just a relation's endpoints.

        Authentication outcomes, registry changes, command arguments and similar
        data frequently live on the *edge* (e.g. logon_properties), not on an
        entity. Earlier reviews silently discarded these decisive fields.
        """
        node = memory.observed_nodes.get(relation_id) or {}
        attributes: dict[str, Any] = {}
        structural = {
            "id",
            "type",
            "source_id",
            "target_id",
            "host_id",
            "kind",
            "timestamps",
            "timestamp",
            "log_sources",
            "relation_ids",
        }
        for key, value in node.items():
            if key in structural or value is None:
                continue
            if isinstance(value, dict):
                for inner, detail in value.items():
                    if isinstance(detail, (str, int, bool, float)) and detail != "":
                        attributes[f"{key}.{inner}"] = detail
            elif isinstance(value, (str, int, bool, float)) and value != "":
                attributes[key] = value
        # Event OUTCOMES are more useful than source names or timing metadata.
        urgent = (
            "auth_failed",
            "auth_success",
            "success",
            "status",
            "result",
            "operation",
            "action",
            "value_data",
            "new_value",
            "old_value",
            "logon_type",
            "status_code",
            "granted_access",
            "interpreted_process_access_rights",
            "source_ip",
            "destination_ip",
            "src_ip",
            "dst_ip",
            "command",
            "file_path",
            "registry_path",
        )

        def rank(item: tuple[str, Any]) -> tuple[int, str]:
            key = item[0].split(".")[-1].lower()
            return ((urgent.index(key) if key in urgent else len(urgent)), item[0])

        # Decode Windows PROCESS access masks into capabilities rather than
        # asking a small model to treat all handle openings as credential dumps.
        # 0x1000 is a limited process-query right; 0x0010 allows memory reading.
        relation_kind = str(node.get("type", "")).lower()
        target = str(node.get("target_id", ""))
        target_type = memory.entity_types.get(target)
        mask_value = next(
            (value for key, value in attributes.items() if key.split(".")[-1].lower() == "granted_access"),
            None,
        )
        if (
            mask_value is not None
            and ("handle" in relation_kind or "process_access" in relation_kind)
            and target_type in {"windows_process", None}
        ):
            try:
                mask_text = str(mask_value).strip()
                mask = int(mask_text, 0) if mask_text.startswith("0x") else int(mask_text)
                rights = [
                    name
                    for bit, name in (
                        (0x0010, "PROCESS_VM_READ"),
                        (0x0020, "PROCESS_VM_WRITE"),
                        (0x0008, "PROCESS_VM_OPERATION"),
                        (0x0002, "PROCESS_CREATE_THREAD"),
                        (0x0040, "PROCESS_DUP_HANDLE"),
                        (0x0400, "PROCESS_QUERY_INFORMATION"),
                        (0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"),
                    )
                    if mask & bit
                ]
                attributes["interpreted_process_access_rights"] = (
                    ",".join(rights) if rights else "no-listed-process-rights"
                )
            except (TypeError, ValueError):
                pass
        ordered = sorted(attributes.items(), key=rank)
        fragments: list[str] = []
        for key, value in ordered[:12]:
            part = f"{key}={str(value)[:160]}"
            if len("; ".join(fragments + [part])) > max_chars:
                break
            fragments.append(part)
        return "; ".join(fragments)

    def correlate_observed_effects(self, memory: Any, *, max_groups: int = 4) -> str:
        """Aggregate corroborated facts across events, without guessing a verdict.

        A login failure normally lives on a *relation*, while its TCP session is
        a separate entity. Their shared source IP can be the decisive connection
        that a small LLM loses when it reads each event independently. Likewise,
        a file write and deletion affecting one object form a lifecycle, not proof of payload
        execution. All statements below are strictly limited to returned fields.
        """
        from collections import defaultdict

        def props(nid: str) -> dict[str, Any]:
            node = memory.observed_nodes.get(nid) or {}
            return self._evidence_properties(node)

        sessions: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for nid, node in memory.observed_nodes.items():
            if node.get("type") != "network_connection":
                continue
            data = props(nid)
            src = str(data.get("src_ip") or data.get("source_ip") or "")
            dst = str(data.get("dst_ip") or "")
            if src and dst:
                sessions[src].append((dst, str(data.get("dst_port") or "?"), nid))

        authentication: dict[str, list[tuple[str, str, str, str, str]]] = defaultdict(list)
        for rid, (typ, src, dst) in memory.graph_edges.items():
            node = memory.observed_nodes.get(rid) or {}
            data = node.get("logon_properties") or node.get("authentication_properties")
            if not isinstance(data, dict):
                data = {}
            ip = str(data.get("source_ip") or data.get("src_ip") or "")
            if not ip:
                continue
            outcome = (
                "failed"
                if data.get("auth_failed") is True
                else "succeeded"
                if data.get("auth_failed") is False or data.get("auth_success") is True
                else "unknown"
            )
            if outcome == "unknown" and not ("logon" in typ or "auth" in typ):
                continue
            method = str(data.get("protocol") or data.get("auth_package") or data.get("logon_type") or "unknown")
            account = str(props(src).get("username") or props(src).get("user") or src)
            authentication[ip].append((outcome, method, account, dst, rid))

        lines: list[str] = []
        for ip, auth_events in sorted(authentication.items(), key=lambda item: (-len(item[1]), item[0])):
            linked_sessions = sessions.get(ip, [])
            if not linked_sessions and len(auth_events) < 2:
                continue
            outcomes = Counter(row[0] for row in auth_events)
            methods = sorted(set(row[1] for row in auth_events))
            accounts = sorted(set(row[2] for row in auth_events))
            targets = sorted(set(row[3] for row in auth_events))
            ports = sorted(set(f"{dst}:{port}" for dst, port, _ in linked_sessions))
            observed = ", ".join(f"{k}={v}" for k, v in sorted(outcomes.items()))
            # A common source alone is not proof that the connections and
            # authentication attempts targeted the same machine.
            target_addresses = {
                str(props(dst).get(key)) for dst in targets for key in ("ip", "ip_address") if props(dst).get(key)
            }
            same_target = [session for session in linked_sessions if session[0] in target_addresses]
            correlation_scope = (
                f"matching-auth-target network sessions={len(same_target)}"
                if target_addresses
                else "authentication target IP unavailable: source-only correlation"
            )
            failure_codes = Counter()
            for _, _, _, _, rid in auth_events:
                event = memory.observed_nodes.get(rid) or {}
                details = event.get("logon_properties") or event.get("authentication_properties") or {}
                if isinstance(details, dict) and details.get("status_code"):
                    failure_codes[str(details["status_code"])] += 1
            citations = ",".join(row[-1] for row in auth_events[:3])
            lines.append(
                f"AUTH / NETWORK CORRELATION source={ip}: {len(auth_events)} observed authentication "
                f"events ({observed}); methods={methods}; identities={accounts[:4]}; "
                f"auth-target-ids={targets[:3]}; observed network sessions "
                f"from that source={len(linked_sessions)}, destinations={ports[:5]}; "
                f"{correlation_scope}; observed status codes={dict(failure_codes)}; "
                f"relation-ids={citations}. A failed authentication does not prove "
                "access succeeded; routine traffic does not explain the failure "
                "without matching behavioral context."
            )
            if len(lines) >= max_groups:
                break

        # Object lifecycle is stronger than independently listing a write and a
        # delete. We do not conclude that a deleted executable was ever run.
        lifecycle: dict[str, dict[str, list[tuple[str, str]]]] = defaultdict(lambda: defaultdict(list))
        for rid, (kind, src, dst) in memory.graph_edges.items():
            lowered = kind.lower()
            if "file" not in lowered and "renam" not in lowered:
                continue
            if any(word in lowered for word in ("wrote", "write", "created")):
                lifecycle[dst]["write"].append((src, rid))
            if "delet" in lowered or "remov" in lowered:
                lifecycle[dst]["delete"].append((src, rid))
        dist = self.causal_distance(memory)
        files = sorted(lifecycle, key=lambda identifier: (dist.get(identifier, 9), identifier))
        for file_id in files:
            operations = lifecycle[file_id]
            if not operations.get("delete"):
                continue
            if dist.get(file_id, 9) > 3:
                continue
            file_data = props(file_id)
            path = str(file_data.get("path") or file_data.get("name") or file_id)[:180]
            writes = operations.get("write", [])
            deletes = operations["delete"]
            writer = ",".join(f"{actor} [{rid}]" for actor, rid in writes[:2]) or "not established"
            deleter = ",".join(f"{actor} [{rid}]" for actor, rid in deletes[:2])
            lines.append(
                f"FILE LIFECYCLE target={file_id} path={path}; observed writer={writer}; "
                f"observed deleter={deleter}; signed={file_data.get('signed', 'unknown')}. "
                "A write/delete alone does not establish that the file was executed, "
                "nor that its deletion was unauthorized. Determine connected "
                "execution, purpose and downstream effects from positive evidence."
            )
            if len(lines) >= max_groups + 2:
                break
        return "\n".join(lines)

    def review_dossier(self, memory: Any, *, ledger_limit: int = 20) -> str:
        """Observed evidence, with high-value payloads visible to both reviewers.

        A result can be material yet not have a fetched relation to the alert:
        e.g. search returns the content of a PowerShell script. Preserve it,
        clearly labeling lack of corroborated linkage. Never use a source's
        narrative as permission to omit contrary observed behavior.
        """
        anchor = getattr(memory, "alert_description", "") or "unspecified alert"
        focus = "\n".join(self._node_action_label(memory, nid) for nid in sorted(memory.focus_ids))
        dist = self.causal_distance(memory)
        # The AD object reference is an identity *lookup*, not a process
        # execution edge. Preserve that distinction explicitly in the dossier.
        linked_identity_lookups = {
            (node.get("properties") or {}).get("ad_object_id")
            for user_id, node in memory.observed_nodes.items()
            if user_id in dist
            and node.get("type") in {"windows_user", "linux_user"}
            and isinstance(node.get("properties"), dict)
        }
        rows: list[tuple[tuple[int, int, int], str]] = []
        for nid, node in memory.observed_nodes.items():
            if nid in memory.relation_ids or nid in memory.focus_ids:
                continue
            kind = node.get("type")
            if kind == "host":
                continue
            props = self._evidence_properties(node)
            executable = {
                "script_text",
                "script_text_decoded",
                "script_block_text",
                "command_name",
                "parameter_binding",
                "action_target",
                "value_data",
            }
            important = executable | {
                "cmdline",
                "command",
                "username",
                "sam_account_name",
                "path",
                "dst_ip",
                "src_ip",
                "task_name",
                "operation",
                "status",
                "result",
                "description",
                "member_of",
                "service_principal_names",
            }
            if not (props.keys() & important):
                continue
            # Prefer the payload/operation that reveals intent, then identity
            # scope, then ordinary execution/context; all are actual observations.
            if props.keys() & executable:
                rank = 0
            elif kind in {"windows_user", "linux_user", "ad_object", "user", "group"}:
                rank = 1
            elif kind in {"scheduled_task", "windows_service", "registry_value"}:
                rank = 2
            else:
                rank = 3
            if nid in dist and dist[nid] <= 4:
                linked = "linked-to-alert"
            elif nid in linked_identity_lookups:
                linked = "referenced-identity-lookup-NOT-authorization"
            else:
                linked = "not-yet-linked-to-alert"
            rows.append(
                (
                    (rank, dist.get(nid, 5), memory.discovery_order.get(nid, 999999)),
                    f"[{linked}] {self._node_action_label(memory, nid, limit=175)}",
                )
            )
        rows.sort(key=lambda x: x[0])
        # Separate subsections ensure that the most informative observed scripts
        # are not hidden by many signed process ancestry records.
        scripts_and_operations = [detail for (rank, _, _), detail in rows if rank <= 2][:12]
        remaining_entities = [detail for (rank, _, _), detail in rows if rank > 2][:12]
        return (
            f"ORIGINAL ALERT: {str(anchor)[:500]}\n"
            f"ALERT ANCHORS (observed):\n{focus or 'unknown'}\n\n"
            "CORRELATED OBSERVED FACTS (a summary, never a verdict):\n"
            + (self.correlate_observed_effects(memory) or "No cross-event correlation available")
            + "\n\nCONFIRMED GRAPH EVENTS, WITH EVENT-SPECIFIC ATTRIBUTES:\n"
            + self.action_ledger(memory, limit=ledger_limit)
            + "\n\nOBSERVED COMMAND CONTENTS, CHANGED CONFIGURATION, IDENTITY SCOPE "
            "(records returned by tools; check linkage before attribution):\n"
            + ("\n".join(scripts_and_operations) or "none")
            + "\n\nOTHER OBSERVED ENTITIES (not necessarily causally connected):\n"
            + ("\n".join(remaining_entities) or "none")
        )

    def action_ledger(self, memory: Any, *, limit: int = 16) -> str:
        """Observed causal actions with both endpoint labels and no guessed links."""
        dist = self.causal_distance(memory)
        events: list[tuple[tuple[int, int, int], str, str]] = []
        for rid, (kind, src, dst) in memory.graph_edges.items():
            if kind in {"hosts", "runs_process", "belongs_to", "member_of"}:
                continue
            w = self.consequence_weight(kind)
            d = min(dist.get(src, 5), dist.get(dst, 5))
            when = memory.observed_nodes.get(rid) or {}
            ts = when.get("timestamp") or ""
            coverage = "linked-to-alert" if d <= 4 else "not-yet-linked-to-alert"
            event_fields = self._event_attributes(memory, rid)
            text = (
                f"{rid}: {src} --{kind}--> {dst} [{coverage}]"
                + (f" @ {ts}" if ts else "")
                + (f" | OBSERVED EVENT FIELDS: {event_fields}" if event_fields else "")
            )
            if kind.lower() == "accepted_connection_from":
                # The owner of an accepted socket is the RECEIVER, not the
                # remote originator. Do not invert the graph's causal direction.
                summary = (
                    f"RECEIVING PROCESS {self._node_action_label(memory, src)}\n"
                    f"INBOUND CONNECTION {self._node_action_label(memory, dst)}"
                )
            else:
                summary = f"ACTOR {self._node_action_label(memory, src)}\nTARGET {self._node_action_label(memory, dst)}"
            events.append(((-w, d, memory.discovery_order.get(rid, 999999)), kind, text + "\n" + summary))
        events.sort(key=lambda row: row[0])
        chosen: list[str] = []
        per_kind: Counter[str] = Counter()
        for _, kind, detail in events:
            if per_kind[kind] >= 3:
                continue
            chosen.append(detail)
            per_kind[kind] += 1
            if len(chosen) >= limit:
                break
        return "\n\n".join(chosen) or "No non-inventory relation has been confirmed."

    def unresolved_consequences(self, memory: Any, *, limit: int = 5) -> list[tuple[str, str, str]]:
        """Describe unaccounted-for observed actions without deciding whether they are attacks.

        Each item is (event/actor ID, evidence question, affected-object ID). This is
        deliberately about *action coverage*, not a list of bad process names.
        """

        distance = self.causal_distance(memory)
        questions: list[tuple[str, str, str]] = []
        for rid, (kind, actor, target) in memory.graph_edges.items():
            if min(distance.get(actor, 9), distance.get(target, 9)) > 3:
                continue
            if not re.search(
                r"wrot|writ|modif|delet|chang|created_service|created_scheduled|added_to_group|opened_share_session",
                kind,
                re.I,
            ):
                continue
            target_node = memory.observed_nodes.get(target) or {}
            target_props = target_node.get("properties") or {}
            if not isinstance(target_props, dict):
                target_props = {}
            actor_props = (memory.observed_nodes.get(actor) or {}).get("properties") or {}
            if not isinstance(actor_props, dict):
                actor_props = {}
            obj = str(
                target_props.get("path")
                or target_props.get("name")
                or target_props.get("share_name")
                or target_props.get("task_name")
                or target
            )
            cmd = str(
                actor_props.get("cmdline") or actor_props.get("script_text") or actor_props.get("image_path") or actor
            )
            from bluesec_agent.verdict.graph_rules import internal_certificate_fetch

            if re.search(r"wrot|writ", kind, re.I) and internal_certificate_fetch(
                str(actor_props.get("cmdline") or "")
            ):
                continue  # The command line itself states source and destination
            question = (
                f"Observed {kind} [{rid}] by {actor} ({cmd[:105]}) affects {target} "
                f"({obj[:115]}). Which observed purpose/provenance and downstream "
                "effects explain THIS operation? An ordinary user, signed binary, "
                "or plausible share name does not by itself answer that question."
            )
            questions.append((rid, question, target))
        # A process can run under one identity while supplying a different account's
        # credentials. This is directly visible in a command line, but does NOT
        # by itself establish theft or unauthorized access.
        for nid, node in memory.observed_nodes.items():
            if distance.get(nid, 9) > 3 or node.get("type") not in {"windows_process", "linux_process"}:
                continue
            props = node.get("properties") or {}
            if not isinstance(props, dict):
                continue
            command = str(props.get("cmdline") or "")
            match = re.search(r"(?:/user:|-credential\s+)([^\s]+)", command, re.I)
            if not match:
                continue
            supplied = match.group(1).strip("\"'")
            runner = str(props.get("user") or "")
            if not runner or not supplied or supplied.casefold() == runner.casefold():
                continue
            questions.append(
                (
                    nid,
                    f"OBSERVED IDENTITY SCOPE: process {nid} runs as {runner} but explicitly "
                    f"supplies credentials for {supplied}. Is there independent observed "
                    "evidence that this cross-identity access belongs to the same workflow? "
                    "This is not proof of stolen credentials, but the process name or "
                    "mere success of a network connection cannot prove authorization.",
                    nid,
                )
            )
        # Prioritize tangible state changes, not generic process ancestry.
        unique = []
        visited = set()
        for item in questions:
            if item[0] in visited:
                continue
            unique.append(item)
            visited.add(item[0])
            if len(unique) >= limit:
                break
        return unique

    def targeted_content_search(self, memory: Any) -> tuple[str, str] | None:
        """Find ONE searchable artifact whose observed mutation remains unexplained.

        A get_entity(file_id) call only returns metadata; repeatedly invoking it
        cannot reveal bytes. Search the already OBSERVED basename instead, once.
        """
        import ntpath

        if len(memory.calls_made) < 8 or getattr(memory, "targeted_content_searches", 0) >= 1:
            return None
        for rid, _question, target in self.unresolved_consequences(memory):
            node = memory.observed_nodes.get(target) or {}
            if node.get("type") not in {"windows_file", "linux_file", "powershell_script"}:
                continue
            props = node.get("properties") or {}
            if not isinstance(props, dict):
                continue
            if any(props.get(k) for k in ("script_text", "script_block_text", "content", "contents")):
                continue
            path = str(props.get("path") or props.get("file_path") or "")
            basename = ntpath.basename(path.replace("/", "\\"))
            if len(basename) < 5:
                continue
            if any(c.startswith("search(") and basename.lower() in c.lower() for c in memory.calls_made):
                continue
            # Do not schedule repeated searches just because an unrelated file
            # exists, and do not treat an empty search as proof of harmlessness.
            return (
                basename,
                f"Targeted search for independently observable behavior/content of {path[:150]} "
                f"involved in {rid}. Search may not contain bytes; absence of results remains unknown.",
            )
        return None
