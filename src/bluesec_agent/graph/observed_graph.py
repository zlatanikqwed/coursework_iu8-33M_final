"""Lossless record of every entity and relation the runtime returned in one task."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

PROCESS_TYPES = {"windows_process", "linux_process"}
USER_TYPES = {"windows_user", "linux_user"}
FILE_TYPES = {"windows_file", "linux_file", "archive_file"}
PERSISTENCE_TYPES = {
    "windows_service",
    "scheduled_task",
    "wmi_event_consumer",
    "wmi_event_filter",
    "wmi_binding",
    "systemd_unit",
    "registry_key",
    "kernel_module",
    "windows_driver",
}
SPAWN_RELATIONS = {
    "win_process_create",
    "linux_process_create",
    "parent_of",
    "forked",
    "execve_transitioned",
}
FILE_WRITE_RELATIONS = {"wrote_file", "renamed_file", "extracted_to", "archived_to", "created_link"}
FILE_EXEC_RELATIONS = {"executed_file", "loaded_image", "executed_script", "loaded_driver"}
PERSISTENCE_RELATIONS = {
    "created_service",
    "modified_service",
    "created_scheduled_task",
    "created_wmi_filter",
    "created_wmi_consumer",
    "bound_wmi_filter_to_consumer",
    "set_registry_value",
    "created_registry_key",
    "loaded_kernel_module",
    "loaded_driver",
}
IDENTITY_CHANGE_RELATIONS = {
    "added_to_group",
    "created_account",
    "changed_password",
    "removed_from_group",
}


@dataclass
class ObservedGraph:
    """Everything the runtime has returned so far in one task."""

    entities: dict[str, dict[str, Any]] = field(default_factory=dict)
    relations: dict[str, dict[str, Any]] = field(default_factory=dict)
    trigger_ids: list[str] = field(default_factory=list)

    # ---- ingestion -------------------------------------------------------
    def absorb(self, value: Any) -> None:
        """Absorb an alert, tool result or search page (any nesting)."""
        if isinstance(value, list):
            for item in value:
                self.absorb(item)
            return
        if not isinstance(value, dict):
            return
        if isinstance(value.get("id"), str) and "source_id" in value and "target_id" in value:
            old = self.relations.get(value["id"], {})
            self.relations[value["id"]] = {**old, **value}
        elif isinstance(value.get("id"), str) and isinstance(value.get("type"), str):
            old = self.entities.get(value["id"], {})
            merged = {**old, **value}
            if old.get("properties") and value.get("properties"):
                merged["properties"] = {**old["properties"], **value["properties"]}
            self.entities[value["id"]] = merged
        for key in (
            "result",
            "results",
            "entities",
            "relations",
            "trigger_entities",
            "trigger_relations",
            "items",
        ):
            if key in value:
                self.absorb(value[key])

    def absorb_alert(self, observation: dict[str, Any]) -> None:
        alert = (observation or {}).get("alert_text") or {}
        if isinstance(alert, str):
            try:
                alert = json.loads(alert)
            except ValueError:
                alert = {}
        for ent in alert.get("trigger_entities") or []:
            if isinstance(ent, dict) and ent.get("id"):
                self.trigger_ids.append(ent["id"])
        self.absorb(alert)

    # ---- helpers ---------------------------------------------------------
    def etype(self, nid: str) -> str | None:
        ent = self.entities.get(nid)
        if ent:
            return ent.get("type")
        # Endpoint types implied by relation semantics, without an extra call.
        for rel in self.relations.values():
            rtype = rel.get("type")
            if rel.get("source_id") == nid and rtype == "runs_process":
                return "windows_user"
            if rel.get("source_id") == nid and rtype == "hosts":
                return "host"
        return None

    def props(self, nid: str) -> dict[str, Any]:
        return (self.entities.get(nid) or {}).get("properties") or {}

    def out(self, nid: str, types: set[str] | None = None) -> Iterable[dict[str, Any]]:
        for rel in self.relations.values():
            if rel.get("source_id") == nid and (types is None or rel.get("type") in types):
                yield rel

    def inc(self, nid: str, types: set[str] | None = None) -> Iterable[dict[str, Any]]:
        for rel in self.relations.values():
            if rel.get("target_id") == nid and (types is None or rel.get("type") in types):
                yield rel

    def hosts_by_ip(self) -> dict[str, str]:
        return {
            p.get("ip"): nid
            for nid, e in self.entities.items()
            if e.get("type") == "host" and (p := e.get("properties") or {}).get("ip")
        }

    def users_by_name(self) -> dict[str, str]:
        index: dict[str, str] = {}
        for nid, e in self.entities.items():
            if e.get("type") in USER_TYPES:
                p = e.get("properties") or {}
                name = str(p.get("username") or "").lower()
                if name:
                    index[name] = nid
                    if p.get("domain"):
                        index[f"{str(p['domain']).lower()}\\{name}"] = nid
        return index
