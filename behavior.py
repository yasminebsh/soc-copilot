#!/usr/bin/env python3
"""SOC Copilot V6 - deterministic behaviour classification.

Maps each alert to a behaviour class and attack stage using an editable table
(``config/behavior_rules.json``). The result records *which* rule matched
(``matched_by``) so the classification is explainable.

The class is intrinsic to the alert. Context-dependent meaning (for example
"login success *after* brute force", or "sudo *after* an intrusion") is decided
by the correlation engine, which is why such classes carry
``requires_context=true`` and never create an incident on their own.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_CONFIG = Path(__file__).resolve().parent / "config" / "behavior_rules.json"


@dataclass(frozen=True)
class BehaviorClass:
    name: str
    stage: int | None
    tactic: str | None
    seeds_incident: bool
    requires_context: bool = False
    seed_min_alerts: int = 1
    seed_min_level: int | None = None


class BehaviorModel:
    def __init__(self, config_path: str | Path = DEFAULT_CONFIG):
        self.config_path = Path(config_path)
        config = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.stage_names = {int(k): v for k, v in config.get("stages", {}).items()}
        self.classes: dict[str, BehaviorClass] = {}
        for name, spec in config["classes"].items():
            stage = spec.get("stage")
            if stage is not None and int(stage) not in self.stage_names:
                raise ValueError(f"class {name}: unknown stage {stage}")
            self.classes[name] = BehaviorClass(
                name=name,
                stage=None if stage is None else int(stage),
                tactic=spec.get("tactic"),
                seeds_incident=bool(spec.get("seeds_incident", False)),
                requires_context=bool(spec.get("requires_context", False)),
                seed_min_alerts=int(spec.get("seed_min_alerts", 1)),
                seed_min_level=spec.get("seed_min_level"),
            )
        if "unclassified" not in self.classes:
            raise ValueError("config must define the 'unclassified' class")
        self.rule_ids: dict[str, str] = {str(k): v for k, v in config.get("rule_ids", {}).items()}
        self.rule_groups: list[tuple[str, str]] = [(str(g).lower(), c) for g, c in config.get("rule_groups", [])]
        self.patterns: list[tuple[re.Pattern[str], str]] = [
            (re.compile(p), c) for p, c in config.get("patterns", [])]
        self.progressions: dict[str, set[str]] = {
            str(k): set(v) for k, v in config.get("progressions", {}).items() if not str(k).startswith("_")}
        for src, targets in self.progressions.items():
            for cls in {src} | targets:
                if cls not in self.classes:
                    raise ValueError(f"progressions refers to unknown class '{cls}'")
        for source, cls in ([("rule_ids", c) for c in self.rule_ids.values()]
                            + [("rule_groups", c) for _, c in self.rule_groups]
                            + [("patterns", c) for _, c in self.patterns]):
            if cls not in self.classes:
                raise ValueError(f"{source} refers to unknown class '{cls}'")

    def classify(self, alert: dict[str, Any]) -> dict[str, Any]:
        """Return {class, stage, stage_name, tactic, seeds_incident, requires_context, matched_by}."""
        rule_id = str(alert.get("rule_id", ""))
        name, matched_by = None, None
        if rule_id in self.rule_ids:
            name, matched_by = self.rule_ids[rule_id], f"rule_id:{rule_id}"
        if name is None:
            groups = {str(g).lower() for g in alert.get("rule_groups") or []}
            for group, cls in self.rule_groups:
                if group in groups:
                    name, matched_by = cls, f"rule_group:{group}"
                    break
        if name is None:
            data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
            ids_block = data.get("alert") if isinstance(data.get("alert"), dict) else {}
            text = " ".join(filter(None, [str(alert.get("description") or ""),
                                          str(ids_block.get("signature") or "")]))
            for pattern, cls in self.patterns:
                if pattern.search(text):
                    name, matched_by = cls, f"pattern:{pattern.pattern}"
                    break
        if name is None:
            name, matched_by = "unclassified", "default"
        return self.describe(name, matched_by)

    def describe(self, name: str, matched_by: str | None = None) -> dict[str, Any]:
        cls = self.classes[name]
        return {
            "class": cls.name,
            "stage": cls.stage,
            "stage_name": self.stage_names.get(cls.stage) if cls.stage is not None else None,
            "tactic": cls.tactic,
            "seeds_incident": cls.seeds_incident,
            "requires_context": cls.requires_context,
            "matched_by": matched_by,
        }

    def is_progression(self, from_class: str, to_class: str) -> bool:
        return to_class in self.progressions.get(from_class, set())

    def can_seed(self, class_name: str, alert_count: int, max_level: int, has_tool: bool = False) -> tuple[bool, str]:
        """Can a group of this class create an incident on its own? Returns (bool, reason)."""
        cls = self.classes[class_name]
        if cls.seed_min_level is not None:
            ok = max_level >= int(cls.seed_min_level)
            return ok, f"{class_name}: level {max_level} {'>=' if ok else '<'} {cls.seed_min_level}"
        if not cls.seeds_incident:
            reason = "requires prior attack context" if cls.requires_context else "operational class"
            return False, f"{class_name}: {reason}"
        if alert_count >= cls.seed_min_alerts:
            return True, f"{class_name}: {alert_count} alert(s) >= {cls.seed_min_alerts}"
        if has_tool:
            return True, f"{class_name}: offensive tool fingerprint observed"
        return False, f"{class_name}: only {alert_count} alert(s) < {cls.seed_min_alerts} and no tool fingerprint"
