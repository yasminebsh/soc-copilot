#!/usr/bin/env python3
"""SOC Copilot V6 - deterministic, explainable incident correlation.

Runs after grouping. For every new/updated event group (chronological order)
it decides, with written reasons, whether the group
  * joins an existing incident        (score >= join threshold, all gates passed),
  * creates a new incident            (the group may seed one on its own),
  * is attached as context            (operational event next to a compromise),
  * or stays outside any incident.
Every evaluation is stored in ``correlation_decisions``; the LLM plays no part.

Hard gates (all required before any score is computed)
  G1 target   - the group and the incident share a target asset.
  G2 time     - the gap between their time spans is <= incident timeout.
  G3 behavior - operational/unclassified groups never become members.
  G4 entity   - an attacker-side link exists: same source IP, or (post-access
                classes) an actor who is a compromised user of the incident.
                A shared source IP alone can never pass G1 for another target,
                and missing values never match.
  G5 state    - dormant/closed incidents do not absorb new groups.

Score (0-100)
  entity   <= 40  same src IP 20, user chain 20, shared offensive tool 5
  temporal <= 20  gap <=5 min 20, <=15 16, <=30 12, <=60 6
  behavior <= 30  known progression 30, interleaved (reverse progression) 25,
                  same stage 20, later stage 10, earlier stage 5
  mitre    <= 10  Wazuh rule tactics progress 10, same tactic level 5
                  (BM25 candidates carry no weight)
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from behavior import BehaviorModel
from ingest import parse_time

log = logging.getLogger("soc.correlation")

SEVERITIES = ["Low", "Medium", "High", "Critical"]
STAGE_SEVERITY = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
# Simplified kill-chain order of Wazuh/MITRE tactic names (for the MITRE context score only).
TACTIC_ORDER = {
    "reconnaissance": 0, "resource development": 0,
    "initial access": 2, "credential access": 2,
    "execution": 3, "discovery": 3,
    "persistence": 4, "privilege escalation": 4, "defense evasion": 4,
    "lateral movement": 5, "collection": 5, "command and control": 5,
    "exfiltration": 6, "impact": 6,
}
ACTIVE_STATUSES = ("open", "investigating")


@dataclass
class CorrelationSettings:
    incident_timeout_minutes: int = 60
    context_window_minutes: int = 15
    join_threshold: int = 60
    link_threshold: int = 40
    aggregate_repeats: bool = True  # merge repeated local technique on one host into one incident


# --------------------------------------------------------------------------- views
@dataclass
class GroupView:
    raw: dict[str, Any]
    group_id: str
    cls: str
    stage: int | None
    first: dt.datetime | None
    last: dt.datetime | None
    alert_count: int
    max_level: int
    targets: set[str]
    src: set[str]
    target_users: set[str]
    actor_users: set[str]
    tools: set[str]
    tactics: set[str]
    requires_context: bool
    can_seed: bool
    seed_reason: str

    @classmethod
    def of(cls, group: dict[str, Any]) -> "GroupView":
        ents = group.get("entities_json") or {}
        beh = group.get("behavior_json") or {}
        return cls(
            raw=group, group_id=group["group_id"], cls=group.get("behavior_class") or "unclassified",
            stage=group.get("stage"), first=parse_time(group.get("first_seen")),
            last=parse_time(group.get("last_seen")), alert_count=int(group.get("alert_count") or 0),
            max_level=int(group.get("max_level") or 0),
            targets=set(ents.get("targets") or []), src=set(ents.get("src_ip") or []),
            target_users=set(ents.get("target_user") or []), actor_users=set(ents.get("actor_user") or []),
            tools=set(beh.get("offensive_tools") or []),
            tactics={t.lower() for t in (beh.get("wazuh_mitre") or {}).get("tactics", [])},
            requires_context=bool(beh.get("requires_context")), can_seed=bool(beh.get("can_seed")),
            seed_reason=str(beh.get("seed_reason") or ""),
        )


@dataclass
class Member:
    group: GroupView
    role: str            # member | context
    score: float | None  # None for the seed group
    reasons: list[dict[str, Any]]


@dataclass
class IncidentState:
    incident_id: str
    status: str
    record: dict[str, Any]
    members: list[Member] = field(default_factory=list)
    created: bool = False
    touched: bool = False

    def core(self) -> list[GroupView]:
        return [m.group for m in self.members if m.role == "member"]

    @property
    def targets(self) -> set[str]:
        return set().union(*(g.targets for g in self.core())) if self.core() else set()

    @property
    def src(self) -> set[str]:
        return set().union(*(g.src for g in self.core())) if self.core() else set()

    @property
    def tools(self) -> set[str]:
        return set().union(*(g.tools for g in self.core())) if self.core() else set()

    @property
    def attempted_users(self) -> set[str]:
        return set().union(*(g.target_users for g in self.core() if g.stage == 2)) if self.core() else set()

    @property
    def compromised_users(self) -> set[str]:
        return set().union(*(g.target_users for g in self.core() if g.stage == 3)) if self.core() else set()

    @property
    def first(self) -> dt.datetime | None:
        times = [g.first for g in self.core() if g.first]
        return min(times) if times else None

    @property
    def last(self) -> dt.datetime | None:
        times = [g.last for g in self.core() if g.last]
        return max(times) if times else None

    @property
    def max_stage(self) -> int:
        return max([g.stage for g in self.core() if g.stage is not None] or [0])

    @property
    def tactic_level(self) -> int | None:
        levels = [TACTIC_ORDER[t] for g in self.core() for t in g.tactics if t in TACTIC_ORDER]
        return max(levels) if levels else None


@dataclass
class Evaluation:
    incident: IncidentState
    score: float
    breakdown: dict[str, float]
    reasons: list[dict[str, Any]]
    gate: str | None = None  # name of the failed gate, if any


def _gap_seconds(group: GroupView, incident: IncidentState) -> float | None:
    if not (group.first and group.last and incident.first and incident.last):
        return None
    if group.first > incident.last:
        return (group.first - incident.last).total_seconds()
    if group.last < incident.first:
        return (incident.first - group.last).total_seconds()
    return 0.0


def _fmt_gap(seconds: float) -> str:
    return f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.1f} min"


def _reason(dimension: str, points: float, text: str, **refs: Any) -> dict[str, Any]:
    return {"dimension": dimension, "points": points, "text": text, "refs": refs}


# --------------------------------------------------------------------------- engine
class CorrelationEngine:
    def __init__(self, store: Any, model: BehaviorModel, settings: CorrelationSettings | None = None,
                 excluded_targets: set[str] | None = None):
        self.store = store
        self.model = model
        self.settings = settings or CorrelationSettings()
        self.excluded_targets = excluded_targets or set()  # infrastructure / attacker: never a victim
        self.timeout = dt.timedelta(minutes=self.settings.incident_timeout_minutes)
        self.context_window = dt.timedelta(minutes=self.settings.context_window_minutes)

    # ---------------------------------------------------------------- scoring
    def evaluate(self, group: GroupView, incident: IncidentState) -> Evaluation:
        reasons: list[dict[str, Any]] = []
        breakdown = {"entity": 0.0, "temporal": 0.0, "behavior": 0.0, "mitre": 0.0}

        def gate(name: str, text: str) -> Evaluation:
            reasons.append(_reason("gate", 0, text, gate=name))
            return Evaluation(incident, 0.0, breakdown, reasons, gate=name)

        if incident.status not in ACTIVE_STATUSES:
            return gate("state", f"{incident.incident_id} is {incident.status}; it no longer absorbs new groups")
        shared_targets = group.targets & incident.targets
        if not shared_targets:
            return gate("target", f"no shared target: group {sorted(group.targets) or ['unknown']} vs "
                                  f"incident {sorted(incident.targets)}")
        gap = _gap_seconds(group, incident)
        if gap is None:
            return gate("time", "missing timestamps; temporal proximity cannot be established")
        if gap > self.timeout.total_seconds():
            return gate("time", f"gap {_fmt_gap(gap)} exceeds incident timeout "
                                f"{self.settings.incident_timeout_minutes} min")
        if group.stage is None or group.stage == 0:
            return gate("behavior", f"{group.cls} is operational/unclassified; it can only be context")

        # ---- entity (G4 + points)
        incident_groups = [g.group_id for g in incident.core()]
        shared_src = group.src & incident.src
        user_chain: set[str] = set()
        if group.stage == 4 and group.requires_context:
            actors = group.actor_users or group.target_users
            user_chain = actors & incident.compromised_users
        if group.stage == 3 and group.requires_context and not shared_src:
            return gate("entity", f"{group.cls} from {sorted(group.src) or 'an unknown source'} is not from the "
                                  f"incident's source(s) {sorted(incident.src)}; a login is only linked when it "
                                  "comes from the attacker's address")
        if not shared_src and not user_chain:
            return gate("entity", "no attacker-side link (no shared source IP, no compromised-user chain); "
                                  f"shared target {sorted(shared_targets)} alone is not enough")
        if shared_src:
            breakdown["entity"] += 20
            reasons.append(_reason("entity", 20, f"same source {', '.join(sorted(shared_src))} targeting "
                                                 f"{', '.join(sorted(shared_targets))}",
                                   group=group.group_id, incident_groups=incident_groups,
                                   fields=sorted((group.raw.get('entities_json') or {}).get('provenance', {})
                                                 .get('src_ip', []))))
        if user_chain:
            breakdown["entity"] += 20
            reasons.append(_reason("entity", 20, f"actor {', '.join(sorted(user_chain))} is an account that "
                                                 "gained access earlier in this incident",
                                   group=group.group_id, incident_groups=incident_groups))
        if group.stage == 3 and group.target_users & incident.attempted_users:
            users = sorted(group.target_users & incident.attempted_users)
            reasons.append(_reason("entity", 0, f"access for {', '.join(users)}, the account(s) targeted by the "
                                                "failed attempts", group=group.group_id))
        shared_tools = group.tools & incident.tools
        if shared_tools:
            breakdown["entity"] += 5
            reasons.append(_reason("entity", 5, f"same tool fingerprint {', '.join(sorted(shared_tools))} "
                                                "(user-agent, weak evidence)", group=group.group_id))
        breakdown["entity"] = min(breakdown["entity"], 40)

        # ---- temporal
        minutes = gap / 60
        points = 20 if minutes <= 5 else 16 if minutes <= 15 else 12 if minutes <= 30 else 6
        breakdown["temporal"] = points
        reasons.append(_reason("temporal", points, f"gap to incident activity {_fmt_gap(gap)}"))

        # ---- behaviour (best relation to any member)
        best_points, best_text = 0, ""
        for member in incident.core():
            if self.model.is_progression(member.cls, group.cls):
                cand, text = 30, f"{member.cls} -> {group.cls} is a known attack progression"
            elif self.model.is_progression(group.cls, member.cls):
                cand, text = 25, f"{group.cls} usually precedes {member.cls} (interleaved activity)"
            elif member.stage == group.stage:
                cand, text = 20, f"same stage as {member.cls} ({self.model.stage_names.get(group.stage)})"
            elif member.stage is not None and group.stage > member.stage:
                cand, text = 10, f"later stage than {member.cls}, no known progression"
            else:
                cand, text = 5, f"earlier stage than {member.cls}"
            if cand > best_points:
                best_points, best_text = cand, text
        breakdown["behavior"] = best_points
        reasons.append(_reason("behavior", best_points, best_text, group_class=group.cls))

        # ---- MITRE (Wazuh rule mappings only)
        group_levels = [TACTIC_ORDER[t] for t in group.tactics if t in TACTIC_ORDER]
        inc_level = incident.tactic_level
        if group_levels and inc_level is not None:
            if max(group_levels) > inc_level:
                breakdown["mitre"] = 10
                reasons.append(_reason("mitre", 10, f"Wazuh tactics {sorted(group.tactics)} progress beyond "
                                                    "the incident's tactics (rule mapping, not proof)"))
            elif max(group_levels) == inc_level:
                breakdown["mitre"] = 5
                reasons.append(_reason("mitre", 5, "Wazuh tactics at the same kill-chain level"))

        return Evaluation(incident, float(sum(breakdown.values())), breakdown, reasons)

    # ---------------------------------------------------------------- incident record
    def build_record(self, inc: IncidentState) -> dict[str, Any]:
        core = inc.core()
        stages: dict[int, dict[str, Any]] = {}
        for g in sorted(core, key=lambda x: (x.first or dt.datetime.min.replace(tzinfo=dt.timezone.utc))):
            stage = g.stage if g.stage is not None else -1
            entry = stages.setdefault(stage, {"stage": stage, "stage_name": self.model.stage_names.get(stage),
                                              "classes": [], "groups": [], "first_seen": g.raw.get("first_seen"),
                                              "last_seen": g.raw.get("last_seen")})
            if g.cls not in entry["classes"]:
                entry["classes"].append(g.cls)
            entry["groups"].append(g.group_id)
            entry["first_seen"] = min(entry["first_seen"], g.raw.get("first_seen"))
            entry["last_seen"] = max(entry["last_seen"], g.raw.get("last_seen"))
        stage_list = [stages[k] for k in sorted(stages)]

        max_stage = inc.max_stage
        max_level = max([g.max_level for g in core] or [0])
        severity = STAGE_SEVERITY.get(max_stage, "Low")
        basis = [f"highest stage reached: {max_stage} ({self.model.stage_names.get(max_stage)}) -> {severity}"]
        if max_level >= 12 and severity != "Critical":
            severity = SEVERITIES[SEVERITIES.index(severity) + 1]
            basis.append(f"raised to {severity}: Wazuh rule level {max_level} >= 12")

        join_scores = [m.score for m in inc.members if m.role == "member" and m.score is not None]
        if len(core) == 1:
            confidence, conf_basis = "Low", "single event group, no corroborating activity"
        elif join_scores and sum(join_scores) / len(join_scores) >= 75:
            confidence, conf_basis = "High", f"average correlation score {sum(join_scores) / len(join_scores):.0f}"
        else:
            avg = sum(join_scores) / len(join_scores) if join_scores else 0
            confidence, conf_basis = "Medium", f"average correlation score {avg:.0f}"

        target_weight: Counter[str] = Counter()
        for g in core:
            for target in g.targets:
                target_weight[target] += g.alert_count
        primary_target = target_weight.most_common(1)[0][0] if target_weight else None
        src = sorted(inc.src)
        # Title from the distinct MITRE tactics observed, in stage order (more precise than
        # stage names: a lone account-creation reads "Persistence", not "Initial access attempt").
        tactic_labels, seen = [], set()
        for g in sorted(core, key=lambda x: (x.stage if x.stage is not None else 0)):
            cls = self.model.classes.get(g.cls)
            label = (cls.tactic if cls and cls.tactic else g.cls).replace("_", " ")
            if (g.stage or 0) > 0 and label not in seen:
                seen.add(label)
                tactic_labels.append(label)
        title = " -> ".join(t.capitalize() for t in tactic_labels) or "Suspicious activity"
        title += f" against {primary_target or 'unknown target'}"
        if src:
            title += f" from {', '.join(src[:2])}{' (+more)' if len(src) > 2 else ''}"

        mitre_ids = sorted({i for g in core for i in (g.raw.get("behavior_json") or {})
                            .get("wazuh_mitre", {}).get("ids", [])})
        entities = {
            "targets": sorted(inc.targets), "src_ip": src, "tools": sorted(inc.tools),
            "attempted_users": sorted(inc.attempted_users), "compromised_users": sorted(inc.compromised_users),
            "wazuh_mitre_ids": mitre_ids,
            "wazuh_mitre_tactics": sorted({t for g in core for t in g.tactics}),
            "alert_count": sum(g.alert_count for g in core),
            "context_groups": [m.group.group_id for m in inc.members if m.role == "context"],
        }
        content = sorted((m.group.group_id, m.role, m.group.alert_count, m.group.raw.get("last_seen") or "")
                         for m in inc.members)
        content_hash = hashlib.sha1(json.dumps(content).encode("utf-8")).hexdigest()
        previous = inc.record
        version = int(previous.get("version") or 0)
        if previous.get("content_hash") != content_hash:
            version += 1
        return {
            "incident_id": inc.incident_id, "title": title, "status": inc.status,
            "resolution": previous.get("resolution"), "severity": severity,
            "severity_basis_json": {"basis": basis, "max_stage": max_stage, "max_rule_level": max_level,
                                    "confidence_basis": conf_basis,
                                    "policy": "deterministic; LLM severity is advisory only"},
            "confidence": confidence,
            "first_seen": min(s["first_seen"] for s in stage_list) if stage_list else None,
            "last_seen": max(s["last_seen"] for s in stage_list) if stage_list else None,
            "primary_target": primary_target, "suspected_source": ", ".join(src) or None,
            "entities_json": entities, "stages_json": stage_list, "content_hash": content_hash,
            "version": max(version, 1), "created_at": previous.get("created_at"),
        }

    # ---------------------------------------------------------------- main loop
    def _load_incidents(self) -> dict[str, IncidentState]:
        incidents: dict[str, IncidentState] = {}
        for row in self.store.load_incidents(exclude_status="closed"):
            state = IncidentState(row["incident_id"], row["status"], row)
            for link in self.store.incident_members(row["incident_id"]):
                state.members.append(Member(GroupView.of(link["group"]), link["role"], link["score"],
                                            link["reasons"]))
            incidents[state.incident_id] = state
        return incidents

    def run(self) -> dict[str, Any]:
        started = time.perf_counter()
        groups = [GroupView.of(g) for g in self.store.list_groups(statuses=("new", "updated"))]
        groups.sort(key=lambda g: (g.raw.get("first_seen") or "", g.group_id))
        stats: dict[str, Any] = Counter()
        if not groups:
            dormant = self._mark_dormant({})
            return {"groups_evaluated": 0, "incidents_marked_dormant": dormant,
                    "duration_ms": round((time.perf_counter() - started) * 1000)}
        run_id = self.store.start_run("correlate", {"settings": self.settings.__dict__})
        try:
            incidents = self._load_incidents()
            membership = self.store.group_memberships()
            for group in groups:
                self._process(group, incidents, membership, run_id, stats)
            for inc in incidents.values():
                if inc.touched:
                    self.store.save_incident(self.build_record(inc), created=inc.created)
            stats["incidents_marked_dormant"] = self._mark_dormant(incidents)
            result = {"groups_evaluated": len(groups), **dict(stats),
                      "duration_ms": round((time.perf_counter() - started) * 1000), "run_id": run_id}
            self.store.finish_run(run_id, "success", result)
            log.info("Correlation: %s", result)
            return result
        except Exception as exc:
            self.store.finish_run(run_id, "error", dict(stats), str(exc))
            raise

    def _process(self, group: GroupView, incidents: dict[str, IncidentState], membership: dict[str, tuple[str, str]],
                 run_id: int, stats: Counter) -> None:
        gid = group.group_id
        # Already attached (group grew): refresh the incident, do not re-decide membership.
        if gid in membership:
            incident_id, role = membership[gid]
            inc = incidents.get(incident_id)
            if inc is not None:
                for member in inc.members:
                    if member.group.group_id == gid:
                        member.group = group
                inc.touched = True
            self.store.set_group_status(gid, "correlated" if role == "member" else "context_only")
            self.store.add_decision(run_id, gid, incident_id, None, None, "member_updated",
                                    [_reason("lifecycle", 0, "group already belongs to this incident; "
                                                             "incident aggregates refreshed")])
            stats["members_updated"] += 1
            return

        # Infrastructure / attacker targets never host an incident (Wazuh manager, OPNsense,
        # the attacker's own address for return/scan-back traffic).
        if self.excluded_targets and (group.targets & self.excluded_targets):
            self.store.set_group_status(gid, "no_incident")
            self.store.add_decision(run_id, gid, None, None, None, "excluded_target",
                                    [_reason("policy", 0, f"target {sorted(group.targets)} is infrastructure or "
                                             "the attacker's own address, not a monitored victim")])
            stats["excluded_target"] += 1
            return

        candidates = [inc for inc in incidents.values()
                      if inc.status != "closed" and (group.targets & inc.targets or group.src & inc.src)]
        evaluations = [self.evaluate(group, inc) for inc in candidates]
        passing = [e for e in evaluations if e.gate is None]
        passing.sort(key=lambda e: (e.score, e.incident.last or dt.datetime.min.replace(tzinfo=dt.timezone.utc)),
                     reverse=True)
        best = passing[0] if passing and passing[0].score >= self.settings.join_threshold else None

        target_incident: IncidentState | None = None
        if best is not None:
            target_incident = best.incident
            target_incident.members.append(Member(group, "member", best.score, best.reasons))
            target_incident.touched = True
            membership[gid] = (target_incident.incident_id, "member")
            self.store.set_group_status(gid, "correlated")
            stats["groups_joined"] += 1
        else:
            aggregate = self._find_aggregation_incident(group, incidents)
            if aggregate is not None:
                inc, reasons = aggregate
                inc.members.append(Member(group, "member", None, reasons))
                inc.touched = True
                membership[gid] = (inc.incident_id, "member")
                self.store.set_group_status(gid, "correlated")
                self.store.add_incident_group(inc.incident_id, gid, "member", None, reasons)
                self.store.add_decision(run_id, gid, inc.incident_id, None, None, "aggregated", reasons)
                stats["aggregated"] += 1
                return  # repeated technique merged; no new incident, no evaluation rows
        if target_incident is None and group.can_seed:
            target_incident = self._create(group, incidents)
            membership[gid] = (target_incident.incident_id, "member")
            self.store.set_group_status(gid, "correlated")
            stats["incidents_created"] += 1

        # Record every evaluation (needed for explainability and precision/recall).
        for ev in evaluations:
            if best is not None and ev is best:
                decision = "joined"
            elif ev.gate is not None:
                decision = "rejected_gate"
            elif ev.score >= self.settings.link_threshold:
                decision = "possible_link"
            else:
                decision = "rejected_score"
            self.store.add_decision(run_id, gid, ev.incident.incident_id, ev.score, ev.breakdown, decision,
                                    ev.reasons)
            if target_incident is not None and ev.incident is not target_incident:
                if decision in ("possible_link", "rejected_score") and ev.score >= self.settings.link_threshold:
                    self.store.add_link(target_incident.incident_id, ev.incident.incident_id, "possible_link",
                                        ev.score, ev.reasons)
                    stats["possible_links"] += 1
                elif decision == "rejected_gate" and group.src & ev.incident.src:
                    self.store.add_link(target_incident.incident_id, ev.incident.incident_id, "same_source",
                                        None, ev.reasons)
                    stats["same_source_links"] += 1

        if target_incident is not None and best is None:
            self.store.add_decision(run_id, gid, target_incident.incident_id, None, None, "created",
                                    [_reason("seed", 0, group.seed_reason)])
            return
        if target_incident is not None:
            self.store.add_incident_group(target_incident.incident_id, gid, "member", best.score, best.reasons)
            return

        # Not an incident member: operational context next to a compromise?
        context = self._context_incident(group, incidents)
        if context is not None:
            inc, gap = context
            reasons = [_reason("context", 0, f"{group.cls} on {', '.join(sorted(group.targets & inc.targets))} "
                                             f"{_fmt_gap(gap)} from activity of an incident that reached stage "
                                             f"{inc.max_stage}; shown as context, not as attack evidence")]
            inc.members.append(Member(group, "context", None, reasons))
            inc.touched = True
            membership[gid] = (inc.incident_id, "context")
            self.store.add_incident_group(inc.incident_id, gid, "context", None, reasons)
            self.store.set_group_status(gid, "context_only")
            self.store.add_decision(run_id, gid, inc.incident_id, None, None, "context", reasons)
            stats["context_attached"] += 1
            return

        best_seen = max((e.score for e in evaluations), default=None)
        why = group.seed_reason
        if best_seen is not None:
            why += f"; best correlation score {best_seen:.0f} < {self.settings.join_threshold}"
        self.store.set_group_status(gid, "no_incident")
        self.store.add_decision(run_id, gid, None, best_seen, None, "no_incident", [_reason("seed", 0, why)])
        stats["no_incident"] += 1

    def _create(self, group: GroupView, incidents: dict[str, IncidentState]) -> IncidentState:
        day = (group.raw.get("first_seen") or "")[:10].replace("-", "") or "00000000"
        incident_id = self.store.next_incident_id(day)
        state = IncidentState(incident_id, "open", {"incident_id": incident_id}, created=True, touched=True)
        state.members.append(Member(group, "member", None,
                                    [_reason("seed", 0, f"incident created by this group: {group.seed_reason}")]))
        # Persist the row now so links/memberships can reference it.
        record = self.build_record(state)
        self.store.save_incident(record, created=True)
        self.store.add_incident_group(incident_id, group.group_id, "member", None, state.members[0].reasons)
        state.record = record
        incidents[incident_id] = state
        return state

    def _find_aggregation_incident(self, group: GroupView, incidents: dict[str, IncidentState]
                                   ) -> tuple[IncidentState, list[dict[str, Any]]] | None:
        """Repeated standalone technique on one host -> merge into the existing open incident of the
        same behaviour class on that target, instead of creating a duplicate. Restricted to local
        events (no source IP), so network attacks still correlate by source as usual."""
        if not self.settings.aggregate_repeats or group.src or group.stage in (0, None) or group.requires_context:
            return None
        best: tuple[IncidentState, list[dict[str, Any]], float] | None = None
        for inc in incidents.values():
            if inc.status not in ACTIVE_STATUSES:
                continue
            shared = group.targets & inc.targets
            if not shared:
                continue
            if not any(m.role == "member" and m.group.cls == group.cls and not m.group.src
                       for m in inc.members):
                continue
            gap = _gap_seconds(group, inc)
            if gap is None or gap > self.timeout.total_seconds():
                continue
            if best is None or gap < best[2]:
                reasons = [_reason("aggregation", 0, f"repeated {group.cls} on {', '.join(sorted(shared))} "
                                   f"{_fmt_gap(gap)} from the same technique already in this incident; merged "
                                   "to avoid duplicate incidents for one repeated action")]
                best = (inc, reasons, gap)
        return (best[0], best[1]) if best else None

    def _context_incident(self, group: GroupView, incidents: dict[str, IncidentState]
                          ) -> tuple[IncidentState, float] | None:
        if group.stage not in (0, None):
            return None
        best = None
        for inc in incidents.values():
            if inc.status not in ACTIVE_STATUSES or inc.max_stage < 3 or not group.targets & inc.targets:
                continue
            gap = _gap_seconds(group, inc)
            if gap is None or gap > self.context_window.total_seconds():
                continue
            if best is None or gap < best[1]:
                best = (inc, gap)
        return best

    def _mark_dormant(self, incidents: dict[str, IncidentState]) -> int:
        reference = parse_time(self.store.max_alert_ts())
        if reference is None:
            return 0
        cutoff = reference - self.timeout
        return self.store.mark_dormant(_iso(cutoff))


def _iso(value: dt.datetime) -> str:
    value = value.astimezone(dt.timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"
