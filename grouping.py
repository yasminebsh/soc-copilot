#!/usr/bin/env python3
"""SOC Copilot V6 - event grouping (aggregation of *similar* alerts).

This is the V5 grouping logic made persistent and incremental. It is NOT
incident correlation: different rules always stay in different groups, even
from the same attacker. Correlating groups is the job of correlation.py (3c).

Signature (same as V5, with the target asset added):
- network events (a source IP is known): agent, target, rule, description,
  src_ip, dst_ip, target/actor user. Volatile fields (URL, source port) are
  ignored and reported as variants instead.
- local events: agent, target, rule, description and the full ``data`` object,
  so different sudo commands or packages stay separate.

Changes from V5
- The 5-minute quiet-gap split applies to local events too (V5 merged them
  across days).
- Groups are stored with a stable ``group_id`` and the list of member alerts
  (alerts.group_id); aggregates are recomputed from *all* members, not from the
  latest alert only.
- Incremental: a later alert with the same signature within the window
  extends the existing group, whose status becomes ``updated`` so the
  correlation engine re-evaluates it.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import time
from collections import defaultdict
from typing import Any

from behavior import BehaviorModel
from entities import extract_entities, load_asset_map, merge_entities
from ingest import parse_time

log = logging.getLogger("soc.grouping")

DEFAULT_WINDOW_MINUTES = 5
VARIANT_FIELDS = ("url", "src_port", "dst_port", "http_status", "target_user", "command")
# Fingerprints that indicate an offensive tool (curl / python-requests are too generic).
OFFENSIVE_TOOLS = {"nmap", "gobuster", "sqlmap", "hydra", "nikto", "dirb", "wfuzz", "ffuf",
                   "wpscan", "metasploit"}


def _hash(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def group_signature(alert: dict[str, Any], entities: dict[str, Any]) -> dict[str, Any]:
    signature: dict[str, Any] = {
        "agent": alert.get("agent"),
        "target": entities.get("target"),
        "rule_id": alert.get("rule_id"),
        "description": alert.get("description"),
    }
    if entities.get("src_ip"):
        signature.update(kind="network", src_ip=entities["src_ip"], dst_ip=entities.get("dst_ip") or [],
                         target_user=entities.get("target_user") or [],
                         actor_user=entities.get("actor_user") or [])
    else:
        signature.update(kind="local", data=alert.get("data") or {})
    return signature


def make_group_id(signature_hash: str, first_alert_id: str) -> str:
    return "G-" + hashlib.sha1(f"{signature_hash}|{first_alert_id}".encode("utf-8")).hexdigest()[:16]


def _variants(member_entities: list[dict[str, Any]]) -> dict[str, Any]:
    variants: dict[str, Any] = {}
    for field in VARIANT_FIELDS:
        values: list[str] = []
        for ents in member_entities:
            for value in ents.get(field) or []:
                if value not in values:
                    values.append(value)
        if len(values) > 1:
            variants[field] = {"distinct_count": len(values), "examples": values[:10]}
    return variants


def _wazuh_mitre(alerts: list[dict[str, Any]]) -> dict[str, list[str]]:
    """MITRE IDs/tactics mapped by the Wazuh rules themselves (mapping, not proof)."""
    ids: set[str] = set()
    tactics: set[str] = set()
    for alert in alerts:
        mitre = alert.get("mitre") if isinstance(alert.get("mitre"), dict) else {}
        for key, bucket in (("id", ids), ("tactic", tactics)):
            raw = mitre.get(key) or []
            bucket.update(str(x) for x in ([raw] if isinstance(raw, str) else raw) if x)
    return {"ids": sorted(ids), "tactics": sorted(tactics)}


def build_group_record(group_id: str, members: list[tuple[dict[str, Any], dict[str, Any]]],
                       model: BehaviorModel, status: str) -> dict[str, Any]:
    """Aggregate a group from all its member alerts."""
    alerts = [a for a, _ in members]
    entity_list = [e for _, e in members]
    representative, rep_entities = max(members, key=lambda m: (m[0].get("ts_utc") or "", m[0]["alert_id"]))
    timestamps = [a["ts_utc"] for a in alerts if a.get("ts_utc")]
    max_level = max(int(a.get("rule_level") or 0) for a in alerts)
    merged = merge_entities(entity_list)
    behavior = model.classify(representative)
    tools = set(merged.get("tool") or []) & OFFENSIVE_TOOLS
    can_seed, seed_reason = model.can_seed(behavior["class"], len(alerts), max_level, bool(tools))
    behavior.update(can_seed=can_seed, seed_reason=seed_reason, offensive_tools=sorted(tools),
                    wazuh_mitre=_wazuh_mitre(alerts))
    signature = group_signature(representative, rep_entities)
    return {
        "group_id": group_id,
        "signature": signature,
        "signature_hash": _hash(signature),
        "agent": representative.get("agent"),
        "rule_id": representative.get("rule_id"),
        "description": representative.get("description"),
        "behavior_class": behavior["class"],
        "stage": behavior["stage"],
        "first_seen": min(timestamps) if timestamps else "",
        "last_seen": max(timestamps) if timestamps else "",
        "alert_count": len(alerts),
        "max_level": max_level,
        "entities_json": merged,
        "variants_json": _variants(entity_list),
        "behavior_json": behavior,
        "representative_alert_id": representative["alert_id"],
        "status": status,
    }


def _fits(ts: dt.datetime | None, group: dict[str, Any], window: dt.timedelta) -> float | None:
    """Distance of ts to the group's time span if within the window, else None."""
    first, last = parse_time(group.get("first_seen")), parse_time(group.get("last_seen"))
    if ts is None or first is None or last is None:
        return 0.0 if ts is None and first is None else None
    if first - window <= ts <= last + window:
        if first <= ts <= last:
            return 0.0
        return min(abs((ts - first).total_seconds()), abs((ts - last).total_seconds()))
    return None


def run_grouping(store: Any, model: BehaviorModel, window_minutes: int = DEFAULT_WINDOW_MINUTES,
                 asset_map: dict[str, str] | None = None) -> dict[str, Any]:
    """Group every ungrouped alert in the store. Idempotent: grouped alerts are skipped.

    asset_map: static IP -> host map (config/assets.json); loaded by default when None.
    """
    started = time.perf_counter()
    if asset_map is None:
        asset_map = load_asset_map()
    window = dt.timedelta(minutes=window_minutes)
    alerts = store.ungrouped_alerts()
    stats: dict[str, Any] = {"alerts_processed": len(alerts), "groups_created": 0, "groups_extended": 0,
                             "window_minutes": window_minutes}
    if not alerts:
        stats["duration_ms"] = round((time.perf_counter() - started) * 1000)
        return stats
    run_id = store.start_run("group", {"window_minutes": window_minutes, "config": str(model.config_path)})
    try:
        agent_ips = store.agent_ip_map()
        prepared = []
        for alert in alerts:
            entities = extract_entities(alert, agent_ips, asset_map)
            behavior = model.classify(alert)
            signature_hash = _hash(group_signature(alert, entities))
            prepared.append((alert, entities, behavior, signature_hash))

        index: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for group in store.groups_by_signature(p[3] for p in prepared):
            index[group["signature_hash"]].append(group)

        created: set[str] = set()
        touched: set[str] = set()
        assignments = []
        for alert, entities, behavior, signature_hash in prepared:
            ts = parse_time(alert.get("ts_utc"))
            best, best_distance = None, None
            for group in index[signature_hash]:
                distance = _fits(ts, group, window)
                if distance is not None and (best_distance is None or distance < best_distance):
                    best, best_distance = group, distance
            if best is None:
                best = {"group_id": make_group_id(signature_hash, alert["alert_id"]),
                        "signature_hash": signature_hash, "first_seen": alert.get("ts_utc") or "",
                        "last_seen": alert.get("ts_utc") or "", "status": "new"}
                index[signature_hash].append(best)
                created.add(best["group_id"])
            elif alert.get("ts_utc"):
                best["first_seen"] = min(best["first_seen"] or alert["ts_utc"], alert["ts_utc"])
                best["last_seen"] = max(best["last_seen"] or alert["ts_utc"], alert["ts_utc"])
            touched.add(best["group_id"])
            assignments.append((alert["alert_id"], json.dumps(entities, ensure_ascii=False, sort_keys=True),
                                behavior["class"], best["group_id"]))
        store.assign_alerts(assignments)

        for group_id in sorted(touched):
            if group_id in created:
                status = "new"
            else:
                previous = (store.get_group(group_id) or {}).get("status", "new")
                status = previous if previous in ("new", "updated") else "updated"
            store.upsert_group(build_group_record(group_id, store.group_members(group_id), model, status))

        by_class: dict[str, int] = defaultdict(int)
        for _, _, behavior, _ in prepared:
            by_class[behavior["class"]] += 1
        stats.update(groups_created=len(created), groups_extended=len(touched - created),
                     alerts_by_class=dict(sorted(by_class.items())), asset_map_size=len(asset_map),
                     duration_ms=round((time.perf_counter() - started) * 1000), run_id=run_id)
        store.finish_run(run_id, "success", stats)
        log.info("Grouping: %d alerts -> %d new group(s), %d extended", len(alerts), len(created),
                 len(touched - created))
        return stats
    except Exception as exc:
        store.finish_run(run_id, "error", stats, str(exc))
        raise
