#!/usr/bin/env python3
"""SOC Copilot V6 - deterministic entity extraction.

Each normalized alert yields a flat entity record. Every value comes from a
named source field (``provenance``) so a correlation decision can always say
*where* a matching IP/user/tool was observed.

Rules
- Missing or invalid values produce empty lists, never placeholders: two empty
  values must never count as a match later.
- IP addresses are validated with ``ipaddress``.
- Tool fingerprints come from user-agent strings in the raw log. They are easy
  to spoof, so the correlation engine treats them as weak evidence only.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from pathlib import Path
from typing import Any

log = logging.getLogger("soc.entities")
DEFAULT_ASSETS = Path(__file__).resolve().parent / "config" / "assets.json"


def load_excluded_targets(path: str | Path | None = DEFAULT_ASSETS) -> set[str]:
    """Targets that must never host an incident: infrastructure (Wazuh manager, OPNsense) and the
    attacker's own address (return/scan-back traffic). Returns the set of target tokens to drop,
    matching both a resolved host name and the bare-IP form 'ip:<addr>'."""
    if path is None:
        return set()
    source = Path(path)
    if not source.is_file():
        return set()
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return set()
    out: set[str] = set()
    for key in ("infrastructure", "attackers"):
        for value in raw.get(key, []) if isinstance(raw, dict) else []:
            token = str(value).strip()
            if not token or token.startswith("_"):
                continue
            try:
                ip = str(ipaddress.ip_address(token))
                out.update({ip, f"ip:{ip}"})
            except ValueError:
                out.add(token)  # a host name
    return out


def load_asset_map(path: str | Path | None = DEFAULT_ASSETS) -> dict[str, str]:
    """Load the static IP -> host-name map (config/assets.json). Returns {} if absent/invalid."""
    if path is None:
        return {}
    source = Path(path)
    if not source.is_file():
        return {}
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        log.warning("Could not read asset map %s: %s", source, exc)
        return {}
    assets = raw.get("assets", raw) if isinstance(raw, dict) else {}
    out: dict[str, str] = {}
    for ip, name in assets.items() if isinstance(assets, dict) else []:
        if str(ip).startswith("_"):  # skip _comment / _how_to keys
            continue
        try:
            canonical = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            log.warning("Asset map: '%s' is not a valid IP; ignored.", ip)
            continue
        if name and str(name).strip():
            out[canonical] = str(name).strip()
    return out

LIST_FIELDS = ("src_ip", "dst_ip", "dst_port", "src_port", "target_user", "actor_user",
               "command", "url", "http_status", "tool")

# (field in data, entity type) - first match per entity type wins for provenance.
DATA_FIELDS: list[tuple[str, str]] = [
    ("srcip", "src_ip"), ("src_ip", "src_ip"),
    ("dstip", "dst_ip"), ("dest_ip", "dst_ip"),
    ("dstport", "dst_port"), ("dest_port", "dst_port"),
    ("srcport", "src_port"), ("src_port", "src_port"),
    ("dstuser", "target_user"), ("user", "target_user"),
    ("srcuser", "actor_user"),
    ("command", "command"),
    ("url", "url"),
]

TOOL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("nmap", re.compile(r"nmap", re.I)),
    ("gobuster", re.compile(r"gobuster", re.I)),
    ("sqlmap", re.compile(r"sqlmap", re.I)),
    ("hydra", re.compile(r"hydra", re.I)),
    ("nikto", re.compile(r"nikto", re.I)),
    ("dirb", re.compile(r"\bdirb\b|dirbuster", re.I)),
    ("wfuzz", re.compile(r"wfuzz", re.I)),
    ("ffuf", re.compile(r"\bffuf\b|Fuzz Faster", re.I)),
    ("wpscan", re.compile(r"wpscan", re.I)),
    ("metasploit", re.compile(r"metasploit|\bmsf\b", re.I)),
    ("curl", re.compile(r"\bcurl/", re.I)),
    ("python-requests", re.compile(r"python-requests|python-urllib", re.I)),
]

_ACCESS_LOG_IP = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s")
_SSH_FROM_IP = re.compile(r"\bfrom (\d{1,3}(?:\.\d{1,3}){3})\b")
_QUOTED = re.compile(r'"([^"]*)"')

# Rule groups / data keys that mark an alert produced by a network sensor
# (Suricata, OPNsense) where the Wazuh agent is the sensor, not the victim.
NETWORK_SENSOR_GROUPS = {"ids", "suricata"}


def _valid_ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _scalar(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text or None


def _is_web(alert: dict[str, Any]) -> bool:
    groups = set(alert.get("rule_groups") or [])
    decoder = str(alert.get("decoder") or "").lower()
    return "web" in groups or "accesslog" in groups or "web" in decoder or "accesslog" in decoder \
        or str(alert.get("rule_id", "")).startswith("311")


def _is_network_sensor(alert: dict[str, Any], data: dict[str, Any]) -> bool:
    groups = {g.lower() for g in alert.get("rule_groups") or []}
    return bool(groups & NETWORK_SENSOR_GROUPS) or "event_type" in data or "Suricata" in str(
        alert.get("description", ""))


def _user_agent(full_log: str) -> str:
    """Last quoted field of a combined access log line is the user-agent."""
    quoted = _QUOTED.findall(full_log)
    return quoted[-1] if len(quoted) >= 3 else ""


def extract_entities(alert: dict[str, Any], agent_ips: dict[str, str] | None = None,
                     asset_map: dict[str, str] | None = None) -> dict[str, Any]:
    """Return {"target": str|None, <list fields>: [..], "provenance": {type: [fields]}}.

    agent_ips: IP -> host learned from Wazuh alerts (empty when agents register as 'any').
    asset_map: curated IP -> host from config/assets.json; takes precedence, so a
    network-sensor target resolves to the same name the host's own agent uses.
    """
    agent_ips = agent_ips or {}
    asset_map = asset_map or {}
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    full_log = str(alert.get("full_log") or "")
    values: dict[str, list[str]] = {name: [] for name in LIST_FIELDS}
    provenance: dict[str, list[str]] = {}

    def add(kind: str, value: str | None, source: str) -> None:
        if value is None:
            return
        if value not in values[kind]:
            values[kind].append(value)
        sources = provenance.setdefault(kind, [])
        if source not in sources:
            sources.append(source)

    for field, kind in DATA_FIELDS:
        raw = _scalar(data.get(field))
        if raw is None:
            continue
        if kind in ("src_ip", "dst_ip"):
            add(kind, _valid_ip(raw), f"data.{field}")
        elif kind in ("dst_port", "src_port"):
            add(kind, raw if raw.isdigit() else None, f"data.{field}")
        else:
            add(kind, raw, f"data.{field}")

    # Suricata EVE nests the signature; keep its fields reachable.
    alert_block = data.get("alert") if isinstance(data.get("alert"), dict) else {}

    if _is_web(alert):
        status = _scalar(data.get("id"))
        if status and status.isdigit() and len(status) == 3:
            add("http_status", status, "data.id")
        if not values["src_ip"]:
            match = _ACCESS_LOG_IP.match(full_log)
            if match:
                add("src_ip", _valid_ip(match.group(1)), "full_log:access_log_client")
        agent_string = _user_agent(full_log)
        for tool, pattern in TOOL_PATTERNS:
            if agent_string and pattern.search(agent_string):
                add("tool", tool, "full_log:user_agent")
    if not values["src_ip"] and "sshd" in str(alert.get("decoder") or "") + full_log[:200]:
        match = _SSH_FROM_IP.search(full_log)
        if match:
            add("src_ip", _valid_ip(match.group(1)), "full_log:sshd_from")

    # Target asset: the monitored host, unless the alert comes from a network sensor.
    host_map = {**agent_ips, **asset_map}  # curated asset map wins over learned agent IPs
    target, target_source = None, None
    if _is_network_sensor(alert, data) and values["dst_ip"]:
        dst = values["dst_ip"][0]
        if dst in host_map:
            source = "data.dest_ip->asset" if dst in asset_map else "data.dest_ip->agent"
            target, target_source = host_map[dst], source
        else:
            target, target_source = f"ip:{dst}", "data.dest_ip"
    elif alert.get("agent") and alert.get("agent") != "unknown":
        target, target_source = str(alert["agent"]), "agent.name"
    if target_source:
        provenance["target"] = [target_source]

    signature = _scalar(alert_block.get("signature"))
    return {
        "target": target,
        **{k: sorted(v) for k, v in values.items()},
        "ids_signature": signature,
        "provenance": provenance,
    }


def merge_entities(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Union of several entity records (used for group aggregates)."""
    merged: dict[str, Any] = {name: set() for name in LIST_FIELDS}
    targets: set[str] = set()
    provenance: dict[str, set[str]] = {}
    for record in records:
        if record.get("target"):
            targets.add(record["target"])
        for name in LIST_FIELDS:
            merged[name].update(record.get(name) or [])
        for kind, sources in (record.get("provenance") or {}).items():
            provenance.setdefault(kind, set()).update(sources)
    return {
        "targets": sorted(targets),
        **{k: sorted(v) for k, v in merged.items()},
        "provenance": {k: sorted(v) for k, v in provenance.items()},
    }
