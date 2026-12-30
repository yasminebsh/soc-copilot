#!/usr/bin/env python3
"""SOC Copilot V6 - ingestion layer.

Responsibilities
- Normalize Wazuh alerts into the V5 alert shape (so mitre_rag.py and
  soc_guardrails.py keep working) plus V6 fields: stable ``alert_id``, UTC
  timestamp, rule groups, decoder, log location and agent IP. V5 dropped these.
- Fetch from the Wazuh Indexer with ``search_after`` pagination inside a fixed
  time window, report total matched vs fetched, and never drop alerts silently:
  when ``max_alerts`` is reached the checkpoint stops at the last stored alert,
  so the next run continues from there.
- Import JSONL files for offline replay: raw ``alerts.json`` lines, Indexer
  hits (``{"_id": ..., "_source": ...}``) or V5 analysis records.

Idempotency: every alert gets a stable ``alert_id`` and the store's primary key
rejects duplicates, so overlapping windows and repeated runs are harmless.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

log = logging.getLogger("soc.ingest")

UTC = dt.timezone.utc
CHECKPOINT_KEY = "indexer_checkpoint"
MAX_PAGE_SIZE = 10_000  # OpenSearch index.max_result_window default
_COMPACT_OFFSET = re.compile(r"([+-]\d{2})(\d{2})$")

# Sort used for search_after. "id" is the Wazuh alert id (keyword in the Wazuh
# template); it makes the order total when several alerts share a timestamp.
SEARCH_SORT = [
    {"timestamp": {"order": "asc"}},
    {"id": {"order": "asc", "unmapped_type": "keyword"}},
]


# --------------------------------------------------------------------------- time
def parse_time(value: Any) -> dt.datetime | None:
    """Parse Wazuh/Indexer timestamps ("...+0100", "...Z", epoch ms) to aware UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        # Exact millisecond arithmetic (avoids float rounding of value / 1000).
        return dt.datetime(1970, 1, 1, tzinfo=UTC) + dt.timedelta(milliseconds=value)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = _COMPACT_OFFSET.sub(r"\1:\2", text)  # +0100 -> +01:00 (Python < 3.11)
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def to_utc_iso(value: dt.datetime) -> str:
    """Fixed-width UTC string, safe for lexicographic sorting: 2026-11-07T10:28:19.908Z."""
    value = value.astimezone(UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


# --------------------------------------------------------------------------- normalization
def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _manager_name(manager: Any) -> str:
    if isinstance(manager, dict):
        return str(manager.get("name") or "")
    return str(manager or "")


def _content_hash(alert: dict[str, Any]) -> str:
    stable = {k: alert.get(k) for k in ("timestamp", "agent", "rule_id", "description", "data", "full_log")}
    raw = json.dumps(stable, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:20]


def compute_alert_id(alert: dict[str, Any]) -> str:
    """Stable identity. Prefer Wazuh's own alert id, then the index _id, then a content hash."""
    wazuh_id = alert.get("wazuh_id")
    if wazuh_id:
        manager = _manager_name(alert.get("manager"))
        return f"wz:{manager}:{wazuh_id}" if manager else f"wz:{wazuh_id}"
    if alert.get("index_id"):
        return f"ix:{alert['index_id']}"
    return f"h:{_content_hash(alert)}"


def normalize_alert(source: dict[str, Any], index_id: str | None = None,
                    index_name: str | None = None) -> dict[str, Any]:
    """Normalize a raw Wazuh alert, an Indexer _source, or a V5 record/alert."""
    if not isinstance(source, dict):
        raise TypeError("alert source must be a JSON object")
    if "rule" not in source and isinstance(source.get("alert"), dict):
        source = source["alert"]  # V5 analysis record -> its alert

    rule = source.get("rule")
    if isinstance(rule, dict):
        agent = source.get("agent") if isinstance(source.get("agent"), dict) else {}
        decoder = source.get("decoder") if isinstance(source.get("decoder"), dict) else {}
        timestamp = source.get("timestamp") or source.get("@timestamp") or ""
        groups = rule.get("groups") or []
        alert: dict[str, Any] = {
            # --- V5-compatible fields
            "timestamp": str(timestamp),
            "agent": str(agent.get("name") or "unknown"),
            "agent_id": agent.get("id"),
            "rule_id": str(rule.get("id", "unknown")),
            "rule_level": _int(rule.get("level")),
            "description": str(rule.get("description", "")),
            "mitre": rule.get("mitre"),
            "data": source.get("data") if isinstance(source.get("data"), dict) else {},
            "full_log": str(source.get("full_log") or ""),
            "occurrences": 1,
            "first_seen": str(timestamp),
            "last_seen": str(timestamp),
            "manager": source.get("manager"),
            # --- V6 additions
            "wazuh_id": source.get("id"),
            "agent_ip": agent.get("ip"),
            "rule_groups": [str(g) for g in groups] if isinstance(groups, list) else [str(groups)],
            "decoder": decoder.get("name"),
            "location": source.get("location"),
            "source_format": "wazuh",
        }
    else:
        # Already-normalized V4/V5 alert (V5 analysis files). Wazuh id, rule
        # groups and decoder were dropped by V5, so they stay empty here.
        alert = dict(source)
        alert.setdefault("timestamp", "")
        alert.setdefault("agent", "unknown")
        alert.setdefault("agent_id", None)
        alert["rule_id"] = str(alert.get("rule_id", "unknown"))
        alert["rule_level"] = _int(alert.get("rule_level"))
        alert.setdefault("description", "")
        alert.setdefault("mitre", None)
        if not isinstance(alert.get("data"), dict):
            alert["data"] = {}
        alert["full_log"] = str(alert.get("full_log") or "")
        alert.setdefault("occurrences", 1)
        alert.setdefault("first_seen", alert.get("timestamp", ""))
        alert.setdefault("last_seen", alert.get("timestamp", ""))
        alert.setdefault("manager", None)
        alert.setdefault("wazuh_id", None)
        alert.setdefault("agent_ip", None)
        alert.setdefault("rule_groups", [])
        alert.setdefault("decoder", None)
        alert.setdefault("location", None)
        alert["source_format"] = "v5_record"

    parsed = parse_time(alert.get("timestamp"))
    alert["ts_utc"] = to_utc_iso(parsed) if parsed else ""
    alert["index_id"] = index_id or alert.get("index_id")
    alert["index_name"] = index_name or alert.get("index_name")
    alert["alert_id"] = compute_alert_id(alert)
    return alert


# --------------------------------------------------------------------------- indexer
class SearchClient(Protocol):
    def search(self, body: dict[str, Any]) -> dict[str, Any]: ...


class IndexerClient:
    """Minimal Wazuh Indexer (OpenSearch) client with retry on transient errors."""

    def __init__(self, url: str, index_pattern: str, username: str, password: str,
                 verify_tls: bool = False, ca_cert: str | None = None,
                 timeout: int = 45, retries: int = 2):
        import requests  # imported here so unit tests do not need it
        # requests' session.verify accepts a CA-bundle path, True (system bundle), or False.
        # A self-signed Wazuh Indexer must be verified against its own root CA (ca_cert),
        # not the system bundle, so ca_cert takes precedence over the verify_tls flag.
        if ca_cert:
            verify: "bool | str" = ca_cert
        else:
            verify = bool(verify_tls)
        if not verify:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self._requests = requests
        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify
        self.search_url = f"{url.rstrip('/')}/{index_pattern}/_search"
        self.timeout = timeout
        self.retries = retries

    def search(self, body: dict[str, Any]) -> dict[str, Any]:
        for attempt in range(self.retries + 1):
            try:
                response = self._session.post(self.search_url, json=body, timeout=self.timeout)
                response.raise_for_status()
            except self._requests.RequestException as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                transient = status is None or status >= 500
                if not transient or attempt == self.retries:
                    details = getattr(getattr(exc, "response", None), "text", "") or ""
                    raise RuntimeError(f"Wazuh Indexer request failed: {exc}. {details[:400]}") from exc
                wait = 2 ** attempt
                log.warning("Indexer request failed (%s); retry %d/%d in %ss",
                            exc, attempt + 1, self.retries, wait)
                time.sleep(wait)
                continue
            try:
                payload = response.json()
            except ValueError as exc:  # includes requests' JSONDecodeError
                raise RuntimeError("Wazuh Indexer returned invalid JSON.") from exc
            if not isinstance(payload, dict):
                raise RuntimeError("Wazuh Indexer returned an unexpected JSON payload.")
            return payload
        raise RuntimeError("unreachable")


def build_query(start_iso: str, end_iso: str, min_level: int, include_syscheck: bool,
                exclude_rules: list[str]) -> dict[str, Any]:
    must_not: list[dict[str, Any]] = [] if include_syscheck else [{"term": {"rule.groups": "syscheck"}}]
    if exclude_rules:
        must_not.append({"terms": {"rule.id": list(exclude_rules)}})
    return {"bool": {
        "filter": [
            {"range": {"rule.level": {"gte": min_level}}},
            {"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}},
        ],
        "must_not": must_not,
    }}


@dataclass
class FetchResult:
    hits: list[tuple[dict[str, Any], str | None, str | None]] = field(default_factory=list)
    total_matched: int | None = None
    total_relation: str | None = None
    pages: int = 0
    truncated: bool = False
    skipped_no_source: int = 0


def _total(raw: Any) -> tuple[int | None, str | None]:
    if isinstance(raw, dict):
        return _int(raw.get("value")), str(raw.get("relation") or "eq")
    if isinstance(raw, int):
        return raw, "eq"
    return None, None


def fetch_alerts(client: SearchClient, query: dict[str, Any], page_size: int,
                 max_alerts: int) -> FetchResult:
    """Page through every matching alert in ascending time order."""
    page_size = max(1, min(int(page_size), MAX_PAGE_SIZE))
    result = FetchResult()
    search_after: list[Any] | None = None
    while True:
        body: dict[str, Any] = {
            "size": min(page_size, max_alerts - len(result.hits)),
            "sort": SEARCH_SORT,
            "query": query,
            "track_total_hits": result.pages == 0,
        }
        if search_after is not None:
            body["search_after"] = search_after
        payload = client.search(body)
        result.pages += 1
        hits_obj = payload.get("hits") or {}
        if result.pages == 1:
            result.total_matched, result.total_relation = _total(hits_obj.get("total"))
        page = [h for h in (hits_obj.get("hits") or []) if isinstance(h, dict)]
        for hit in page:
            source = hit.get("_source")
            if isinstance(source, dict):
                result.hits.append((source, hit.get("_id"), hit.get("_index")))
            else:
                result.skipped_no_source += 1
                log.warning("Indexer hit %s has no _source; skipped and counted.", hit.get("_id"))
        if len(page) < body["size"]:
            break  # last page
        if len(result.hits) >= max_alerts:
            # Stopped by the cap, not by the data. Only "truncated" if more exist.
            result.truncated = result.total_matched is None or result.total_matched > len(result.hits)
            break
        search_after = page[-1].get("sort")
        if not search_after:
            raise RuntimeError("Indexer hit has no sort values; cannot paginate with search_after.")
    return result


def compute_window(now: dt.datetime, checkpoint: dict[str, Any] | None, hours: int,
                   overlap_minutes: int, ignore_checkpoint: bool = False
                   ) -> tuple[dt.datetime, dt.datetime, str]:
    """Return (start, end, mode). End is fixed for the whole run (consistent paging)."""
    end = now.astimezone(UTC)
    overlap = dt.timedelta(minutes=max(0, overlap_minutes))
    if checkpoint and not ignore_checkpoint:
        cp_ts = parse_time(checkpoint.get("ts"))
        if cp_ts is not None:
            # After a truncated run, resume exactly at the last stored alert (no
            # overlap) so a burst larger than the cap cannot stall progress.
            start = cp_ts if checkpoint.get("truncated") else cp_ts - overlap
            if start >= end:
                start = end - overlap
            return start, end, "checkpoint"
    return end - dt.timedelta(hours=hours), end, "lookback"


def run_ingest(store: Any, client: SearchClient, *, hours: int = 24, min_level: int = 3,
               page_size: int = 500, max_alerts: int = 20_000, overlap_minutes: int = 2,
               include_syscheck: bool = False, exclude_rules: list[str] | None = None,
               ignore_checkpoint: bool = False, now: dt.datetime | None = None) -> dict[str, Any]:
    """Fetch -> normalize -> store, update checkpoint, record the run. Returns stats."""
    exclude_rules = exclude_rules or []
    now = now or dt.datetime.now(UTC)
    checkpoint = store.get_state(CHECKPOINT_KEY)
    start, end, mode = compute_window(now, checkpoint, hours, overlap_minutes, ignore_checkpoint)
    params = {"window_start": to_utc_iso(start), "window_end": to_utc_iso(end), "mode": mode,
              "min_level": min_level, "page_size": page_size, "max_alerts": max_alerts,
              "overlap_minutes": overlap_minutes, "include_syscheck": include_syscheck,
              "exclude_rules": exclude_rules}
    run_id = store.start_run("ingest", params)
    log.info("Ingest run %d: %s -> %s (%s)", run_id, params["window_start"], params["window_end"], mode)
    try:
        t0 = time.perf_counter()
        query = build_query(params["window_start"], params["window_end"], min_level,
                            include_syscheck, exclude_rules)
        fetched = fetch_alerts(client, query, page_size, max_alerts)
        t1 = time.perf_counter()

        alerts, normalize_errors = [], 0
        for source, hit_id, hit_index in fetched.hits:
            try:
                alerts.append(normalize_alert(source, index_id=hit_id, index_name=hit_index))
            except Exception as exc:  # keep going, but never silently
                normalize_errors += 1
                log.error("Could not normalize alert %s: %s", hit_id, exc)
        new, duplicates = store.add_alerts(alerts, run_id)
        t2 = time.perf_counter()

        if fetched.truncated:
            # Never advance past what was actually stored.
            stored_ts = [a["ts_utc"] for a in alerts if a.get("ts_utc")]
            new_checkpoint = {"ts": max(stored_ts) if stored_ts else params["window_start"],
                              "truncated": True}
        else:
            new_checkpoint = {"ts": params["window_end"], "truncated": False}
        store.set_state(CHECKPOINT_KEY, new_checkpoint)

        not_fetched = None
        if fetched.total_matched is not None:
            not_fetched = max(0, fetched.total_matched - len(fetched.hits))
        stats = {
            **params,
            "run_id": run_id,
            "total_matched": fetched.total_matched,
            "total_relation": fetched.total_relation,
            "fetched": len(fetched.hits),
            "pages": fetched.pages,
            "truncated": fetched.truncated,
            "not_fetched_this_run": not_fetched,
            "normalize_errors": normalize_errors,
            "skipped_no_source": fetched.skipped_no_source,
            "new_alerts": new,
            "duplicates_skipped": duplicates,
            "fetch_ms": round((t1 - t0) * 1000),
            "store_ms": round((t2 - t1) * 1000),
            "checkpoint": new_checkpoint,
        }
        if fetched.truncated:
            log.warning("Cap of %d alerts reached: %s matching alerts not fetched yet. "
                        "Checkpoint kept at %s; the next run continues from there.",
                        max_alerts, not_fetched, new_checkpoint["ts"])
            if new == 0:
                log.warning("Truncated run stored no new alert: raise --max-alerts "
                            "(more than %d alerts share the same timestamp window).", max_alerts)
        clean = normalize_errors == 0 and fetched.skipped_no_source == 0
        store.finish_run(run_id, "success" if clean else "partial", stats)
        log.info("Ingest run %d: matched=%s fetched=%d new=%d duplicates=%d pages=%d",
                 run_id, fetched.total_matched, len(fetched.hits), new, duplicates, fetched.pages)
        return stats
    except Exception as exc:
        store.finish_run(run_id, "error", {**params, "run_id": run_id}, str(exc))
        raise


# --------------------------------------------------------------------------- JSONL import
def import_jsonl(store: Any, path: str | Path, min_level: int = 0) -> dict[str, Any]:
    """Import raw Wazuh alerts.json lines, Indexer hits or V5 analysis records."""
    source_path = Path(path).expanduser()
    if not source_path.is_file():
        raise FileNotFoundError(f"JSONL file not found: {source_path}")
    run_id = store.start_run("import", {"file": str(source_path), "min_level": min_level})
    lines = invalid = below_level = normalize_errors = 0
    alerts: list[dict[str, Any]] = []
    try:
        with source_path.open(encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                lines += 1
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    invalid += 1
                    log.warning("%s:%d invalid JSON (%s); counted as invalid.", source_path.name, line_no, exc.msg)
                    continue
                if not isinstance(obj, dict):
                    invalid += 1
                    continue
                index_id = index_name = None
                if isinstance(obj.get("_source"), dict):
                    index_id, index_name, obj = obj.get("_id"), obj.get("_index"), obj["_source"]
                try:
                    alert = normalize_alert(obj, index_id=index_id, index_name=index_name)
                except Exception as exc:
                    normalize_errors += 1
                    log.error("%s:%d could not normalize: %s", source_path.name, line_no, exc)
                    continue
                if alert["rule_level"] < min_level:
                    below_level += 1
                    continue
                alerts.append(alert)
        new, duplicates = store.add_alerts(alerts, run_id)
        stats = {"run_id": run_id, "file": str(source_path), "lines": lines, "invalid_lines": invalid,
                 "normalize_errors": normalize_errors, "below_min_level": below_level,
                 "candidates": len(alerts), "new_alerts": new, "duplicates_skipped": duplicates}
        store.finish_run(run_id, "success" if not (invalid or normalize_errors) else "partial", stats)
        log.info("Import %s: lines=%d new=%d duplicates=%d invalid=%d below_level=%d",
                 source_path.name, lines, new, duplicates, invalid, below_level)
        return stats
    except Exception as exc:
        store.finish_run(run_id, "error", {"file": str(source_path)}, str(exc))
        raise
