#!/usr/bin/env python3
"""SOC Copilot V6 - persistent store (SQLite, Python standard library only).

One file holds alerts, event groups, incidents, correlation decisions, LLM
analyses, analyst actions, ingestion state and pipeline runs.

Deduplication is enforced by the schema, not by application code:
- alerts.alert_id is the PRIMARY KEY  -> the same alert is stored once;
- incident_groups (incident_id, group_id) is the PRIMARY KEY -> a group is
  attached to an incident once;
- analyses UNIQUE(incident_id, content_hash) -> no repeated LLM analysis of
  unchanged incident content.

Phase 3a implements alert storage, ingestion state and run logging. The other
tables are created now so the schema is stable; their methods arrive in 3b/3c.
"""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = 2

# Columns added after v1. Applied with ALTER TABLE on databases created by v1.
_V2_GROUP_COLUMNS = {
    "signature_hash": "TEXT", "agent": "TEXT", "rule_id": "TEXT", "description": "TEXT",
    "max_level": "INTEGER", "variants_json": "TEXT", "behavior_json": "TEXT",
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id        TEXT PRIMARY KEY,          -- wz:<manager>:<wazuh id> | ix:<index _id> | h:<content hash>
    ts_utc          TEXT NOT NULL,             -- YYYY-MM-DDTHH:MM:SS.mmmZ, lexicographically sortable
    timestamp_raw   TEXT,
    agent           TEXT,
    agent_id        TEXT,
    rule_id         TEXT,
    rule_level      INTEGER,
    rule_groups     TEXT,                      -- JSON list
    description     TEXT,
    source_format   TEXT,                      -- wazuh | v5_record
    index_id        TEXT,
    raw_json        TEXT NOT NULL,             -- normalized alert (JSON)
    entities_json   TEXT,                      -- filled in phase 3b
    behavior_class  TEXT,                      -- filled in phase 3b
    group_id        TEXT,                      -- filled in phase 3b
    first_run_id    INTEGER,
    ingested_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts       ON alerts(ts_utc);
CREATE INDEX IF NOT EXISTS idx_alerts_agent_ts ON alerts(agent, ts_utc);
CREATE INDEX IF NOT EXISTS idx_alerts_group    ON alerts(group_id);

CREATE TABLE IF NOT EXISTS event_groups (
    group_id                TEXT PRIMARY KEY,
    signature               TEXT NOT NULL,
    behavior_class          TEXT,
    stage                   INTEGER,
    first_seen              TEXT,
    last_seen               TEXT,
    alert_count             INTEGER NOT NULL DEFAULT 0,
    entities_json           TEXT,
    representative_alert_id TEXT,
    status                  TEXT NOT NULL DEFAULT 'new',   -- new | updated | correlated | context_only | no_incident
    updated_at              TEXT,
    -- schema v2 (phase 3b)
    signature_hash          TEXT,
    agent                   TEXT,
    rule_id                 TEXT,
    description             TEXT,
    max_level               INTEGER,
    variants_json           TEXT,
    behavior_json           TEXT
);
CREATE INDEX IF NOT EXISTS idx_groups_last_seen ON event_groups(last_seen);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id          TEXT PRIMARY KEY,     -- INC-YYYYMMDD-NNNN
    title                TEXT,
    status               TEXT NOT NULL DEFAULT 'open',   -- open | investigating | dormant | closed
    resolution           TEXT,                 -- true_positive | false_positive | authorized_test | benign
    severity             TEXT,
    severity_basis_json  TEXT,
    confidence           TEXT,
    first_seen           TEXT,
    last_seen            TEXT,
    primary_target       TEXT,
    suspected_source     TEXT,
    entities_json        TEXT,
    stages_json          TEXT,
    content_hash         TEXT,
    version              INTEGER NOT NULL DEFAULT 1,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, last_seen);

CREATE TABLE IF NOT EXISTS incident_groups (
    incident_id  TEXT NOT NULL REFERENCES incidents(incident_id),
    group_id     TEXT NOT NULL REFERENCES event_groups(group_id),
    role         TEXT NOT NULL DEFAULT 'member',  -- member | context
    score        REAL,
    reasons_json TEXT,
    decided_at   TEXT NOT NULL,
    PRIMARY KEY (incident_id, group_id)
);

CREATE TABLE IF NOT EXISTS incident_links (
    incident_id          TEXT NOT NULL REFERENCES incidents(incident_id),
    related_incident_id  TEXT NOT NULL REFERENCES incidents(incident_id),
    link_type            TEXT NOT NULL,       -- possible_link | same_source | continuation
    score                REAL,
    reasons_json         TEXT,
    created_at           TEXT NOT NULL,
    PRIMARY KEY (incident_id, related_incident_id, link_type)
);

CREATE TABLE IF NOT EXISTS correlation_decisions (
    decision_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER,
    group_id        TEXT NOT NULL,
    incident_id     TEXT,                     -- NULL when evaluated against nothing / created new
    score           REAL,
    breakdown_json  TEXT,
    decision        TEXT NOT NULL,            -- joined | possible_link | rejected_gate | rejected_score | created | no_incident
    reasons_json    TEXT,
    decided_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_group ON correlation_decisions(group_id);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id      TEXT NOT NULL REFERENCES incidents(incident_id),
    content_hash     TEXT NOT NULL,
    model            TEXT,
    prompt_tokens    INTEGER,
    eval_tokens      INTEGER,
    duration_ms      INTEGER,
    status           TEXT NOT NULL,           -- success | error
    output_json      TEXT,
    validation_json  TEXT,
    error            TEXT,
    created_at       TEXT NOT NULL,
    UNIQUE (incident_id, content_hash)
);

CREATE TABLE IF NOT EXISTS analyst_actions (
    action_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id  TEXT NOT NULL REFERENCES incidents(incident_id),
    ts           TEXT NOT NULL,
    analyst      TEXT,
    action       TEXT NOT NULL,
    old_status   TEXT,
    new_status   TEXT,
    note         TEXT
);

CREATE TABLE IF NOT EXISTS ingest_state (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,                -- JSON
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    run_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL,               -- ingest | import | correlate | analyze
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    status       TEXT NOT NULL DEFAULT 'running',  -- running | success | error
    params_json  TEXT,
    stats_json   TEXT,
    error        TEXT
);
"""


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


class Store:
    """Thin wrapper around one SQLite connection."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        in_memory = self.path == ":memory:"
        if not in_memory:
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        if not in_memory:
            # WAL lets the dashboard read while the agent writes.
            self.conn.execute("PRAGMA journal_mode = WAL")
        self._init_schema()

    def _init_schema(self) -> None:
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(
                f"Database schema version {version} is newer than this code ({SCHEMA_VERSION}).")
        self.conn.executescript(_SCHEMA)
        # v1 -> v2 migration: add the phase-3b columns if the table predates them.
        existing = {row["name"] for row in self.conn.execute("PRAGMA table_info(event_groups)")}
        for column, sql_type in _V2_GROUP_COLUMNS.items():
            if column not in existing:
                self.conn.execute(f"ALTER TABLE event_groups ADD COLUMN {column} {sql_type}")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_groups_sig ON event_groups(signature_hash, last_seen)")
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ alerts
    def add_alerts(self, alerts: Iterable[dict[str, Any]], run_id: int | None) -> tuple[int, int]:
        """Insert normalized alerts; return (new, duplicates). Idempotent."""
        ingested_at = now_iso()
        new = duplicates = 0
        with self.conn:
            for alert in alerts:
                cur = self.conn.execute(
                    """INSERT OR IGNORE INTO alerts
                       (alert_id, ts_utc, timestamp_raw, agent, agent_id, rule_id, rule_level,
                        rule_groups, description, source_format, index_id, raw_json,
                        first_run_id, ingested_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        alert["alert_id"],
                        alert.get("ts_utc") or "",
                        alert.get("timestamp"),
                        alert.get("agent"),
                        None if alert.get("agent_id") is None else str(alert.get("agent_id")),
                        alert.get("rule_id"),
                        int(alert.get("rule_level") or 0),
                        _dumps(alert.get("rule_groups") or []),
                        alert.get("description"),
                        alert.get("source_format"),
                        alert.get("index_id"),
                        _dumps(alert),
                        run_id,
                        ingested_at,
                    ),
                )
                if cur.rowcount == 1:
                    new += 1
                else:
                    duplicates += 1
        return new, duplicates

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT raw_json FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        return json.loads(row["raw_json"]) if row else None

    def count_alerts(self) -> int:
        return int(self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])

    # ------------------------------------------------------------------ grouping (3b)
    def ungrouped_alerts(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT raw_json FROM alerts WHERE group_id IS NULL ORDER BY ts_utc, alert_id").fetchall()
        return [json.loads(r["raw_json"]) for r in rows]

    def agent_ip_map(self) -> dict[str, str]:
        """agent IP -> agent name, learned from ingested alerts (used to resolve IDS dest_ip)."""
        rows = self.conn.execute(
            """SELECT DISTINCT json_extract(raw_json, '$.agent_ip') AS ip, agent FROM alerts
               WHERE json_extract(raw_json, '$.agent_ip') IS NOT NULL""").fetchall()
        return {str(r["ip"]): str(r["agent"]) for r in rows if r["ip"] and r["ip"] != "any"}

    def groups_by_signature(self, signature_hashes: Iterable[str]) -> list[dict[str, Any]]:
        hashes = sorted(set(signature_hashes))
        out: list[dict[str, Any]] = []
        for start in range(0, len(hashes), 500):  # stay under SQLite's variable limit
            chunk = hashes[start:start + 500]
            marks = ",".join("?" * len(chunk))
            out.extend(dict(r) for r in self.conn.execute(
                f"""SELECT group_id, signature_hash, first_seen, last_seen, status FROM event_groups
                    WHERE signature_hash IN ({marks})""", chunk).fetchall())
        return out

    def assign_alerts(self, rows: Iterable[tuple[str, str, str, str]]) -> None:
        """rows: (alert_id, entities_json, behavior_class, group_id)."""
        with self.conn:
            self.conn.executemany(
                "UPDATE alerts SET entities_json = ?, behavior_class = ?, group_id = ? WHERE alert_id = ?",
                [(ents, cls, gid, aid) for aid, ents, cls, gid in rows])

    def group_members(self, group_id: str) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        rows = self.conn.execute(
            "SELECT raw_json, entities_json FROM alerts WHERE group_id = ? ORDER BY ts_utc, alert_id",
            (group_id,)).fetchall()
        return [(json.loads(r["raw_json"]), json.loads(r["entities_json"] or "{}")) for r in rows]

    def get_group(self, group_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM event_groups WHERE group_id = ?", (group_id,)).fetchone()
        if not row:
            return None
        group = dict(row)
        for key in ("signature", "entities_json", "variants_json", "behavior_json"):
            if group.get(key):
                group[key] = json.loads(group[key])
        return group

    def upsert_group(self, group: dict[str, Any]) -> None:
        columns = ["group_id", "signature", "signature_hash", "agent", "rule_id", "description",
                   "behavior_class", "stage", "first_seen", "last_seen", "alert_count", "max_level",
                   "entities_json", "variants_json", "behavior_json", "representative_alert_id",
                   "status", "updated_at"]
        values = []
        for col in columns:
            value = group.get(col)
            if col in ("signature", "entities_json", "variants_json", "behavior_json") and value is not None:
                value = _dumps(value)
            values.append(value)
        values[-1] = now_iso()
        updates = ", ".join(f"{c} = excluded.{c}" for c in columns[1:])
        with self.conn:
            self.conn.execute(
                f"INSERT INTO event_groups ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))}) "
                f"ON CONFLICT(group_id) DO UPDATE SET {updates}", values)

    def list_groups(self, statuses: Iterable[str] | None = None) -> list[dict[str, Any]]:
        sql, params = "SELECT group_id FROM event_groups", []
        if statuses:
            statuses = list(statuses)
            sql += f" WHERE status IN ({','.join('?' * len(statuses))})"
            params = statuses
        sql += " ORDER BY first_seen, group_id"
        return [self.get_group(r["group_id"]) for r in self.conn.execute(sql, params).fetchall()]

    def rebuild_groups(self) -> int:
        """Forget all grouping so it can be recomputed (e.g. after editing behavior_rules.json)."""
        if self.conn.execute("SELECT COUNT(*) FROM incident_groups").fetchone()[0]:
            raise RuntimeError("Groups are already attached to incidents; rebuilding them would "
                               "break incident history. Use a new --db for a fresh replay.")
        with self.conn:
            removed = self.conn.execute("DELETE FROM event_groups").rowcount
            self.conn.execute("UPDATE alerts SET group_id = NULL, entities_json = NULL, behavior_class = NULL")
        return removed

    # ------------------------------------------------------------------ incidents (3c)
    _INCIDENT_JSON = ("severity_basis_json", "entities_json", "stages_json")

    def set_group_status(self, group_id: str, status: str) -> None:
        with self.conn:
            self.conn.execute("UPDATE event_groups SET status = ?, updated_at = ? WHERE group_id = ?",
                              (status, now_iso(), group_id))

    def group_memberships(self) -> dict[str, tuple[str, str]]:
        """group_id -> (incident_id, role)."""
        return {r["group_id"]: (r["incident_id"], r["role"]) for r in self.conn.execute(
            "SELECT group_id, incident_id, role FROM incident_groups").fetchall()}

    def next_incident_id(self, day: str) -> str:
        prefix = f"INC-{day}-"
        row = self.conn.execute("SELECT MAX(incident_id) FROM incidents WHERE incident_id LIKE ?",
                                (prefix + "%",)).fetchone()
        last = int(row[0].rsplit("-", 1)[1]) if row and row[0] else 0
        return f"{prefix}{last + 1:04d}"

    def save_incident(self, record: dict[str, Any], created: bool = False) -> None:
        columns = ["incident_id", "title", "status", "resolution", "severity", "severity_basis_json",
                   "confidence", "first_seen", "last_seen", "primary_target", "suspected_source",
                   "entities_json", "stages_json", "content_hash", "version"]
        values = [_dumps(record.get(c)) if c in self._INCIDENT_JSON else record.get(c) for c in columns]
        stamp = now_iso()
        updates = ", ".join(f"{c} = excluded.{c}" for c in columns[1:])
        with self.conn:
            self.conn.execute(
                f"INSERT INTO incidents ({', '.join(columns)}, created_at, updated_at) "
                f"VALUES ({', '.join('?' * len(columns))}, ?, ?) "
                f"ON CONFLICT(incident_id) DO UPDATE SET {updates}, updated_at = excluded.updated_at",
                values + [stamp, stamp])

    def _incident_row(self, row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        for key in self._INCIDENT_JSON:
            if item.get(key):
                item[key] = json.loads(item[key])
        return item

    def load_incidents(self, exclude_status: str | None = None) -> list[dict[str, Any]]:
        sql, params = "SELECT * FROM incidents", []
        if exclude_status:
            sql, params = sql + " WHERE status != ?", [exclude_status]
        rows = self.conn.execute(sql + " ORDER BY first_seen, incident_id", params).fetchall()
        return [self._incident_row(r) for r in rows]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        return self._incident_row(row) if row else None

    def incident_members(self, incident_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT group_id, role, score, reasons_json FROM incident_groups WHERE incident_id = ? "
            "ORDER BY decided_at, group_id", (incident_id,)).fetchall()
        return [{"group": self.get_group(r["group_id"]), "role": r["role"], "score": r["score"],
                 "reasons": json.loads(r["reasons_json"] or "[]")} for r in rows]

    def add_incident_group(self, incident_id: str, group_id: str, role: str, score: float | None,
                           reasons: list[dict[str, Any]]) -> bool:
        with self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO incident_groups(incident_id, group_id, role, score, reasons_json, decided_at) "
                "VALUES (?,?,?,?,?,?)", (incident_id, group_id, role, score, _dumps(reasons), now_iso()))
        return cur.rowcount == 1

    def add_decision(self, run_id: int | None, group_id: str, incident_id: str | None, score: float | None,
                     breakdown: dict[str, Any] | None, decision: str, reasons: list[dict[str, Any]]) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO correlation_decisions(run_id, group_id, incident_id, score, breakdown_json, decision, "
                "reasons_json, decided_at) VALUES (?,?,?,?,?,?,?,?)",
                (run_id, group_id, incident_id, score, None if breakdown is None else _dumps(breakdown),
                 decision, _dumps(reasons), now_iso()))

    def decisions_for_group(self, group_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM correlation_decisions WHERE group_id = ? ORDER BY decision_id",
                                 (group_id,)).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["breakdown"] = json.loads(item.pop("breakdown_json") or "null")
            item["reasons"] = json.loads(item.pop("reasons_json") or "[]")
            out.append(item)
        return out

    def add_link(self, incident_id: str, related_id: str, link_type: str, score: float | None,
                 reasons: list[dict[str, Any]]) -> None:
        if incident_id == related_id:
            return
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO incident_links(incident_id, related_incident_id, link_type, score, "
                "reasons_json, created_at) VALUES (?,?,?,?,?,?)",
                (incident_id, related_id, link_type, score, _dumps(reasons), now_iso()))

    def incident_links(self, incident_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM incident_links WHERE incident_id = ? OR related_incident_id = ?",
            (incident_id, incident_id)).fetchall()
        return [dict(r) for r in rows]

    def max_alert_ts(self) -> str | None:
        row = self.conn.execute("SELECT MAX(ts_utc) FROM alerts WHERE ts_utc != ''").fetchone()
        return row[0] if row else None

    def mark_dormant(self, cutoff_iso: str) -> int:
        with self.conn:
            cur = self.conn.execute(
                "UPDATE incidents SET status = 'dormant', updated_at = ? WHERE status = 'open' AND last_seen < ?",
                (now_iso(), cutoff_iso))
        return cur.rowcount

    # ------------------------------------------------------------------ analyses (4)
    def save_analysis(self, incident_id: str, content_hash: str, status: str, metrics: dict[str, Any],
                      output: dict[str, Any] | None, validation: dict[str, Any] | None,
                      error: str | None = None) -> None:
        """One row per (incident, content version); a retry or --force replaces it."""
        with self.conn:
            self.conn.execute(
                """INSERT INTO analyses(incident_id, content_hash, model, prompt_tokens, eval_tokens, duration_ms,
                                        status, output_json, validation_json, error, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(incident_id, content_hash) DO UPDATE SET
                     model = excluded.model, prompt_tokens = excluded.prompt_tokens,
                     eval_tokens = excluded.eval_tokens, duration_ms = excluded.duration_ms,
                     status = excluded.status, output_json = excluded.output_json,
                     validation_json = excluded.validation_json, error = excluded.error,
                     created_at = excluded.created_at""",
                (incident_id, content_hash, metrics.get("model"), metrics.get("prompt_tokens"),
                 metrics.get("eval_tokens"), metrics.get("duration_ms"), status,
                 None if output is None else _dumps(output), None if validation is None else _dumps(validation),
                 error, now_iso()))

    def get_analysis(self, incident_id: str, content_hash: str | None = None) -> dict[str, Any] | None:
        if content_hash is None:
            row = self.conn.execute("SELECT * FROM analyses WHERE incident_id = ? ORDER BY analysis_id DESC LIMIT 1",
                                    (incident_id,)).fetchone()
        else:
            row = self.conn.execute("SELECT * FROM analyses WHERE incident_id = ? AND content_hash = ?",
                                    (incident_id, content_hash)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["output"] = json.loads(item.pop("output_json") or "null")
        item["validation"] = json.loads(item.pop("validation_json") or "null")
        return item

    # ------------------------------------------------------------------ analyst (5)
    ANALYST_STATUSES = ("open", "investigating", "closed")
    RESOLUTIONS = ("true_positive", "false_positive", "authorized_test", "benign")

    def record_analyst_action(self, incident_id: str, analyst: str, new_status: str,
                              resolution: str | None, note: str) -> None:
        """Analyst decision: changes status/resolution, keeps an audit trail. Does not change content_hash,
        so it never triggers a new LLM analysis."""
        if new_status not in self.ANALYST_STATUSES:
            raise ValueError(f"status must be one of {self.ANALYST_STATUSES}")
        if resolution and resolution not in self.RESOLUTIONS:
            raise ValueError(f"resolution must be one of {self.RESOLUTIONS}")
        if new_status == "closed" and not resolution:
            raise ValueError("closing an incident requires a resolution")
        incident = self.get_incident(incident_id)
        if incident is None:
            raise ValueError(f"Unknown incident {incident_id}")
        stamp = now_iso()
        with self.conn:
            self.conn.execute("UPDATE incidents SET status = ?, resolution = ?, updated_at = ? WHERE incident_id = ?",
                              (new_status, resolution if new_status == "closed" else incident.get("resolution"),
                               stamp, incident_id))
            self.conn.execute(
                "INSERT INTO analyst_actions(incident_id, ts, analyst, action, old_status, new_status, note) "
                "VALUES (?,?,?,?,?,?,?)",
                (incident_id, stamp, analyst or "analyst",
                 f"status:{new_status}" + (f" resolution:{resolution}" if resolution else ""),
                 incident["status"], new_status, note))

    def analyst_actions(self, incident_id: str | None = None) -> list[dict[str, Any]]:
        sql, params = "SELECT * FROM analyst_actions", []
        if incident_id:
            sql, params = sql + " WHERE incident_id = ?", [incident_id]
        return [dict(r) for r in self.conn.execute(sql + " ORDER BY action_id DESC", params).fetchall()]

    def count_analyses(self) -> int:
        return int(self.conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0])

    def reset_incidents(self) -> int:
        """Drop incidents and decisions so correlation can be replayed (refused once analysts acted)."""
        if self.conn.execute("SELECT COUNT(*) FROM analyst_actions").fetchone()[0] or \
                self.conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]:
            raise RuntimeError("Analyst actions or LLM analyses exist; refusing to reset incidents. "
                               "Use a new --db for a fresh replay.")
        with self.conn:
            removed = self.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            for table in ("incident_links", "incident_groups", "correlation_decisions", "incidents"):
                self.conn.execute(f"DELETE FROM {table}")
            self.conn.execute("UPDATE event_groups SET status = 'new'")
        return int(removed)

    # ------------------------------------------------------------------ state
    def get_state(self, key: str) -> Any:
        row = self.conn.execute("SELECT value FROM ingest_state WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value"]) if row else None

    def set_state(self, key: str, value: Any) -> None:
        with self.conn:
            self.conn.execute(
                """INSERT INTO ingest_state(key, value, updated_at) VALUES (?,?,?)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
                (key, _dumps(value), now_iso()),
            )

    # ------------------------------------------------------------------ runs
    def start_run(self, kind: str, params: dict[str, Any]) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO pipeline_runs(kind, started_at, status, params_json) VALUES (?,?,?,?)",
                (kind, now_iso(), "running", _dumps(params)),
            )
        return int(cur.lastrowid)

    def finish_run(self, run_id: int, status: str, stats: dict[str, Any], error: str | None = None) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE pipeline_runs SET finished_at = ?, status = ?, stats_json = ?, error = ? WHERE run_id = ?",
                (now_iso(), status, _dumps(stats), error, run_id),
            )

    def recent_runs(self, limit: int = 5) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM pipeline_runs ORDER BY run_id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            for key in ("params_json", "stats_json"):
                if item.get(key):
                    item[key[:-5]] = json.loads(item.pop(key))
                else:
                    item.pop(key, None)
            out.append(item)
        return out

    # ------------------------------------------------------------------ summary
    def summary(self) -> dict[str, Any]:
        q = self.conn.execute
        tables = ["alerts", "event_groups", "incidents", "incident_groups", "incident_links", "correlation_decisions",
                  "analyses", "analyst_actions", "pipeline_runs"]
        counts = {t: int(q(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in tables}
        span = q("SELECT MIN(ts_utc) AS first, MAX(ts_utc) AS last FROM alerts WHERE ts_utc != ''").fetchone()
        by_agent = {r["agent"]: r["n"] for r in q(
            "SELECT agent, COUNT(*) AS n FROM alerts GROUP BY agent ORDER BY n DESC").fetchall()}
        top_rules = [dict(r) for r in q(
            """SELECT rule_id, MAX(description) AS description, MAX(rule_level) AS level, COUNT(*) AS n
               FROM alerts GROUP BY rule_id ORDER BY n DESC LIMIT 10""").fetchall()]
        groups_by_class = [dict(r) for r in q(
            """SELECT behavior_class, stage, COUNT(*) AS groups, SUM(alert_count) AS alerts
               FROM event_groups GROUP BY behavior_class, stage ORDER BY stage DESC, alerts DESC""").fetchall()]
        ungrouped = int(q("SELECT COUNT(*) FROM alerts WHERE group_id IS NULL").fetchone()[0])
        incidents = [dict(r) for r in q(
            """SELECT incident_id, status, severity, confidence, title, first_seen, last_seen
               FROM incidents ORDER BY first_seen DESC LIMIT 10""").fetchall()]
        group_status = {r["status"]: r["n"] for r in q(
            "SELECT status, COUNT(*) AS n FROM event_groups GROUP BY status").fetchall()}
        return {
            "db": self.path,
            "schema_version": SCHEMA_VERSION,
            "counts": counts,
            "ungrouped_alerts": ungrouped,
            "groups_by_behavior": groups_by_class,
            "groups_by_status": group_status,
            "recent_incidents": incidents,
            "alert_time_span_utc": {"first": span["first"], "last": span["last"]},
            "alerts_by_agent": by_agent,
            "top_rules": top_rules,
            "checkpoint": self.get_state("indexer_checkpoint"),
            "recent_runs": self.recent_runs(5),
        }
