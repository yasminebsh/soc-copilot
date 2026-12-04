"""Phase 3a tests: normalization, stable IDs, store idempotency, pagination, checkpoint.

Run from the pfa-soc-v6 directory:
    python3 -m unittest discover -s tests -v
No Wazuh, Ollama or network access is needed.
"""
from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from incident_store import Store  # noqa: E402
from ingest import (  # noqa: E402
    CHECKPOINT_KEY, compute_window, fetch_alerts, import_jsonl, normalize_alert,
    parse_time, run_ingest, to_utc_iso,
)

UTC = dt.timezone.utc
MANAGER = {"name": "wazuh-manager"}


def raw_web_alert(i: int, srcip: str = "192.168.114.132") -> dict:
    """Shape of a real Wazuh 31101 alert (see analyses_v5_live_tests.jsonl), with Wazuh fields V5 dropped."""
    second = 19 + (i // 10)
    millis = (i % 10) * 100
    return {
        "timestamp": f"2026-11-07T11:28:{second:02d}.{millis:03d}+0100",
        "id": f"1762511299.{1000 + i}",
        "rule": {"id": "31101", "level": 5, "description": "Web server 400 error code.",
                 "groups": ["web", "accesslog", "attack"]},
        "agent": {"id": "005", "name": "metasploitable3", "ip": "192.168.114.130"},
        "manager": MANAGER,
        "decoder": {"name": "web-accesslog"},
        "location": "/var/log/apache2/access.log",
        "data": {"protocol": "GET", "srcip": srcip, "id": "404", "url": f"/dir{i}"},
        "full_log": f'{srcip} - - [07/Nov/2026:10:28:{second:02d} +0000] "GET /dir{i} HTTP/1.1" 404 457 "-" "gobuster/3.6"',
    }


def indexer_hit(i: int) -> dict:
    source = raw_web_alert(i)
    epoch_ms = round(parse_time(source["timestamp"]).timestamp() * 1000)
    return {"_index": "wazuh-alerts-4.x-2026.11.07", "_id": f"doc-{i}", "_source": source,
            "sort": [epoch_ms, source["id"]]}


class FakeIndexer:
    """Implements the subset of OpenSearch search_after semantics used by fetch_alerts."""

    def __init__(self, hits: list[dict]):
        self.hits = sorted(hits, key=lambda h: tuple(h["sort"]))
        self.bodies: list[dict] = []

    def search(self, body: dict) -> dict:
        self.bodies.append(json.loads(json.dumps(body)))
        remaining = self.hits
        if "search_after" in body:
            after = tuple(body["search_after"])
            remaining = [h for h in self.hits if tuple(h["sort"]) > after]
        hits_obj: dict = {"hits": remaining[: body["size"]]}
        if body.get("track_total_hits"):
            hits_obj["total"] = {"value": len(self.hits), "relation": "eq"}
        return {"hits": hits_obj}


# A real V5 analysis record alert (normalized by V5, Wazuh id and rule.groups lost).
V5_RECORD = {
    "key": "metasploitable3|31101|2026-11-07T11:28:19.908+0100|78ae982b25",
    "status": "success",
    "alert": {
        "timestamp": "2026-11-07T11:28:19.908+0100", "agent": "metasploitable3", "agent_id": "005",
        "rule_id": "31101", "rule_level": 5, "description": "Web server 400 error code.", "mitre": None,
        "data": {"protocol": "POST", "srcip": "192.168.114.132", "id": "404", "url": "/"},
        "full_log": '192.168.114.132 - - [07/Nov/2026:10:28:20 +0000] "POST / HTTP/1.1" 404 457 "-" '
                    '"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"',
        "occurrences": 1, "first_seen": "2026-11-07T11:28:19.908+0100",
        "last_seen": "2026-11-07T11:28:19.908+0100", "manager": MANAGER,
    },
}


class TimeTests(unittest.TestCase):
    def test_compact_offset_converted_to_utc(self):
        self.assertEqual(to_utc_iso(parse_time("2026-11-07T11:28:19.908+0100")), "2026-11-07T10:28:19.908Z")

    def test_z_suffix_and_epoch_millis(self):
        self.assertEqual(to_utc_iso(parse_time("2026-11-07T10:28:19.908Z")), "2026-11-07T10:28:19.908Z")
        ms = round(dt.datetime(2026, 11, 7, 10, 28, 19, 908000, tzinfo=UTC).timestamp() * 1000)
        self.assertEqual(to_utc_iso(parse_time(ms)), "2026-11-07T10:28:19.908Z")

    def test_invalid_and_empty(self):
        self.assertIsNone(parse_time(""))
        self.assertIsNone(parse_time(None))
        self.assertIsNone(parse_time("not a date"))


class NormalizeTests(unittest.TestCase):
    def test_raw_wazuh_keeps_v5_shape_and_v6_fields(self):
        alert = normalize_alert(raw_web_alert(0), index_id="doc-0", index_name="idx")
        for key in ("timestamp", "agent", "agent_id", "rule_id", "rule_level", "description", "mitre",
                    "data", "full_log", "occurrences", "first_seen", "last_seen", "manager"):
            self.assertIn(key, alert)  # V5 compatibility (mitre_rag / guardrails)
        self.assertEqual(alert["alert_id"], "wz:wazuh-manager:1762511299.1000")
        self.assertEqual(alert["rule_groups"], ["web", "accesslog", "attack"])
        self.assertEqual(alert["decoder"], "web-accesslog")
        self.assertEqual(alert["agent_ip"], "192.168.114.130")
        self.assertEqual(alert["ts_utc"], "2026-11-07T10:28:19.000Z")
        self.assertEqual(alert["source_format"], "wazuh")

    def test_index_id_used_when_wazuh_id_missing(self):
        source = raw_web_alert(1)
        del source["id"]
        self.assertEqual(normalize_alert(source, index_id="doc-1")["alert_id"], "ix:doc-1")

    def test_v5_record_gets_stable_content_hash_id(self):
        a = normalize_alert(V5_RECORD)
        b = normalize_alert(json.loads(json.dumps(V5_RECORD)))
        self.assertTrue(a["alert_id"].startswith("h:"))
        self.assertEqual(a["alert_id"], b["alert_id"])
        self.assertEqual(a["source_format"], "v5_record")
        self.assertEqual(a["ts_utc"], "2026-11-07T10:28:19.908Z")

    def test_different_content_different_id(self):
        other = json.loads(json.dumps(V5_RECORD))
        other["alert"]["data"]["url"] = "/admin"
        self.assertNotEqual(normalize_alert(V5_RECORD)["alert_id"], normalize_alert(other)["alert_id"])


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_add_alerts_is_idempotent(self):
        alerts = [normalize_alert(raw_web_alert(i)) for i in range(5)]
        self.assertEqual(self.store.add_alerts(alerts, None), (5, 0))
        self.assertEqual(self.store.add_alerts(alerts, None), (0, 5))
        self.assertEqual(self.store.count_alerts(), 5)

    def test_duplicates_inside_one_batch(self):
        alert = normalize_alert(raw_web_alert(0))
        self.assertEqual(self.store.add_alerts([alert, dict(alert)], None), (1, 1))

    def test_state_roundtrip_and_summary(self):
        self.store.set_state("k", {"ts": "x", "truncated": False})
        self.store.set_state("k", {"ts": "y", "truncated": True})
        self.assertEqual(self.store.get_state("k"), {"ts": "y", "truncated": True})
        self.assertEqual(self.store.summary()["counts"]["alerts"], 0)


class FetchTests(unittest.TestCase):
    def test_pagination_fetches_everything(self):
        fake = FakeIndexer([indexer_hit(i) for i in range(23)])
        result = fetch_alerts(fake, {"match_all": {}}, page_size=5, max_alerts=1000)
        self.assertEqual(len(result.hits), 23)
        self.assertEqual(result.pages, 5)
        self.assertEqual(result.total_matched, 23)
        self.assertFalse(result.truncated)
        self.assertNotIn("search_after", fake.bodies[0])
        self.assertTrue(fake.bodies[0]["track_total_hits"])
        self.assertFalse(fake.bodies[1]["track_total_hits"])
        self.assertEqual(fake.bodies[1]["search_after"], fake.hits[4]["sort"])
        ids = [h[1] for h in result.hits]
        self.assertEqual(len(ids), len(set(ids)))

    def test_exact_multiple_of_page_size(self):
        fake = FakeIndexer([indexer_hit(i) for i in range(10)])
        result = fetch_alerts(fake, {"match_all": {}}, page_size=5, max_alerts=1000)
        self.assertEqual(len(result.hits), 10)
        self.assertFalse(result.truncated)

    def test_cap_reports_truncation(self):
        fake = FakeIndexer([indexer_hit(i) for i in range(23)])
        result = fetch_alerts(fake, {"match_all": {}}, page_size=5, max_alerts=12)
        self.assertEqual(len(result.hits), 12)
        self.assertTrue(result.truncated)
        self.assertEqual(result.total_matched, 23)

    def test_cap_equal_to_total_is_not_truncation(self):
        fake = FakeIndexer([indexer_hit(i) for i in range(10)])
        result = fetch_alerts(fake, {"match_all": {}}, page_size=5, max_alerts=10)
        self.assertFalse(result.truncated)


class WindowTests(unittest.TestCase):
    NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    def test_no_checkpoint_uses_lookback(self):
        start, end, mode = compute_window(self.NOW, None, 24, 2)
        self.assertEqual((end - start), dt.timedelta(hours=24))
        self.assertEqual(mode, "lookback")

    def test_checkpoint_with_overlap(self):
        start, _, mode = compute_window(self.NOW, {"ts": "2026-12-01T11:00:00.000Z", "truncated": False}, 24, 2)
        self.assertEqual(start, dt.datetime(2026, 12, 1, 10, 58, tzinfo=UTC))
        self.assertEqual(mode, "checkpoint")

    def test_truncated_checkpoint_resumes_without_overlap(self):
        start, _, _ = compute_window(self.NOW, {"ts": "2026-12-01T11:00:00.000Z", "truncated": True}, 24, 2)
        self.assertEqual(start, dt.datetime(2026, 12, 1, 11, 0, tzinfo=UTC))

    def test_ignore_checkpoint(self):
        _, _, mode = compute_window(self.NOW, {"ts": "2026-12-01T11:00:00.000Z"}, 6, 2, ignore_checkpoint=True)
        self.assertEqual(mode, "lookback")


class IngestRunTests(unittest.TestCase):
    """Phase 3a acceptance: running ingestion twice stores nothing new the second time."""

    NOW = dt.datetime(2026, 11, 7, 12, 0, tzinfo=UTC)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_second_run_is_idempotent(self):
        fake = FakeIndexer([indexer_hit(i) for i in range(17)])
        first = run_ingest(self.store, fake, page_size=5, now=self.NOW)
        second = run_ingest(self.store, fake, page_size=5, now=self.NOW + dt.timedelta(minutes=5))
        self.assertEqual((first["new_alerts"], first["duplicates_skipped"]), (17, 0))
        self.assertEqual((second["new_alerts"], second["duplicates_skipped"]), (0, 17))
        self.assertEqual(second["mode"], "checkpoint")
        self.assertEqual(self.store.count_alerts(), 17)
        runs = self.store.recent_runs(2)
        self.assertEqual([r["status"] for r in runs], ["success", "success"])

    def test_truncated_run_keeps_checkpoint_at_last_stored_alert(self):
        fake = FakeIndexer([indexer_hit(i) for i in range(17)])
        stats = run_ingest(self.store, fake, page_size=5, max_alerts=8, now=self.NOW)
        self.assertTrue(stats["truncated"])
        self.assertEqual(stats["not_fetched_this_run"], 9)
        checkpoint = self.store.get_state(CHECKPOINT_KEY)
        self.assertTrue(checkpoint["truncated"])
        last_stored = normalize_alert(fake.hits[7]["_source"])["ts_utc"]
        self.assertEqual(checkpoint["ts"], last_stored)

    def test_complete_run_moves_checkpoint_to_window_end(self):
        fake = FakeIndexer([indexer_hit(i) for i in range(3)])
        run_ingest(self.store, fake, now=self.NOW)
        self.assertEqual(self.store.get_state(CHECKPOINT_KEY), {"ts": to_utc_iso(self.NOW), "truncated": False})

    def test_error_is_recorded_in_run_log(self):
        class Broken:
            def search(self, body):
                raise RuntimeError("indexer down")
        with self.assertRaises(RuntimeError):
            run_ingest(self.store, Broken(), now=self.NOW)
        run = self.store.recent_runs(1)[0]
        self.assertEqual(run["status"], "error")
        self.assertIn("indexer down", run["error"])
        self.assertIsNone(self.store.get_state(CHECKPOINT_KEY))


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.store = Store(self.dir / "test.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_mixed_formats_duplicates_and_invalid_lines(self):
        path = self.dir / "mixed.jsonl"
        lines = [
            json.dumps(V5_RECORD),
            json.dumps(V5_RECORD),                 # duplicate V5 analysis of the same alert
            json.dumps(raw_web_alert(3)),          # alerts.json line
            json.dumps(indexer_hit(4)),            # Indexer hit
            "{not json",
            "",
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        stats = import_jsonl(self.store, path)
        self.assertEqual(stats["lines"], 5)
        self.assertEqual(stats["invalid_lines"], 1)
        self.assertEqual(stats["new_alerts"], 3)
        self.assertEqual(stats["duplicates_skipped"], 1)
        again = import_jsonl(self.store, path)
        self.assertEqual(again["new_alerts"], 0)
        self.assertEqual(self.store.recent_runs(1)[0]["status"], "partial")

    def test_min_level_filter_is_counted(self):
        path = self.dir / "levels.jsonl"
        path.write_text(json.dumps(raw_web_alert(0)) + "\n", encoding="utf-8")
        stats = import_jsonl(self.store, path, min_level=7)
        self.assertEqual((stats["below_min_level"], stats["new_alerts"]), (1, 0))


if __name__ == "__main__":
    unittest.main()
