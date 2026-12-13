"""Phase 3b tests: entity extraction, behaviour classification, incremental grouping.

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from behavior import BehaviorModel  # noqa: E402
from entities import extract_entities, load_asset_map, load_excluded_targets, merge_entities  # noqa: E402
from grouping import run_grouping  # noqa: E402
from incident_store import Store  # noqa: E402
from ingest import normalize_alert  # noqa: E402

MANAGER = {"name": "wazuh-manager"}
KALI = "192.168.114.132"
MSF3_IP = "192.168.114.130"
_counter = iter(range(10_000, 99_999))


def ts(minute: int, second: int = 0, hour: int = 11) -> str:
    return f"2026-11-07T{hour:02d}:{minute:02d}:{second:02d}.000+0100"


def _base(timestamp, rule_id, level, description, groups, agent, data, full_log, decoder):
    return {
        "timestamp": timestamp, "id": f"1762511299.{next(_counter)}",
        "rule": {"id": rule_id, "level": level, "description": description, "groups": groups},
        "agent": agent, "manager": MANAGER, "decoder": {"name": decoder}, "data": data, "full_log": full_log,
    }


MSF3 = {"id": "005", "name": "metasploitable3", "ip": MSF3_IP}
UBUNTU = {"id": "002", "name": "ubuntu-agent", "ip": "192.168.114.140"}
MANAGER_AGENT = {"id": "000", "name": "wazuh-manager"}


def web(timestamp, url="/admin", src=KALI, ua="gobuster/3.6", status="404", rule="31101"):
    log_line = f'{src} - - [07/Nov/2026:10:28:19 +0000] "GET {url} HTTP/1.1" {status} 457 "-" "{ua}"'
    return _base(timestamp, rule, 5, "Web server 400 error code.", ["web", "accesslog", "attack"], MSF3,
                 {"protocol": "GET", "srcip": src, "id": status, "url": url}, log_line, "web-accesslog")


def ssh_fail(timestamp, user="root", src=KALI):
    log_line = f"Nov  7 10:30:01 msf3 sshd[1234]: Failed password for {user} from {src} port 4444 ssh2"
    return _base(timestamp, "5716", 5, "sshd: authentication failed.", ["syslog", "sshd", "authentication_failed"],
                 MSF3, {"srcip": src, "srcport": "4444", "dstuser": user}, log_line, "sshd")


def sudo(timestamp, command="/usr/bin/apt update", agent=UBUNTU):
    log_line = f"Nov  7 10:31:00 host sudo: analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND={command}"
    return _base(timestamp, "5402", 3, "Successful sudo to ROOT executed.", ["syslog", "sudo"], agent,
                 {"srcuser": "analyst", "dstuser": "root", "command": command}, log_line, "sudo")


def suricata(timestamp, signature, src=KALI, dst=MSF3_IP, port="80"):
    return _base(timestamp, "86601", 3, f"Suricata: Alert - {signature}", ["ids", "suricata"], MANAGER_AGENT,
                 {"src_ip": src, "dest_ip": dst, "dest_port": port, "event_type": "alert",
                  "alert": {"signature": signature, "severity": "2"}}, "", "json")


def n(raw):
    return normalize_alert(raw)


class EntityTests(unittest.TestCase):
    def test_web_alert(self):
        e = extract_entities(n(web(ts(28))))
        self.assertEqual(e["src_ip"], [KALI])
        self.assertEqual(e["target"], "metasploitable3")
        self.assertEqual(e["http_status"], ["404"])
        self.assertEqual(e["url"], ["/admin"])
        self.assertEqual(e["tool"], ["gobuster"])
        self.assertEqual(e["provenance"]["src_ip"], ["data.srcip"])
        self.assertEqual(e["provenance"]["tool"], ["full_log:user_agent"])

    def test_web_src_ip_from_access_log_when_missing(self):
        raw = web(ts(28))
        del raw["data"]["srcip"]
        e = extract_entities(n(raw))
        self.assertEqual(e["src_ip"], [KALI])
        self.assertEqual(e["provenance"]["src_ip"], ["full_log:access_log_client"])

    def test_normal_browser_has_no_tool(self):
        e = extract_entities(n(web(ts(28), ua="Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0")))
        self.assertEqual(e["tool"], [])

    def test_sshd_failure(self):
        e = extract_entities(n(ssh_fail(ts(30))))
        self.assertEqual((e["src_ip"], e["target_user"], e["src_port"]), ([KALI], ["root"], ["4444"]))

    def test_sudo_local_event(self):
        e = extract_entities(n(sudo(ts(31))))
        self.assertEqual(e["src_ip"], [])
        self.assertEqual((e["actor_user"], e["target_user"]), (["analyst"], ["root"]))
        self.assertEqual(e["command"], ["/usr/bin/apt update"])
        self.assertEqual(e["target"], "ubuntu-agent")

    def test_suricata_target_resolved_from_dest_ip(self):
        alert = n(suricata(ts(29), "ET SCAN Nmap Scripting Engine User-Agent Detected"))
        self.assertEqual(extract_entities(alert, {MSF3_IP: "metasploitable3"})["target"], "metasploitable3")
        unresolved = extract_entities(alert)
        self.assertEqual(unresolved["target"], f"ip:{MSF3_IP}")
        self.assertEqual(unresolved["ids_signature"], "ET SCAN Nmap Scripting Engine User-Agent Detected")
        self.assertEqual(unresolved["dst_port"], ["80"])

    def test_invalid_and_missing_values_are_empty_not_placeholders(self):
        raw = web(ts(28))
        raw["data"]["srcip"] = "not-an-ip"
        raw["full_log"] = "garbage"
        e = extract_entities(n(raw))
        self.assertEqual(e["src_ip"], [])
        self.assertEqual(e["target_user"], [])

    def test_merge(self):
        merged = merge_entities([extract_entities(n(web(ts(28), url="/a"))),
                                 extract_entities(n(web(ts(28), url="/b", ua="sqlmap/1.7")))])
        self.assertEqual(merged["url"], ["/a", "/b"])
        self.assertEqual(merged["tool"], ["gobuster", "sqlmap"])
        self.assertEqual(merged["targets"], ["metasploitable3"])


class BehaviorTests(unittest.TestCase):
    model = BehaviorModel()

    def test_rule_id_mapping(self):
        b = self.model.classify(n(web(ts(28))))
        self.assertEqual((b["class"], b["stage"], b["matched_by"]), ("web_probe", 1, "rule_id:31101"))

    def test_rule_group_mapping(self):
        raw = web(ts(28), rule="99999")
        raw["rule"]["groups"] = ["web", "sql_injection"]
        b = self.model.classify(n(raw))
        self.assertEqual((b["class"], b["matched_by"]), ("web_attack", "rule_group:sql_injection"))

    def test_patterns_on_ids_signature(self):
        scan = self.model.classify(n(suricata(ts(29), "ET SCAN Nmap Scripting Engine User-Agent Detected")))
        self.assertEqual(scan["class"], "network_scan")
        xxe = self.model.classify(n(suricata(ts(29), "ET WEB_SERVER Possible XXE SYSTEM ENTITY in POST BODY")))
        self.assertEqual(xxe["class"], "web_attack")
        other = self.model.classify(n(suricata(ts(29), "GPL ICMP_INFO PING")))
        self.assertEqual(other["class"], "ids_alert")

    def test_unknown_rule_is_unclassified(self):
        raw = sudo(ts(31))
        raw["rule"].update(id="123456", groups=["local"], description="Something odd")
        b = self.model.classify(n(raw))
        self.assertEqual((b["class"], b["stage"], b["matched_by"]), ("unclassified", None, "default"))
        self.assertFalse(self.model.can_seed("unclassified", 1, 7)[0])
        self.assertTrue(self.model.can_seed("unclassified", 1, 12)[0])

    def test_seed_rules(self):
        self.assertFalse(self.model.can_seed("web_probe", 3, 5)[0])
        self.assertTrue(self.model.can_seed("web_probe", 3, 5, has_tool=True)[0])
        self.assertTrue(self.model.can_seed("web_probe", 10, 5)[0])
        self.assertFalse(self.model.can_seed("auth_failure", 1, 5)[0])
        self.assertTrue(self.model.can_seed("brute_force", 1, 10)[0])
        ok, reason = self.model.can_seed("privilege_use", 50, 3)
        self.assertFalse(ok)
        self.assertIn("context", reason)
        self.assertFalse(self.model.can_seed("package_change", 50, 7)[0])

    def test_config_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"stages": {"0": "x"}, "classes": {"unclassified": {"stage": None}},
                                       "rule_ids": {"1": "does_not_exist"}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                BehaviorModel(bad)


class GroupingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.db")
        self.model = BehaviorModel()

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def load(self, *raws):
        self.store.add_alerts([n(r) for r in raws], None)

    def groups(self):
        return self.store.list_groups()

    def test_gobuster_burst_is_one_group_with_variants(self):
        self.load(*[web(ts(28, i), url=f"/dir{i}") for i in range(30)])
        stats = run_grouping(self.store, self.model)
        self.assertEqual((stats["alerts_processed"], stats["groups_created"]), (30, 1))
        group = self.groups()[0]
        self.assertEqual(group["alert_count"], 30)
        self.assertEqual(group["variants_json"]["url"]["distinct_count"], 30)
        self.assertEqual(len(group["variants_json"]["url"]["examples"]), 10)
        self.assertEqual(group["entities_json"]["tool"], ["gobuster"])
        self.assertTrue(group["behavior_json"]["can_seed"])
        self.assertEqual(group["first_seen"], "2026-11-07T10:28:00.000Z")
        self.assertEqual(group["last_seen"], "2026-11-07T10:28:29.000Z")

    def test_quiet_gap_splits_groups(self):
        self.load(web(ts(10)), web(ts(12)), web(ts(25)))
        run_grouping(self.store, self.model)
        self.assertEqual(sorted(g["alert_count"] for g in self.groups()), [1, 2])

    def test_different_rules_stay_separate(self):
        # Grouping is not correlation: same attacker, different behaviour -> different groups.
        self.load(web(ts(28)), ssh_fail(ts(28, 30)))
        run_grouping(self.store, self.model)
        self.assertEqual(sorted(g["behavior_class"] for g in self.groups()), ["auth_failure", "web_probe"])

    def test_different_sources_stay_separate(self):
        self.load(web(ts(28)), web(ts(28, 5), src="192.168.114.150"))
        run_grouping(self.store, self.model)
        self.assertEqual(len(self.groups()), 2)

    def test_local_events_split_by_data(self):
        self.load(sudo(ts(31), "/usr/bin/apt update"), sudo(ts(32), "/usr/bin/apt update"),
                  sudo(ts(33), "/bin/bash"))
        run_grouping(self.store, self.model)
        self.assertEqual(sorted(g["alert_count"] for g in self.groups()), [1, 2])

    def test_incremental_extension_marks_group_updated(self):
        self.load(*[web(ts(28, i), url=f"/a{i}") for i in range(3)])
        run_grouping(self.store, self.model)
        group_id = self.groups()[0]["group_id"]
        # Only 3 probes (< 10), but the gobuster user-agent is enough to seed an incident.
        self.assertTrue(self.groups()[0]["behavior_json"]["can_seed"])
        with self.store.conn:
            self.store.conn.execute("UPDATE event_groups SET status = 'correlated'")
        self.load(*[web(ts(29, i), url=f"/b{i}") for i in range(3)])
        stats = run_grouping(self.store, self.model)
        self.assertEqual((stats["groups_created"], stats["groups_extended"]), (0, 1))
        group = self.store.get_group(group_id)
        self.assertEqual((group["alert_count"], group["status"]), (6, "updated"))

    def test_late_out_of_order_alert_joins_existing_group(self):
        self.load(web(ts(28, 30)), web(ts(29)))
        run_grouping(self.store, self.model)
        self.load(web(ts(26)))  # 2.5 min before first_seen, indexed late
        stats = run_grouping(self.store, self.model)
        self.assertEqual(stats["groups_created"], 0)
        self.assertEqual(self.groups()[0]["first_seen"], "2026-11-07T10:26:00.000Z")

    def test_rerun_is_idempotent(self):
        self.load(web(ts(28)), ssh_fail(ts(29)))
        run_grouping(self.store, self.model)
        self.assertEqual(run_grouping(self.store, self.model)["alerts_processed"], 0)
        self.assertEqual(self.store.summary()["ungrouped_alerts"], 0)

    def test_group_ids_are_stable_across_databases(self):
        raws = [web(ts(28, i), url=f"/x{i}") for i in range(5)] + [ssh_fail(ts(30))]
        self.load(*raws)
        run_grouping(self.store, self.model)
        with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "other.db") as other:
            other.add_alerts([n(r) for r in raws], None)
            run_grouping(other, self.model)
            self.assertEqual({g["group_id"] for g in self.groups()}, {g["group_id"] for g in other.list_groups()})

    def test_suricata_alert_targets_victim_not_sensor(self):
        self.load(web(ts(28)), suricata(ts(28, 10), "ET SCAN Nmap Scripting Engine User-Agent Detected"))
        run_grouping(self.store, self.model)
        scan = next(g for g in self.groups() if g["behavior_class"] == "network_scan")
        self.assertEqual(scan["entities_json"]["targets"], ["metasploitable3"])
        self.assertEqual(scan["entities_json"]["provenance"]["target"], ["data.dest_ip->agent"])

    def test_rebuild(self):
        self.load(web(ts(28)))
        run_grouping(self.store, self.model)
        self.assertEqual(self.store.rebuild_groups(), 1)
        self.assertEqual(self.store.summary()["ungrouped_alerts"], 1)
        run_grouping(self.store, self.model)
        group_id = self.groups()[0]["group_id"]
        with self.store.conn:
            self.store.conn.execute(
                "INSERT INTO incidents(incident_id, created_at, updated_at) VALUES ('INC-1', 'x', 'x')")
            self.store.conn.execute(
                "INSERT INTO incident_groups(incident_id, group_id, decided_at) VALUES ('INC-1', ?, 'x')",
                (group_id,))
        with self.assertRaises(RuntimeError):
            self.store.rebuild_groups()


VICTIM_IP = "192.168.30.51"  # a monitored host reached only by its IP in network-sensor alerts


class AssetMapTests(unittest.TestCase):
    def _write(self, body: str) -> Path:
        path = Path(self.tmp.name) / "assets.json"
        path.write_text(body, encoding="utf-8")
        return path

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_load_valid_and_invalid_entries(self):
        path = self._write(json.dumps({"_comment": "x", "assets": {
            "192.168.30.51": "metasploitable3", "not-an-ip": "bad", "10.0.0.5": "  "}}))
        self.assertEqual(load_asset_map(path), {"192.168.30.51": "metasploitable3"})

    def test_missing_file_returns_empty(self):
        self.assertEqual(load_asset_map(Path(self.tmp.name) / "none.json"), {})

    def test_bundled_asset_map_has_metasploitable3(self):
        shipped = load_asset_map()  # config/assets.json in the repo
        self.assertEqual(shipped.get("192.168.30.51"), "metasploitable3")

    def test_load_excluded_targets(self):
        path = self._write(json.dumps({"assets": {}, "infrastructure": ["wazuh-manager", "192.168.20.20"],
                                       "attackers": ["192.168.114.139"]}))
        self.assertEqual(load_excluded_targets(path),
                         {"wazuh-manager", "192.168.20.20", "ip:192.168.20.20",
                          "192.168.114.139", "ip:192.168.114.139"})

    def test_bundled_excluded_targets_present(self):
        self.assertIn("ip:192.168.114.139", load_excluded_targets())  # attacker, from config/assets.json

    def test_asset_map_resolves_sensor_target_and_takes_precedence(self):
        alert = n(suricata(ts(29), "ET WEB_SERVER Possible XXE SYSTEM ENTITY in POST BODY", dst=VICTIM_IP))
        bare = extract_entities(alert)
        self.assertEqual(bare["target"], f"ip:{VICTIM_IP}")
        resolved = extract_entities(alert, agent_ips={VICTIM_IP: "learned"},
                                    asset_map={VICTIM_IP: "metasploitable3"})
        self.assertEqual(resolved["target"], "metasploitable3")  # curated map wins over learned
        self.assertEqual(resolved["provenance"]["target"], ["data.dest_ip->asset"])

    def test_sensor_and_agent_alerts_share_one_target_after_mapping(self):
        with Store(Path(self.tmp.name) / "t.db") as store:
            store.add_alerts([n(suricata(ts(0), "ET WEB_SERVER XXE", dst=VICTIM_IP)),
                              n(web(ts(1)))], None)  # web() alert is from agent metasploitable3
            run_grouping(store, BehaviorModel(), asset_map={VICTIM_IP: "metasploitable3"})
            targets = {t for g in store.list_groups() for t in (g["entities_json"].get("targets") or [])}
            self.assertEqual(targets, {"metasploitable3"})  # no bare ip:... target remains


class MigrationTests(unittest.TestCase):
    def test_v1_database_is_upgraded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "v1.db"
            conn = sqlite3.connect(path)
            conn.execute("""CREATE TABLE event_groups (group_id TEXT PRIMARY KEY, signature TEXT NOT NULL,
                            behavior_class TEXT, stage INTEGER, first_seen TEXT, last_seen TEXT,
                            alert_count INTEGER NOT NULL DEFAULT 0, entities_json TEXT,
                            representative_alert_id TEXT, status TEXT NOT NULL DEFAULT 'new', updated_at TEXT)""")
            conn.execute("PRAGMA user_version = 1")
            conn.commit()
            conn.close()
            with Store(path) as store:
                columns = {r["name"] for r in store.conn.execute("PRAGMA table_info(event_groups)")}
                self.assertTrue({"signature_hash", "variants_json", "behavior_json"} <= columns)
                self.assertEqual(store.conn.execute("PRAGMA user_version").fetchone()[0], 2)


if __name__ == "__main__":
    unittest.main()
