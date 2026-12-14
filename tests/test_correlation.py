"""Phase 3c tests: incident correlation, lifecycle and the brief's evaluation scenarios.

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from behavior import BehaviorModel  # noqa: E402
from correlation import CorrelationEngine, CorrelationSettings  # noqa: E402
from grouping import run_grouping  # noqa: E402
from incident_store import Store  # noqa: E402
from test_grouping import KALI, MSF3, UBUNTU, _base, n, ssh_fail, ts, web  # noqa: E402

DVWA = {"id": "006", "name": "dvwa", "ip": "192.168.114.150"}
ADMIN_IP = "192.168.114.200"


def recon_scan(timestamp, src=KALI, agent=MSF3):
    return _base(timestamp, "5706", 6, "sshd: insecure connection attempt (scan).", ["syslog", "sshd", "recon"],
                 agent, {"srcip": src}, f"Did not receive identification string from {src} port 4445", "sshd")


def ssh_success(timestamp, user="msfadmin", src=KALI, agent=MSF3):
    return _base(timestamp, "5715", 3, "sshd: authentication success.",
                 ["syslog", "sshd", "authentication_success"], agent, {"srcip": src, "dstuser": user},
                 f"Accepted password for {user} from {src} port 5555 ssh2", "sshd")


def sudo_by(timestamp, actor, command="/bin/bash", agent=MSF3):
    return _base(timestamp, "5402", 3, "Successful sudo to ROOT executed.", ["syslog", "sudo"], agent,
                 {"srcuser": actor, "dstuser": "root", "command": command},
                 f"sudo: {actor} : TTY=pts/1 ; PWD=/home/{actor} ; USER=root ; COMMAND={command}", "sudo")


def sqli(timestamp, src=KALI, agent=DVWA, i=0):
    url = f"/dvwa/vulnerabilities/sqli/?id=1'+OR+'1'='1&n={i}"
    return _base(timestamp, "31103", 7, "SQL injection attempt.", ["web", "accesslog", "attack", "sql_injection"],
                 agent, {"protocol": "GET", "srcip": src, "id": "200", "url": url},
                 f'{src} - - [07/Nov/2026:10:02:00 +0000] "GET {url} HTTP/1.1" 200 1234 "-" "sqlmap/1.7.2"',
                 "web-accesslog")


def dpkg(timestamp, package="netcat", agent=MSF3):
    return _base(timestamp, "2902", 7, "New dpkg (Debian Package) installed.", ["dpkg", "config_changed"], agent,
                 {"package": package, "dpkg_status": "status installed"}, f"status installed {package}:amd64", "dpkg")


def cron_session(timestamp, agent=MSF3):
    return _base(timestamp, "5501", 3, "PAM: Login session opened.", ["pam", "syslog", "authentication_success"],
                 agent, {"dstuser": "root", "uid": "0"},
                 "pam_unix(cron:session): session opened for user root by (uid=0)", "pam")


def browser_404(timestamp, agent=MSF3):
    return web(timestamp, url="/favicon.ico", src="192.168.114.10",
               ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/120.0")


def probes(minute, count=12, hour=11, src=KALI, agent=MSF3):
    raws = [web(ts(minute, i, hour), url=f"/dir{i}", src=src) for i in range(count)]
    for raw in raws:
        raw["agent"] = agent
    return raws


def failures(minute, count=6, user="msfadmin", src=KALI):
    return [ssh_fail(ts(minute, i * 2), user=user, src=src) for i in range(count)]


class CorrelationTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.db")
        self.model = BehaviorModel()

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def run_pipeline(self, *raws, settings: CorrelationSettings | None = None):
        self.store.add_alerts([n(r) for r in raws], None)
        run_grouping(self.store, self.model)
        return CorrelationEngine(self.store, self.model, settings).run()

    def incidents(self):
        return self.store.load_incidents()

    def members(self, incident_id, role="member"):
        return [m for m in self.store.incident_members(incident_id) if m["role"] == role]

    def classes(self, incident_id, role="member"):
        return sorted(m["group"]["behavior_class"] for m in self.members(incident_id, role))


class ScenarioTests(CorrelationTestCase):
    def test_multi_stage_attack_is_one_incident(self):
        """Scenario 4: recon -> web enumeration -> brute force -> login -> sudo (+ package install)."""
        self.run_pipeline(recon_scan(ts(0)), *probes(1), *failures(5), ssh_success(ts(7)),
                          sudo_by(ts(8), "msfadmin"), dpkg(ts(9)))
        incidents = self.incidents()
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(self.classes(inc["incident_id"]),
                         ["auth_failure", "auth_success", "network_scan", "privilege_use", "web_probe"])
        self.assertEqual(self.classes(inc["incident_id"], "context"), ["package_change"])
        self.assertEqual(inc["severity"], "Critical")
        self.assertEqual(inc["entities_json"]["compromised_users"], ["msfadmin"])
        self.assertEqual(inc["entities_json"]["attempted_users"], ["msfadmin"])
        self.assertEqual(inc["entities_json"]["alert_count"], 1 + 12 + 6 + 1 + 1)  # context not counted
        self.assertIn("Privilege escalation", inc["title"])  # title uses MITRE tactics
        self.assertEqual([s["stage"] for s in inc["stages_json"]], [1, 2, 3, 4])

    def test_ssh_brute_force_alone(self):
        """Scenario 1."""
        self.run_pipeline(*failures(5, count=8, user="root"))
        inc = self.incidents()[0]
        self.assertEqual((len(self.incidents()), inc["severity"], inc["confidence"]), (1, "Medium", "Low"))
        self.assertEqual(inc["entities_json"]["attempted_users"], ["root"])

    def test_gobuster_alone(self):
        """Scenario 2."""
        self.run_pipeline(*probes(1, count=40))
        inc = self.incidents()[0]
        self.assertEqual((inc["severity"], inc["entities_json"]["tools"]), ("Low", ["gobuster"]))

    def test_sqli_alone(self):
        """Scenario 3."""
        self.run_pipeline(*[sqli(ts(2, i), i=i) for i in range(3)])
        inc = self.incidents()[0]
        self.assertEqual((inc["primary_target"], inc["severity"]), ("dvwa", "Medium"))

    def test_same_ip_different_targets_are_not_merged(self):
        """Scenario 5a: Kali probes metasploitable3, then SQLi on DVWA 1 minute later."""
        self.run_pipeline(*probes(0), *[sqli(ts(1, i), i=i) for i in range(3)])
        incidents = self.incidents()
        self.assertEqual(len(incidents), 2)
        self.assertEqual(sorted(i["primary_target"] for i in incidents), ["dvwa", "metasploitable3"])
        sqli_group = next(g for g in self.store.list_groups() if g["behavior_class"] == "web_attack")
        gates = [d["reasons"][-1]["refs"].get("gate") for d in self.store.decisions_for_group(sqli_group["group_id"])
                 if d["decision"] == "rejected_gate"]
        self.assertEqual(gates, ["target"])

    def test_same_ip_same_target_hours_apart(self):
        """Scenario 5b: two attacks on the same host 2.5 h apart -> 2 incidents, informational link."""
        self.run_pipeline(*probes(0), recon_scan(ts(30, hour=13)))
        incidents = self.incidents()
        self.assertEqual(len(incidents), 2)
        first = next(i for i in incidents if i["first_seen"].startswith("2026-11-07T10"))
        self.assertEqual(first["status"], "dormant")
        links = self.store.incident_links(first["incident_id"])
        self.assertEqual([link["link_type"] for link in links], ["same_source"])

    def test_same_ip_same_target_same_stage_45_min_later_is_only_a_possible_link(self):
        self.run_pipeline(*probes(0), recon_scan(ts(45)))
        incidents = self.incidents()
        self.assertEqual(len(incidents), 2)
        links = self.store.incident_links(incidents[0]["incident_id"])
        self.assertEqual([link["link_type"] for link in links], ["possible_link"])
        self.assertTrue(40 <= links[0]["score"] < 60)

    def test_benign_activity_creates_no_incident(self):
        """Scenario 6: admin sudo, package installs, cron sessions, one browser 404."""
        self.run_pipeline(sudo_by(ts(0), "analyst", "/usr/bin/apt update", agent=UBUNTU),
                          dpkg(ts(1), "curl", agent=UBUNTU), dpkg(ts(1, 5), "git", agent=UBUNTU),
                          cron_session(ts(2)), cron_session(ts(20)), browser_404(ts(3)))
        self.assertEqual(self.incidents(), [])
        statuses = {g["status"] for g in self.store.list_groups()}
        self.assertEqual(statuses, {"no_incident"})


class GateTests(CorrelationTestCase):
    def test_admin_sudo_during_attack_is_not_merged(self):
        self.run_pipeline(recon_scan(ts(0)), *failures(1, user="root"), sudo_by(ts(3), "analyst"))
        inc = self.incidents()[0]
        self.assertNotIn("privilege_use", self.classes(inc["incident_id"]))
        sudo_group = next(g for g in self.store.list_groups() if g["behavior_class"] == "privilege_use")
        self.assertEqual(sudo_group["status"], "no_incident")

    def test_cron_root_session_does_not_count_as_attacker_login(self):
        self.run_pipeline(recon_scan(ts(0)), *failures(1, user="root"), cron_session(ts(3)))
        inc = self.incidents()[0]
        self.assertEqual(inc["severity"], "Medium")  # still stage 2, not "access gained"
        self.assertEqual(inc["entities_json"]["compromised_users"], [])

    def test_login_from_another_ip_is_not_linked(self):
        self.run_pipeline(*failures(1), ssh_success(ts(3), src=ADMIN_IP))
        inc = self.incidents()[0]
        self.assertEqual(self.classes(inc["incident_id"]), ["auth_failure"])

    def test_missing_source_ip_never_matches(self):
        anonymous = failures(2)
        for raw in anonymous:
            del raw["data"]["srcip"]
            raw["full_log"] = "sshd[99]: Failed password for msfadmin"
        self.run_pipeline(recon_scan(ts(0)), *anonymous)
        self.assertEqual(len(self.incidents()), 2)

    def test_every_decision_is_explained(self):
        self.run_pipeline(recon_scan(ts(0)), *probes(1), *failures(5))
        rows = self.store.conn.execute("SELECT decision, score, breakdown_json, reasons_json "
                                       "FROM correlation_decisions").fetchall()
        self.assertTrue(rows)
        import json
        for row in rows:
            self.assertTrue(json.loads(row["reasons_json"]))
            if row["decision"] == "joined":
                self.assertAlmostEqual(sum(json.loads(row["breakdown_json"]).values()), row["score"])
                self.assertGreaterEqual(row["score"], 60)


class ExcludedTargetTests(CorrelationTestCase):
    def _manager_scan(self, timestamp):
        # A network-sensor alert whose destination is the Wazuh manager (infrastructure).
        return _base(timestamp, "86601", 3, "Suricata: Alert - ET SCAN Nmap", ["ids", "suricata"],
                     {"id": "000", "name": "wazuh-manager"},
                     {"src_ip": KALI, "dest_ip": "192.168.20.20", "dest_port": "1514", "event_type": "alert",
                      "alert": {"signature": "ET SCAN Nmap", "severity": "2"}}, "", "json")

    def test_infrastructure_target_creates_no_incident(self):
        self.store.add_alerts([n(self._manager_scan(ts(0)))], None)
        run_grouping(self.store, self.model)
        CorrelationEngine(self.store, self.model, excluded_targets={"ip:192.168.20.20"}).run()
        self.assertEqual(self.incidents(), [])
        self.assertEqual(self.store.list_groups()[0]["status"], "no_incident")

    def test_without_exclusion_it_would_create_one(self):
        self.store.add_alerts([n(self._manager_scan(ts(0)))], None)
        run_grouping(self.store, self.model)
        CorrelationEngine(self.store, self.model).run()  # no exclusion
        self.assertEqual(len(self.incidents()), 1)  # confirms the exclusion is what suppresses it


class AggregationTests(CorrelationTestCase):
    @staticmethod
    def new_user(timestamp, name, agent=UBUNTU):
        return _base(timestamp, "5902", 8, "New user added to the system.", ["adduser", "account_changed"],
                     agent, {"dstuser": name}, f"new user: name={name} UID=1001", "syslog")

    def test_repeated_account_creation_merges_into_one_incident(self):
        self.run_pipeline(self.new_user(ts(0), "u1"), self.new_user(ts(1), "u2"), self.new_user(ts(2), "u3"))
        self.assertEqual(len(self.incidents()), 1)
        inc = self.incidents()[0]
        self.assertEqual(len(self.members(inc["incident_id"])), 3)  # all three merged in
        self.assertEqual(inc["severity"], "Medium")

    def test_different_hosts_are_not_merged(self):
        self.run_pipeline(self.new_user(ts(0), "u1", UBUNTU), self.new_user(ts(1), "u2", MSF3))
        self.assertEqual(len(self.incidents()), 2)

    def test_aggregation_can_be_disabled(self):
        self.run_pipeline(self.new_user(ts(0), "u1"), self.new_user(ts(1), "u2"),
                          settings=CorrelationSettings(aggregate_repeats=False))
        self.assertEqual(len(self.incidents()), 2)


class LifecycleTests(CorrelationTestCase):
    def test_rerun_is_idempotent(self):
        self.run_pipeline(recon_scan(ts(0)), *failures(1))
        before = self.store.summary()["counts"]
        result = CorrelationEngine(self.store, self.model).run()
        self.assertEqual(result["groups_evaluated"], 0)
        after = self.store.summary()["counts"]
        self.assertEqual((before["incidents"], before["incident_groups"]),
                         (after["incidents"], after["incident_groups"]))

    def test_growing_group_updates_incident_without_duplicates(self):
        self.run_pipeline(recon_scan(ts(0)), *failures(1))
        inc = self.incidents()[0]
        result = self.run_pipeline(*[ssh_fail(ts(3, i * 3), user="msfadmin") for i in range(4)])
        self.assertEqual(result["members_updated"], 1)
        self.assertNotIn("incidents_created", result)
        updated = self.store.get_incident(inc["incident_id"])
        self.assertEqual(len(self.incidents()), 1)
        self.assertEqual(updated["entities_json"]["alert_count"], inc["entities_json"]["alert_count"] + 4)
        self.assertEqual(updated["version"], inc["version"] + 1)

    def test_reset_is_refused_after_analyst_action(self):
        self.run_pipeline(*failures(1))
        inc = self.incidents()[0]
        with self.store.conn:
            self.store.conn.execute("INSERT INTO analyst_actions(incident_id, ts, action) VALUES (?, 'x', 'note')",
                                    (inc["incident_id"],))
        with self.assertRaises(RuntimeError):
            self.store.reset_incidents()

    def test_reset_then_replay_gives_same_result(self):
        self.run_pipeline(recon_scan(ts(0)), *probes(1), *failures(5))
        first = [(i["incident_id"], i["content_hash"]) for i in self.incidents()]
        self.store.reset_incidents()
        CorrelationEngine(self.store, self.model).run()
        self.assertEqual(first, [(i["incident_id"], i["content_hash"]) for i in self.incidents()])

    def test_incident_ids_are_sequential_per_day(self):
        self.run_pipeline(*probes(0), *[sqli(ts(1, i), i=i) for i in range(3)])
        self.assertEqual(sorted(i["incident_id"] for i in self.incidents()),
                         ["INC-20261107-0001", "INC-20261107-0002"])


if __name__ == "__main__":
    unittest.main()
