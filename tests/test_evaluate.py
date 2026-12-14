"""Phase 6 tests: ground-truth parsing, group->scenario matching, pairwise metrics,
and an end-to-end evaluation of the correlation engine on synthetic scenarios.

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import evaluate as ev  # noqa: E402
from behavior import BehaviorModel  # noqa: E402
from correlation import CorrelationEngine  # noqa: E402
from grouping import run_grouping  # noqa: E402
from incident_store import Store  # noqa: E402
from test_correlation import (browser_404, cron_session, dpkg, failures, probes, recon_scan,  # noqa: E402
                              sqli, ssh_success, sudo_by)
from test_grouping import KALI, n, ts  # noqa: E402


def grp(gid, src, target, first, last, stage=2):
    return {"group_id": gid, "first_seen": first, "last_seen": last, "stage": stage,
            "entities_json": {"src_ip": [src], "targets": [target]}}


SC_A = {"scenario_id": "A", "attacker_ip": KALI, "targets": ["host1"],
        "start": "2026-11-07T10:00:00Z", "end": "2026-11-07T10:30:00Z", "expect_incident": True}
SC_B = {"scenario_id": "B", "attacker_ip": KALI, "targets": ["host2"],
        "start": "2026-11-07T10:00:00Z", "end": "2026-11-07T10:30:00Z", "expect_incident": True}


class GroundTruthTests(unittest.TestCase):
    def test_parse_skips_comments_and_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gt.jsonl"
            path.write_text("# a comment\n\n" + json.dumps(SC_A) + "\n"
                            + json.dumps({"_comment": "ignored"}) + "\n", encoding="utf-8")
            scenarios = ev.load_ground_truth(path)
            self.assertEqual([s["scenario_id"] for s in scenarios], ["A"])

    def test_rejects_bad_timestamp_and_duplicate_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.jsonl"
            bad.write_text(json.dumps({"scenario_id": "X", "start": "nope", "end": "nope"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                ev.load_ground_truth(bad)
            dup = Path(tmp) / "dup.jsonl"
            dup.write_text(json.dumps(SC_A) + "\n" + json.dumps(SC_A), encoding="utf-8")
            with self.assertRaises(ValueError):
                ev.load_ground_truth(dup)

    def test_shipped_template_is_valid(self):
        scenarios = ev.load_ground_truth(ROOT / "eval" / "ground_truth.jsonl")
        self.assertTrue(any("multistage" in s["scenario_id"] for s in scenarios))


class MatchTests(unittest.TestCase):
    def test_matches_by_ip_and_time_most_specific_wins(self):
        g = grp("g1", KALI, "host1", "2026-11-07T10:05:00Z", "2026-11-07T10:06:00Z")
        self.assertEqual(ev.match_group(g, [SC_A, SC_B]), "A")  # target host1 -> A, not B

    def test_no_match_outside_window(self):
        g = grp("g1", KALI, "host1", "2026-11-07T12:05:00Z", "2026-11-07T12:06:00Z")
        self.assertIsNone(ev.match_group(g, [SC_A]))

    def test_benign_target_only_scenario(self):
        benign = {"scenario_id": "C", "targets": ["host1"], "start": "2026-11-07T10:00:00Z",
                  "end": "2026-11-07T10:30:00Z", "expect_incident": False}
        g = grp("g1", "10.0.0.9", "host1", "2026-11-07T10:05:00Z", "2026-11-07T10:06:00Z")
        self.assertEqual(ev.match_group(g, [benign]), "C")


class PairwiseTests(unittest.TestCase):
    def test_perfect(self):
        m = ev.pairwise_metrics({"a": "X", "b": "X", "c": "Y"}, {"a": "1", "b": "1", "c": "2"})
        self.assertEqual((m["precision"], m["recall"], m["f1"]), (1.0, 1.0, 1.0))

    def test_false_merge_lowers_precision(self):
        m = ev.pairwise_metrics({"a": "X", "b": "Y"}, {"a": "1", "b": "1"})
        self.assertEqual((m["fp"], m["precision"]), (1, 0.0))

    def test_split_lowers_recall(self):
        m = ev.pairwise_metrics({"a": "X", "b": "X"}, {"a": "1", "b": "2"})
        self.assertEqual((m["fn"], m["recall"]), (1, 0.0))


class EvaluateCorrelationTests(unittest.TestCase):
    def test_false_merge_detected(self):
        groups = [grp("g1", KALI, "host1", "2026-11-07T10:05:00Z", "2026-11-07T10:06:00Z"),
                  grp("g2", KALI, "host2", "2026-11-07T10:07:00Z", "2026-11-07T10:08:00Z")]
        merged = {"g1": ("INC-1", "member"), "g2": ("INC-1", "member")}
        result = ev.evaluate_correlation(groups, merged, [SC_A, SC_B])
        self.assertEqual(len(result["false_merges"]), 1)
        self.assertEqual(result["pairwise"]["precision"], 0.0)
        separate = {"g1": ("INC-1", "member"), "g2": ("INC-2", "member")}
        ok = ev.evaluate_correlation(groups, separate, [SC_A, SC_B])
        self.assertEqual(ok["false_merges"], [])
        self.assertEqual(ok["pairwise"]["precision"], 1.0)

    def test_benign_member_is_false_positive_context_is_not(self):
        g = grp("gb", "10.0.0.9", "host1", "2026-11-07T10:05:00Z", "2026-11-07T10:06:00Z")
        benign = {"scenario_id": "C", "targets": ["host1"], "start": "2026-11-07T10:00:00Z",
                  "end": "2026-11-07T10:30:00Z", "expect_incident": False}
        as_member = ev.evaluate_correlation([g], {"gb": ("INC-9", "member")}, [benign])
        self.assertEqual(len(as_member["benign_false_positives"]), 1)
        as_context = ev.evaluate_correlation([g], {"gb": ("INC-9", "context")}, [benign])
        self.assertEqual(as_context["benign_false_positives"], [])


class EndToEndTests(unittest.TestCase):
    """Run the real pipeline on synthetic scenarios, then score it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "eval.db")
        model = BehaviorModel()
        raws = [
            # S4 multistage on metasploitable3 (hour 11 -> 10:00Z)
            recon_scan(ts(0)), *probes(1), *failures(5), ssh_success(ts(7)), sudo_by(ts(8), "msfadmin"),
            dpkg(ts(9)),
            # S5a metasploitable3 and S5b dvwa, same Kali IP (hour 13 -> 12:00Z), must not merge
            *probes(0, hour=13), *[sqli(ts(1, i, hour=13), i=i) for i in range(3)],
            # S6 benign on metasploitable3 (hour 15 -> 14:00Z)
            sudo_by(ts(0, hour=15), "analyst", "/usr/bin/apt update"), dpkg(ts(1, hour=15), "curl"),
            cron_session(ts(2, hour=15)), browser_404(ts(3, hour=15)),
        ]
        self.store.add_alerts([n(r) for r in raws], None)
        run_grouping(self.store, model, asset_map={})
        CorrelationEngine(self.store, model).run()
        self.scenarios = [
            {"scenario_id": "S4", "attacker_ip": KALI, "targets": ["metasploitable3"],
             "start": "2026-11-07T09:59:00Z", "end": "2026-11-07T10:20:00Z", "expect_incident": True,
             "expected_incidents": 1},
            {"scenario_id": "S5a", "attacker_ip": KALI, "targets": ["metasploitable3"],
             "start": "2026-11-07T11:59:00Z", "end": "2026-11-07T12:20:00Z", "expect_incident": True},
            {"scenario_id": "S5b", "attacker_ip": KALI, "targets": ["dvwa"],
             "start": "2026-11-07T11:59:00Z", "end": "2026-11-07T12:20:00Z", "expect_incident": True},
            {"scenario_id": "S6", "targets": ["metasploitable3"],
             "start": "2026-11-07T13:59:00Z", "end": "2026-11-07T14:30:00Z", "expect_incident": False},
        ]

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_perfect_reconstruction(self):
        result = ev.evaluate(self.store, self.scenarios)
        c = result["correlation"]
        self.assertEqual(c["pairwise"]["precision"], 1.0)
        self.assertEqual(c["pairwise"]["recall"], 1.0)
        self.assertEqual(c["false_merges"], [])
        self.assertEqual(c["benign_false_positives"], [])
        outcomes = {s["scenario_id"]: s["outcome"] for s in c["per_scenario"]}
        self.assertEqual(outcomes, {"S4": "ok", "S5a": "ok", "S5b": "ok", "S6": "ok"})
        # S4 is one incident reaching every stage; S5a and S5b are two distinct incidents.
        s4 = next(s for s in c["per_scenario"] if s["scenario_id"] == "S4")
        self.assertEqual(len(s4["system_incidents"]), 1)
        self.assertNotEqual(
            next(s for s in c["per_scenario"] if s["scenario_id"] == "S5a")["system_incidents"],
            next(s for s in c["per_scenario"] if s["scenario_id"] == "S5b")["system_incidents"])

    def test_render_and_operational(self):
        text = ev.render(ev.evaluate(self.store, self.scenarios))
        self.assertIn("CORRELATION QUALITY", text)
        self.assertIn("FALSE MERGES", text)
        op = ev.evaluate(self.store, self.scenarios)["operational"]
        self.assertEqual(op["incidents"], 3)
        self.assertEqual(op["duplicate_processing"]["duplicate_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
