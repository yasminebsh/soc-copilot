"""Phase 4 tests: dossier, LLM output validation, caching, reports (LLM mocked).

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from behavior import BehaviorModel  # noqa: E402
from correlation import CorrelationEngine  # noqa: E402
from grouping import run_grouping  # noqa: E402
from incident_analysis import analyze_incident, current_report, run_analysis, select_incidents  # noqa: E402
from incident_store import Store  # noqa: E402
from report_builder import build_dossier, prompt_view, render_text  # noqa: E402
from test_correlation import failures, probes, recon_scan, ssh_success, sudo_by  # noqa: E402
from test_grouping import n, ssh_fail, ts  # noqa: E402

GOOD = {
    "title": "Compromission SSH de msfadmin sur metasploitable3",
    "executive_summary": "Un scan puis une attaque par force brute depuis 192.168.114.132 ont précédé une "
                         "connexion réussie de msfadmin (E4) suivie d'un sudo (E5).",
    "stage_interpretation": [{"stage": "Reconnaissance", "events": ["E1", "E2"], "explanation": "Scan et énumération."},
                             {"stage": "Accès", "events": ["E4"], "explanation": "Connexion réussie après échecs."}],
    "hypotheses": [{"text": "Le mot de passe de msfadmin a probablement été deviné.", "events": ["E3", "E4"]}],
    "recommended_actions": [{"action": "Réinitialiser le mot de passe de msfadmin après vérification.",
                             "events": ["E4"]}],
    "mitre_assessment": [],
    "severity_suggestion": "Critical",
    "benign_explanation": "Test d'intrusion autorisé dans le laboratoire.",
}


class FakeLLM:
    model = "fake-model"

    def __init__(self, output=None, error=None):
        self.output, self.error, self.calls = output, error, []

    def chat(self, system, user, schema):
        self.calls.append({"system": system, "user": user, "schema": schema})
        if self.error:
            raise RuntimeError(self.error)
        return copy.deepcopy(self.output), {"model": self.model, "duration_ms": 1234, "prompt_tokens": 900,
                                            "eval_tokens": 300}


class AnalysisTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.db")
        self.model = BehaviorModel()
        self.load(recon_scan(ts(0)), *probes(1), *failures(5), ssh_success(ts(7)), sudo_by(ts(8), "msfadmin"))
        self.incident_id = self.store.load_incidents()[0]["incident_id"]

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def load(self, *raws):
        self.store.add_alerts([n(r) for r in raws], None)
        run_grouping(self.store, self.model)
        CorrelationEngine(self.store, self.model).run()


class DossierTests(AnalysisTestCase):
    def test_events_are_numbered_chronologically_with_evidence(self):
        dossier = build_dossier(self.store, self.incident_id)
        self.assertEqual([e["ref"] for e in dossier["events"]], ["E1", "E2", "E3", "E4", "E5"])
        self.assertEqual([e["behavior_class"] for e in dossier["events"]],
                         ["network_scan", "web_probe", "auth_failure", "auth_success", "privilege_use"])
        login = dossier["events"][3]
        fields = {ev["field"]: ev["value"] for ev in login["evidence"]}
        self.assertEqual(fields["data.dstuser"], "msfadmin")
        self.assertTrue(all(ev["alert_id"] and ev["provenance"] == "observed" for ev in login["evidence"]))

    def test_prompt_is_compact_and_reference_based(self):
        view = prompt_view(build_dossier(self.store, self.incident_id))
        text = json.dumps(view, ensure_ascii=False)
        self.assertIn('"ref": "E4"', text)
        self.assertIn("why_correlated", text)
        for forbidden in ("raw_json", "manager", "alert_id", "decoder"):
            self.assertNotIn(forbidden, text)
        self.assertLess(len(text), 8000)


class ValidationTests(AnalysisTestCase):
    def analyze(self, output):
        llm = FakeLLM(output)
        result = analyze_incident(self.store, self.incident_id, llm)
        return result, self.store.get_analysis(self.incident_id), llm

    def test_valid_output_is_kept_and_evidence_resolved_by_code(self):
        result, analysis, _ = self.analyze(GOOD)
        self.assertEqual((result["status"], result["validation"]), ("success", "passed"))
        report = analysis["output"]["report"]
        self.assertEqual(report["executive_summary"]["provenance"], "ai_hypothesis")
        e4 = [ev for ev in report["evidence"] if ev["event"] == "E4"]
        self.assertTrue(any(ev["field"] == "data.dstuser" and ev["value"] == "msfadmin" for ev in e4))
        self.assertIn("hypothesis 1", e4[0]["supports"])
        provenances = {x["provenance"] for x in report["recommended_actions"]}
        self.assertEqual(provenances, {"ai_hypothesis", "playbook"})
        self.assertIn("E4", render_text(report))

    def test_items_without_valid_references_are_rejected(self):
        bad = copy.deepcopy(GOOD)
        bad["hypotheses"] = [{"text": "Sans référence", "events": []},
                             {"text": "Référence inventée", "events": ["E9"]},
                             {"text": "Correct", "events": ["e3"]}]
        bad["mitre_assessment"] = [{"id": "T1059", "events": ["E5"], "rationale": "non autorisé"}]
        result, analysis, _ = self.analyze(bad)
        validation = analysis["validation"]
        reasons = sorted(r["reason"] for r in validation["rejected"])
        self.assertEqual(reasons, ["no_event_reference", "not_in_wazuh_mapping_or_retrieval_candidates",
                                   "unknown_event_reference"])
        self.assertEqual([h["events"] for h in analysis["output"]["clean"]["hypotheses"]], [["E3"]])
        self.assertEqual(result["validation"], "partial")
        self.assertTrue(analysis["output"]["report"]["analyst_decision"]["review_required"])

    def test_hallucinated_ip_is_masked(self):
        bad = copy.deepcopy(GOOD)
        bad["executive_summary"] = "Exfiltration probable vers 10.9.9.9 depuis 192.168.114.132."
        _, analysis, _ = self.analyze(bad)
        summary = analysis["output"]["clean"]["executive_summary"]
        self.assertIn("[unverified:10.9.9.9]", summary)
        self.assertIn("192.168.114.132", summary)
        self.assertTrue(any("10.9.9.9" in w for w in analysis["validation"]["warnings"]))

    def test_ai_severity_is_advisory_only(self):
        low = copy.deepcopy(GOOD)
        low["severity_suggestion"] = "Low"
        _, analysis, _ = self.analyze(low)
        self.assertEqual(self.store.get_incident(self.incident_id)["severity"], "Critical")
        decision = analysis["output"]["report"]["analyst_decision"]
        self.assertEqual(decision["ai_severity_suggestion"], "Low")
        self.assertTrue(any("advisory" in r for r in decision["review_reasons"]))

    def test_malformed_output_fails_cleanly(self):
        result, analysis, _ = self.analyze({"unexpected": True})
        self.assertEqual(result["validation"], "failed")
        self.assertEqual(analysis["output"]["report"]["executive_summary"]["provenance"], "computed")


class TextGuardTests(unittest.TestCase):
    """Guards added after the real llama3.2:3b run (it called an FTP *connection* a successful login)."""
    DOSSIER = {"incident": {"severity": "Medium"}, "severity_basis": {"max_stage": 2},
               "events": [{"ref": "E1"}, {"ref": "E2"}], "context": [], "mitre": {}}

    def validate(self, **fields):
        from soc_guardrails import validate_incident_analysis
        output = {**copy.deepcopy(GOOD), "mitre_assessment": [], "severity_suggestion": "Medium", **fields}
        return validate_incident_analysis(output, self.DOSSIER)

    def test_success_claim_without_access_event_is_flagged(self):
        stage = [{"stage": "Accès persistant", "events": ["E2"], "explanation": "La connexion FTP réussie."}]
        _, validation = self.validate(stage_interpretation=stage, hypotheses=[], recommended_actions=[])
        self.assertTrue(any("no access-gained event" in w for w in validation["warnings"]))
        self.assertEqual(validation["status"], "partial")

    def test_html_entities_are_decoded(self):
        clean, _ = self.validate(executive_summary="Analyse de l&#39;incident", hypotheses=[],
                                 stage_interpretation=[], recommended_actions=[])
        self.assertEqual(clean["executive_summary"], "Analyse de l'incident")


class CacheTests(AnalysisTestCase):
    def test_unchanged_incident_is_not_reanalysed(self):
        llm = FakeLLM(GOOD)
        analyze_incident(self.store, self.incident_id, llm)
        again = analyze_incident(self.store, self.incident_id, llm)
        self.assertEqual((again["status"], len(llm.calls)), ("cached", 1))
        self.assertEqual(select_incidents(self.store), [])

    def test_incident_change_triggers_new_analysis(self):
        llm = FakeLLM(GOOD)
        analyze_incident(self.store, self.incident_id, llm)
        self.load(*[ssh_fail(ts(6, 10 + i)) for i in range(3)])  # new failures (root) join the incident
        self.assertEqual(select_incidents(self.store), [self.incident_id])
        self.assertEqual(current_report(self.store, self.incident_id)["ai"]["status"], "outdated")
        stats = run_analysis(self.store, llm)
        self.assertEqual((stats["analysed"], len(llm.calls), self.store.count_analyses()), (1, 2, 2))
        self.assertEqual(current_report(self.store, self.incident_id)["ai"]["status"], "success")

    def test_error_is_recorded_then_retried(self):
        result = analyze_incident(self.store, self.incident_id, FakeLLM(error="connection refused"))
        self.assertEqual(result["status"], "error")
        report = current_report(self.store, self.incident_id)
        self.assertEqual(report["ai"]["status"], "error")
        self.assertEqual(report["executive_summary"]["provenance"], "computed")
        self.assertEqual(select_incidents(self.store), [self.incident_id])
        self.assertEqual(analyze_incident(self.store, self.incident_id, FakeLLM(GOOD))["status"], "success")
        self.assertEqual(self.store.count_analyses(), 1)  # retry replaced the error row

    def test_low_stage_incidents_are_not_sent_to_the_llm(self):
        self.load(*probes(40, hour=14, count=12))  # recon only, separate incident
        self.assertEqual(select_incidents(self.store, min_stage=2), [self.incident_id])
        self.assertEqual(len(select_incidents(self.store, min_stage=1)), 2)


class MitreTests(AnalysisTestCase):
    @classmethod
    def setUpClass(cls):
        from mitre_rag import MitreRAG
        cls.rag = MitreRAG(ROOT / "mitre_techniques.jsonl")

    def test_candidates_are_allowed_but_unconfirmed(self):
        dossier = build_dossier(self.store, self.incident_id, rag=self.rag)
        candidates = [c["id"] for c in dossier["mitre"]["candidates"]]
        self.assertTrue(candidates)
        output = copy.deepcopy(GOOD)
        output["mitre_assessment"] = [{"id": candidates[0], "events": ["E4"], "rationale": "plausible"},
                                      {"id": candidates[0], "events": ["E4"], "rationale": "doublon"}]
        analyze_incident(self.store, self.incident_id, FakeLLM(output), rag=self.rag)
        clean = self.store.get_analysis(self.incident_id)["output"]["clean"]
        self.assertEqual(len(clean["mitre_assessment"]), 1)
        self.assertEqual(clean["mitre_assessment"][0]["status"], "unconfirmed")
        self.assertEqual(clean["mitre_assessment"][0]["source"], "mitre_candidate")


if __name__ == "__main__":
    unittest.main()
