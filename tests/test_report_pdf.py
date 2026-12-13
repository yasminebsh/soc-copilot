"""PDF export smoke test: build a real report and render it to PDF bytes.

    python3 -m unittest discover -s tests -v
Skipped automatically if fpdf2 is not installed.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    import fpdf  # noqa: F401
    HAVE_FPDF = True
except ImportError:
    HAVE_FPDF = False

from behavior import BehaviorModel  # noqa: E402
from correlation import CorrelationEngine  # noqa: E402
from grouping import run_grouping  # noqa: E402
from incident_analysis import current_report  # noqa: E402
from incident_store import Store  # noqa: E402
from test_correlation import failures, recon_scan, ssh_success, sudo_by  # noqa: E402
from test_grouping import n, ts  # noqa: E402


@unittest.skipUnless(HAVE_FPDF, "fpdf2 not installed")
class ReportPdfTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "pdf.db")
        model = BehaviorModel()
        self.store.add_alerts([n(r) for r in (
            recon_scan(ts(0)), *failures(5), ssh_success(ts(7)), sudo_by(ts(8), "msfadmin"))], None)
        run_grouping(self.store, model, asset_map={})
        CorrelationEngine(self.store, model).run()
        self.incident_id = self.store.load_incidents()[0]["incident_id"]

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_pdf_bytes(self):
        from report_pdf import report_to_bytes
        report = current_report(self.store, self.incident_id)  # deterministic report, no AI needed
        data = report_to_bytes(report)
        self.assertEqual(data[:4], b"%PDF")
        self.assertGreater(len(data), 1500)

    def test_pdf_file(self):
        from report_pdf import report_to_pdf
        report = current_report(self.store, self.incident_id)
        out = Path(self.tmp.name) / f"{self.incident_id}.pdf"
        report_to_pdf(report, out)
        self.assertTrue(out.is_file() and out.stat().st_size > 1500)

    def test_handles_non_latin1_text(self):
        from report_pdf import report_to_bytes
        report = current_report(self.store, self.incident_id)
        report["executive_summary"]["text"] = "Reconnaissance -> accès  (test cœur €)"  # accents + euro sign
        self.assertEqual(report_to_bytes(report)[:4], b"%PDF")


if __name__ == "__main__":
    unittest.main()
