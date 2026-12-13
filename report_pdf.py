#!/usr/bin/env python3
"""SOC Copilot V6 - render an analyst report (from report_builder.build_report) to PDF.

Uses fpdf2 (pure Python, no system libraries). The report dict is the same structure the
dashboard and `soc_agent_v6.py report` produce, so the PDF carries the same provenance
labels: every line is tagged OBSERVED / COMPUTED / CORRELATION / PLAYBOOK / AI /
WAZUH-MAP / CANDIDATE, and evidence values are the ones resolved from the Wazuh alerts.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

SEV_RGB = {"Critical": (197, 48, 56), "High": (200, 90, 20), "Medium": (166, 120, 10), "Low": (40, 95, 170)}
PROV_LABEL = {"observed": "OBSERVED", "computed": "COMPUTED", "correlation": "CORRELATION",
              "playbook": "PLAYBOOK", "ai_hypothesis": "AI", "wazuh_mitre_mapping": "WAZUH-MAP",
              "mitre_candidate": "CANDIDATE"}
INK = (28, 35, 45)
MUTED = (110, 120, 133)
RULE = (210, 216, 224)
BAND = (238, 242, 248)


def _s(value: Any) -> str:
    """fpdf2 core fonts are latin-1; replace anything outside it (keeps French accents)."""
    return str("" if value is None else value).encode("latin-1", "replace").decode("latin-1")


def _tag(items: list[str] | None) -> str:
    return f"  [{', '.join(items)}]" if items else ""


class _Report:
    def __init__(self, report: dict[str, Any]):
        from fpdf import FPDF
        self.r = report
        self.pdf = FPDF(orientation="P", unit="mm", format="A4")
        self.pdf.set_auto_page_break(True, margin=14)
        self.pdf.set_margins(14, 14, 14)
        self.pdf.add_page()
        self.width = self.pdf.epw  # effective page width

    # ---- primitives
    def section(self, title: str) -> None:
        self.pdf.ln(2)
        self.pdf.set_fill_color(*BAND)
        self.pdf.set_text_color(*INK)
        self.pdf.set_font("helvetica", "B", 10)
        self.pdf.cell(0, 7, _s(title), new_x="LMARGIN", new_y="NEXT", fill=True)
        self.pdf.ln(1)

    def para(self, text: str, size: int = 9, color=INK, style: str = "") -> None:
        self.pdf.set_text_color(*color)
        self.pdf.set_font("helvetica", style, size)
        self.pdf.multi_cell(0, 4.6, _s(text), new_x="LMARGIN", new_y="NEXT")

    def bullet(self, tag: str, text: str, refs: list[str] | None) -> None:
        self.pdf.set_x(14)
        self.pdf.set_font("helvetica", "B", 7.5)
        self.pdf.set_text_color(*MUTED)
        label = PROV_LABEL.get(tag, tag.upper())
        self.pdf.cell(22, 4.4, _s(label))
        self.pdf.set_font("helvetica", "", 9)
        self.pdf.set_text_color(*INK)
        self.pdf.multi_cell(self.width - 22, 4.4, _s(text + _tag(refs)), new_x="LMARGIN", new_y="NEXT")

    def table(self, headings: list[str], rows: list[list[str]], widths: list[float]) -> None:
        if not rows:
            return
        scale = self.width / sum(widths)
        col = [w * scale for w in widths]
        self.pdf.set_font("helvetica", "B", 7.5)
        self.pdf.set_text_color(*INK)
        self.pdf.set_fill_color(*BAND)
        for h, w in zip(headings, col):
            self.pdf.cell(w, 5, _s(h), border=0, fill=True)
        self.pdf.ln(5)
        self.pdf.set_font("helvetica", "", 7.5)
        self.pdf.set_draw_color(*RULE)
        for row in rows:
            heights = []
            for text, w in zip(row, col):
                lines = self.pdf.multi_cell(w, 4, _s(text), dry_run=True, output="LINES")
                heights.append(max(1, len(lines)))
            h = max(heights) * 4
            if self.pdf.get_y() + h > self.pdf.page_break_trigger:
                self.pdf.add_page()
            x0, y0 = self.pdf.get_x(), self.pdf.get_y()
            for text, w in zip(row, col):
                x, y = self.pdf.get_x(), self.pdf.get_y()
                self.pdf.multi_cell(w, 4, _s(text), border=0, new_x="RIGHT", new_y="TOP", max_line_height=4)
                self.pdf.set_xy(x + w, y)
            self.pdf.set_xy(x0, y0 + h)
            self.pdf.line(x0, y0 + h, x0 + self.width, y0 + h)

    # ---- build
    def build(self) -> "_Report":
        o = self.r["overview"]
        self.pdf.set_text_color(*MUTED)
        self.pdf.set_font("helvetica", "B", 8)
        self.pdf.cell(0, 4, _s(f"SOC INCIDENT REPORT  -  {o['incident_id']}"), new_x="LMARGIN", new_y="NEXT")
        self.pdf.set_text_color(*INK)
        self.pdf.set_font("helvetica", "B", 14)
        self.pdf.multi_cell(0, 6, _s(o["title"]), new_x="LMARGIN", new_y="NEXT")

        # severity pill + line
        sev = o["severity"]
        self.pdf.set_fill_color(*SEV_RGB.get(sev, MUTED))
        self.pdf.set_text_color(255, 255, 255)
        self.pdf.set_font("helvetica", "B", 8)
        self.pdf.cell(self.pdf.get_string_width(_s(sev)) + 6, 5.5, _s(sev.upper()), fill=True)
        self.pdf.set_text_color(*MUTED)
        self.pdf.set_font("helvetica", "", 8)
        self.pdf.cell(0, 5.5, _s(f"   Confidence {o['confidence']}  |  Status {o['status']}  |  v{o['version']}"),
                      new_x="LMARGIN", new_y="NEXT")
        self.pdf.ln(2)

        meta = [("Affected host", o["affected_host"]), ("Suspected source", o["suspected_source"]),
                ("First seen", o["first_seen"]), ("Last seen", o["last_seen"]), ("Alerts", o["alert_count"])]
        self.table(["Field", "Value"], [[k, _s(v)] for k, v in meta], [30, 70])

        self.section("1. Executive summary")
        self.para(f"[{PROV_LABEL.get(self.r['executive_summary']['provenance'], 'AI')}]  "
                  + self.r["executive_summary"]["text"])
        ai = self.r.get("ai") or {}
        if ai.get("status") == "success":
            self.para(f"AI analysis: {ai.get('model')}, {(ai.get('duration_ms') or 0) / 1000:.0f}s, validation "
                      f"{ai.get('validation_status')}. AI statements are hypotheses; facts and evidence are read "
                      "from the Wazuh alerts.", size=7.5, color=MUTED)

        self.section("2. Timeline")
        self.table(["Ref", "Time (UTC)", "n", "Event", "Source", "Target", "Stage"],
                   [[t["ref"], _s(t["time"])[:19], str(t["count"]), t["event"], t["source"], t["target"],
                     _stage(t["stage"], t["role"])] for t in self.r["timeline"]],
                   [8, 24, 8, 52, 28, 28, 24])

        a = self.r["analysis"]
        self.section("3. Analysis")
        self.para("Confirmed facts", style="B", size=9)
        for f in a["confirmed_facts"]:
            self.bullet(f["provenance"], f["text"], f.get("events"))
        if a["correlation_reasoning"]:
            self.para("Correlation reasoning", style="B", size=9)
            for c in a["correlation_reasoning"]:
                self.bullet("correlation", c["text"].split(": ", 1)[-1], c.get("events"))
        if a["attack_stages"]:
            self.para("Attack stages (AI interpretation)", style="B", size=9)
            for s in a["attack_stages"]:
                self.bullet("ai_hypothesis", f"{s.get('stage')}: {s['explanation']}", s.get("events"))
        if a["hypotheses"]:
            self.para("Hypotheses", style="B", size=9)
            for h in a["hypotheses"]:
                self.bullet("ai_hypothesis", h["text"], h.get("events"))
        if a.get("benign_explanation"):
            self.para("Possible legitimate explanation: " + a["benign_explanation"], size=8, color=MUTED)
        if a["mitre"]:
            self.para("MITRE ATT&CK (all unconfirmed)", style="B", size=9)
            self.table(["Technique", "Name", "Source", "AI", "Events"],
                       [[m["id"], m.get("name", ""), PROV_LABEL.get(m["provenance"], ""),
                         ("-" if m["provenance"] == "wazuh_mitre_mapping"
                          else ("supported" if m.get("ai_supported") else "not supp.")),
                         ", ".join(m.get("events") or [])] for m in a["mitre"]], [20, 42, 22, 16, 30])

        self.section("4. Evidence (resolved from the Wazuh alerts)")
        self.table(["Event", "Rule", "Field", "Value"],
                   [[e["event"], str(e["rule_id"]), e["field"], e["value"]] for e in self.r["evidence"]],
                   [10, 14, 26, 70])

        self.section("5. Recommended actions")
        for x in self.r["recommended_actions"]:
            self.bullet(x["provenance"], x["action"], x.get("events"))

        self.section("6. Analyst decision")
        d = self.r["analyst_decision"]
        self.para(f"Review required: {'yes' if d['review_required'] else 'no'}"
                  + (f" ({'; '.join(d['review_reasons'])})" if d["review_reasons"] else ""))
        if d.get("ai_severity_suggestion"):
            self.para(f"AI severity suggestion (advisory): {d['ai_severity_suggestion']}", size=8, color=MUTED)
        for link in self.r.get("related_incidents") or []:
            self.para(f"Related: {link['link_type']} {link['incident_id']} <-> {link['related_incident_id']}",
                      size=8, color=MUTED)
        self.pdf.ln(3)
        self.para(f"Generated {self.r.get('generated_at', '')} by SOC Copilot V6.", size=7, color=MUTED)
        return self

    def to_file(self, path: str | Path) -> None:
        self.pdf.output(str(path))

    def to_bytes(self) -> bytes:
        return bytes(self.pdf.output())


def _stage(stage: Any, role: str) -> str:
    if role != "member":
        return "context"
    names = {0: "Operational", 1: "Reconnaissance", 2: "Access attempt", 3: "Access gained", 4: "Post-access"}
    return names.get(stage, str(stage))


def report_to_pdf(report: dict[str, Any], path: str | Path) -> None:
    _Report(report).build().to_file(path)


def report_to_bytes(report: dict[str, Any]) -> bytes:
    return _Report(report).build().to_bytes()
