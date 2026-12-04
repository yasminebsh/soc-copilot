"""SOC Copilot V6 - incident-centric Streamlit dashboard.

Run from the pfa-soc-v6 directory:
    streamlit run dashboard/app.py
    streamlit run dashboard/app.py -- --db data/replay.db
The database path comes from the sidebar (default: $SOC_V6_DB or data/soc_v6.db).
"""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from behavior import BehaviorModel  # noqa: E402
from correlation import CorrelationEngine  # noqa: E402
from grouping import run_grouping  # noqa: E402
from incident_analysis import OllamaClient, analyze_incident, current_report, select_incidents  # noqa: E402
from incident_store import Store  # noqa: E402
from ingest import parse_time  # noqa: E402
from report_builder import render_text  # noqa: E402

st.set_page_config(page_title="SOC Copilot V6", page_icon="🛡️", layout="wide")

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
SEV_COLOR = {"Critical": "#b42318", "High": "#dc6803", "Medium": "#b98900", "Low": "#1f6fb2"}
SEV_DOT = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵"}
STATUS_LABEL = {"open": "🆕 Open", "investigating": "🔎 Investigating", "dormant": "💤 Dormant", "closed": "✅ Closed"}
STAGES = [(1, "Reconnaissance", "🔭"), (2, "Access attempt", "🔑"), (3, "Access gained", "🚪"), (4, "Post-access", "⚠️")]
PROV = {  # provenance -> (label, colour)
    "observed": ("Observed", "#2f6f4f"), "computed": ("Computed", "#4b5563"), "correlation": ("Correlation", "#5b3fa0"),
    "playbook": ("Playbook", "#0f766e"), "ai_hypothesis": ("AI", "#a64b00"),
    "wazuh_mitre_mapping": ("Wazuh mapping", "#1f5fbf"), "mitre_candidate": ("Candidate", "#6b7280"),
}

st.markdown("""
<style>
.block-container {padding-top: 1.2rem; padding-bottom: 2rem; max-width: 1500px;}
[data-testid="stMetric"] {background: #ffffff; border: 1px solid #e3e8ef; border-radius: 12px; padding: 12px 16px;}
.badge {display:inline-block; padding:2px 10px; border-radius:999px; color:#fff; font-weight:600; font-size:0.85rem;}
.chip {display:inline-block; padding:1px 8px; border-radius:6px; font-size:0.75rem; font-weight:600;
       border:1px solid currentColor; margin-right:6px;}
.card {background:#ffffff; border:1px solid #e3e8ef; border-radius:12px; padding:14px 18px; margin-bottom:10px;}
.summary {background:#eef4ff; border-left:5px solid #1f5fbf; border-radius:8px; padding:14px 18px; font-size:1.02rem;}
.stage {border-radius:10px; padding:10px; text-align:center; font-size:0.9rem; border:1px solid #e3e8ef;}
.stage.on {background:#fff4e5; border-color:#dc6803; font-weight:600;}
.stage.off {background:#f3f4f6; color:#9aa3af;}
.muted {color:#6b7280; font-size:0.85rem;}
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------------------------------- helpers
def esc(value: Any) -> str:
    """Alert fields and LLM text are untrusted: escape before any HTML rendering."""
    return html.escape(str(value if value is not None else ""))


def badge(severity: str | None) -> str:
    color = SEV_COLOR.get(severity or "", "#6b7280")
    return f'<span class="badge" style="background:{color}">{severity or "?"}</span>'


def chip(provenance: str) -> str:
    label, color = PROV.get(provenance, (provenance, "#6b7280"))
    return f'<span class="chip" style="color:{color}">{label}</span>'


def fmt_time(value: str | None) -> str:
    parsed = parse_time(value)
    return parsed.strftime("%Y-%m-%d %H:%M:%S UTC") if parsed else "—"


def duration(first: str | None, last: str | None) -> str:
    a, b = parse_time(first), parse_time(last)
    if not a or not b:
        return "—"
    seconds = int((b - a).total_seconds())
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min {seconds % 60:02d} s"
    return f"{seconds // 3600} h {seconds % 3600 // 60:02d} min"


def refs(items: list[str] | None) -> str:
    return " ".join(f"`{r}`" for r in (items or []))


def open_store() -> Store:
    return Store(st.session_state["db_path"])


@st.cache_resource(show_spinner="Loading MITRE ATT&CK knowledge base…")
def load_rag(path: str):
    from mitre_rag import MitreRAG
    return MitreRAG(path)


def ai_state(store: Store, inc: dict[str, Any]) -> str:
    analysis = store.get_analysis(inc["incident_id"], inc["content_hash"])
    if analysis and analysis["status"] == "success":
        return "✅ Up to date"
    if analysis and analysis["status"] == "error":
        return "❌ Error"
    if store.get_analysis(inc["incident_id"]):
        return "♻️ Outdated"
    return "— Not analysed"


def incidents_frame(store: Store) -> pd.DataFrame:
    rows = []
    for inc in store.load_incidents():
        ents = inc.get("entities_json") or {}
        basis = inc.get("severity_basis_json") or {}
        stage = int(basis.get("max_stage") or 0)
        rows.append({
            "Severity": f"{SEV_DOT.get(inc['severity'], '')} {inc['severity']}",
            "sev": inc["severity"], "ID": inc["incident_id"], "Title": inc["title"],
            "Status": STATUS_LABEL.get(inc["status"], inc["status"]), "status": inc["status"],
            "Confidence": inc["confidence"], "Target": inc["primary_target"], "Source": inc["suspected_source"],
            "Stage reached": next((f"{icon} {name}" for s, name, icon in STAGES if s == stage), "—"),
            "Alerts": ents.get("alert_count"), "First seen": fmt_time(inc["first_seen"]),
            "Last seen": fmt_time(inc["last_seen"]), "last_raw": inc["last_seen"] or "",
            "AI analysis": ai_state(store, inc),
        })
    frame = pd.DataFrame(rows)
    if not frame.empty:
        frame["sev_rank"] = frame["sev"].map({s: i for i, s in enumerate(SEVERITY_ORDER)})
        frame = frame.sort_values(["sev_rank", "last_raw"], ascending=[True, False])
    return frame


def goto_incident(incident_id: str) -> None:
    st.session_state["selected_incident"] = incident_id
    st.switch_page(PAGES["investigation"])


# --------------------------------------------------------------------------- sidebar
def sidebar() -> None:
    with st.sidebar:
        st.markdown("## 🛡️ SOC Copilot V6")
        st.caption("Wazuh · correlation · MITRE ATT&CK · local LLM")
        default_db = os.getenv("SOC_V6_DB", str(ROOT / "data" / "soc_v6.db"))
        if "--db" in sys.argv[:-1]:  # streamlit run dashboard/app.py -- --db path/to.db
            default_db = sys.argv[sys.argv.index("--db") + 1]
        st.session_state.setdefault("db_path", default_db)
        with st.expander("⚙️ Settings", expanded=not Path(st.session_state["db_path"]).exists()):
            st.text_input("Database file", key="db_path")
            st.text_input("Ollama API URL", key="ollama_url",
                          value=os.getenv("OLLAMA_URL", "http://192.168.114.1:11434/api/chat"))
            st.text_input("Ollama model", key="ollama_model", value=os.getenv("MODEL", "qwen2.5:7b"))
            st.selectbox("AI report language", ["fr", "en"], key="ai_language")
        if not Path(st.session_state["db_path"]).exists():
            st.error("Database not found. Run `soc_agent_v6.py ingest` or `import-jsonl` first.")
            st.stop()
        if st.button("🔄 Update incidents", use_container_width=True,
                     help="Group new alerts and correlate them into incidents (no LLM, a few seconds)."):
            with open_store() as store, st.spinner("Grouping and correlating…"):
                model = BehaviorModel()
                grouped = run_grouping(store, model)
                correlated = CorrelationEngine(store, model).run()
            st.toast(f"{grouped['alerts_processed']} new alert(s) grouped · "
                     f"{correlated.get('incidents_created', 0)} incident(s) created · "
                     f"{correlated.get('groups_joined', 0)} group(s) joined", icon="✅")
        with open_store() as store:
            runs = store.recent_runs(1)
        if runs:
            st.caption(f"Last pipeline run: **{runs[0]['kind']}** · {runs[0]['status']} · {runs[0]['started_at']}")
        st.caption("New alerts are fetched from Wazuh with `soc_agent_v6.py ingest` (CLI).")


# --------------------------------------------------------------------------- pages
def page_overview() -> None:
    st.title("SOC Overview")
    with open_store() as store:
        summary = store.summary()
        frame = incidents_frame(store)
        pending_ai = len(select_incidents(store))
        alerts = pd.read_sql_query(
            "SELECT a.ts_utc, a.agent, a.behavior_class, ig.incident_id FROM alerts a "
            "LEFT JOIN incident_groups ig ON ig.group_id = a.group_id AND ig.role = 'member'", store.conn)
    counts = summary["counts"]
    active = frame[frame["status"].isin(["open", "investigating"])] if not frame.empty else frame

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Alerts ingested", f"{counts['alerts']:,}")
    c2.metric("Active incidents", len(active))
    c3.metric("Critical / High (active)", int(active["sev"].isin(["Critical", "High"]).sum()) if len(active) else 0)
    c4.metric("Event groups", f"{counts['event_groups']:,}")
    c5.metric("Awaiting AI analysis", pending_ai)

    left, right = st.columns([3, 2])
    with left:
        st.subheader("Incidents needing attention")
        if active.empty:
            st.success("No active incident. 🎉")
        for _, row in active.head(6).iterrows():
            with st.container(border=True):
                a, b = st.columns([5, 1])
                a.markdown(f"{badge(row['sev'])} &nbsp; **{esc(row['ID'])}** · {row['Status']}<br>"
                           f"**{esc(row['Title'])}**<br><span class='muted'>{row['Alerts']} alerts · last activity "
                           f"{row['Last seen']} · AI: {row['AI analysis']}</span>", unsafe_allow_html=True)
                if b.button("Investigate →", key=f"ov_{row['ID']}", use_container_width=True):
                    goto_incident(row["ID"])
    with right:
        st.subheader("Noise reduction")
        in_incidents = int(alerts["incident_id"].notna().sum())
        funnel = pd.DataFrame({"Step": ["Alerts", "Event groups", "Alerts in incidents", "Incidents"],
                               "Count": [counts["alerts"], counts["event_groups"], in_incidents, counts["incidents"]]})
        fig = px.funnel(funnel, x="Count", y="Step", color_discrete_sequence=["#1f5fbf"])
        fig.update_layout(height=260, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)
        st.caption(f"{counts['analyses']} AI analysis/analyses for {counts['incidents']} incident(s) — "
                   "instead of one LLM call per alert group.")

    st.subheader("Alert activity")
    if not alerts.empty:
        alerts["time"] = pd.to_datetime(alerts["ts_utc"], utc=True, errors="coerce")
        alerts["Category"] = alerts["incident_id"].map(lambda x: "Part of an incident" if isinstance(x, str)
                                                       else "Not in an incident")
        fig = px.histogram(alerts.dropna(subset=["time"]), x="time", color="Category", nbins=60,
                           color_discrete_map={"Part of an incident": "#dc6803", "Not in an incident": "#9aa3af"})
        fig.update_layout(height=280, margin=dict(l=10, r=10, t=10, b=10), bargap=0.05,
                          legend=dict(orientation="h", y=1.1), xaxis_title=None, yaxis_title="alerts")
        st.plotly_chart(fig, use_container_width=True)


def page_incident_center() -> None:
    st.title("Incident Center")
    with open_store() as store:
        frame = incidents_frame(store)
    if frame.empty:
        st.info("No incident yet. Use **Update incidents** in the sidebar after ingesting alerts.")
        return
    f1, f2, f3, f4 = st.columns([2, 2, 2, 3])
    sev = f1.multiselect("Severity", SEVERITY_ORDER, default=SEVERITY_ORDER)
    statuses = f2.multiselect("Status", list(STATUS_LABEL), default=["open", "investigating", "dormant"],
                              format_func=lambda s: STATUS_LABEL[s])
    targets = sorted(t for t in frame["Target"].dropna().unique())
    target = f3.multiselect("Affected host", targets, default=targets)
    query = f4.text_input("Search", placeholder="IP, host, title, incident ID…")
    view = frame[frame["sev"].isin(sev) & frame["status"].isin(statuses) & frame["Target"].isin(target)]
    if query:
        mask = view.astype(str).apply(lambda col: col.str.contains(query, case=False, na=False)).any(axis=1)
        view = view[mask]
    st.caption(f"{len(view)} of {len(frame)} incident(s). Select a row to open the investigation.")
    columns = ["Severity", "ID", "Title", "Status", "Confidence", "Stage reached", "Target", "Source", "Alerts",
               "Last seen", "AI analysis"]
    event = st.dataframe(view[columns], hide_index=True, use_container_width=True,
                         on_select="rerun", selection_mode="single-row", key="incident_table")
    selected = event.selection.rows if event and event.selection else []
    if selected:
        incident_id = view.iloc[selected[0]]["ID"]
        if st.button(f"Open investigation for {incident_id} →", type="primary"):
            goto_incident(incident_id)


def _run_ai(store: Store, incident_id: str, force: bool) -> None:
    llm = OllamaClient(st.session_state["ollama_url"], st.session_state["ollama_model"], timeout=900)
    with st.spinner(f"{st.session_state['ollama_model']} is analysing {incident_id}… (usually 1–3 min)"):
        result = analyze_incident(store, incident_id, llm, load_rag(str(ROOT / "mitre_techniques.jsonl")),
                                  force=force, language=st.session_state.get("ai_language", "fr"))
    if result["status"] == "error":
        st.error(f"AI analysis failed: {result['error']}")
    elif result["status"] == "cached":
        st.info("The AI analysis is already up to date for this incident version.")
    else:
        st.toast(f"AI analysis done in {result['duration_ms'] / 1000:.0f} s — validation {result['validation']}",
                 icon="🤖")
        st.rerun()


def page_investigation() -> None:
    with open_store() as store:
        incidents = store.load_incidents()
        if not incidents:
            st.title("Incident Investigation")
            st.info("No incident yet.")
            return
        ids = [i["incident_id"] for i in incidents]
        default = st.session_state.get("selected_incident")
        incident_id = st.selectbox("Incident", ids, index=ids.index(default) if default in ids else len(ids) - 1,
                                   format_func=lambda i: next(f"{SEV_DOT.get(x['severity'], '')} {i} — {x['title']}"
                                                              for x in incidents if x["incident_id"] == i))
        st.session_state["selected_incident"] = incident_id
        inc = store.get_incident(incident_id)
        report = current_report(store, incident_id, load_rag(str(ROOT / "mitre_techniques.jsonl")))
        members = store.incident_members(incident_id)
        actions_log = store.analyst_actions(incident_id)
        analysis = store.get_analysis(incident_id, inc["content_hash"])

        o = report["overview"]
        st.markdown(f"## {esc(o['title'])}", unsafe_allow_html=False)
        st.markdown(f"{badge(o['severity'])} &nbsp; **{esc(o['incident_id'])}** · {STATUS_LABEL.get(o['status'])} · "
                    f"confidence **{esc(o['confidence'])}** · version {o['version']}"
                    + (f" · <span class='muted'>deterministic title: {esc(o['deterministic_title'])}</span>"
                       if o["title"] != o["deterministic_title"] else ""), unsafe_allow_html=True)

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Affected host", o["affected_host"] or "—")
        m2.metric("Suspected source", o["suspected_source"] or "—")
        m3.metric("Alerts", o["alert_count"])
        m4.metric("Duration", duration(o["first_seen"], o["last_seen"]))
        m5.metric("Last activity", fmt_time(o["last_seen"])[11:19] or "—", fmt_time(o["last_seen"])[:10],
                  delta_color="off")

        reached = {s["stage"]: s for s in inc.get("stages_json") or []}
        cols = st.columns(4)
        for col, (stage, name, icon) in zip(cols, STAGES):
            info = reached.get(stage)
            detail = ", ".join(c.replace("_", " ") for c in info["classes"]) if info else "not observed"
            col.markdown(f"<div class='stage {'on' if info else 'off'}'>{icon} <b>{name}</b><br>"
                         f"<span class='muted'>{detail}</span></div>", unsafe_allow_html=True)

        st.markdown("#### Executive summary")
        summary = report["executive_summary"]
        st.markdown(f"<div class='summary'>{chip(summary['provenance'])}{esc(summary['text'])}</div>",
                    unsafe_allow_html=True)
        ai = report.get("ai") or {}
        a1, a2 = st.columns([4, 1])
        if ai.get("status") == "success":
            a1.caption(f"🤖 AI analysis by **{ai.get('model')}** in {(ai.get('duration_ms') or 0) / 1000:.0f} s · "
                       f"validation **{ai.get('validation_status')}** · AI text is a hypothesis; facts and "
                       "evidence are computed from Wazuh alerts.")
        else:
            a1.caption({"outdated": "♻️ The incident changed since the last AI analysis — showing the "
                                    "deterministic report.",
                        "error": f"❌ Last AI analysis failed: {ai.get('error')}",
                        }.get(ai.get("status"), "No AI analysis yet — showing the deterministic report."))
        if a2.button("🤖 Re-run AI" if analysis and analysis["status"] == "success" else "🤖 Run AI analysis",
                     use_container_width=True):
            _run_ai(store, incident_id, force=bool(analysis))

        tabs = st.tabs(["🕒 Timeline", "🧠 Analysis", "📎 Evidence", "✅ Actions", "🔗 Entities & links",
                        "🧑‍💻 Analyst decision", "🛠️ Technical"])
        with tabs[0]:
            _timeline_tab(report)
        with tabs[1]:
            _analysis_tab(report)
        with tabs[2]:
            _evidence_tab(store, report)
        with tabs[3]:
            st.caption("Diagnostic, reversible steps first. Tick them as you go (not saved).")
            for i, action in enumerate(report["recommended_actions"]):
                st.checkbox(f"{action['action']}", key=f"act_{incident_id}_{i}",
                            help=f"Source: {PROV.get(action['provenance'], (action['provenance'],))[0]}"
                                 + (f" · events {', '.join(action['events'])}" if action.get("events") else ""))
                st.markdown(f"<div style='margin:-12px 0 6px 32px'>{chip(action['provenance'])}"
                            f"<span class='muted'>{refs(action.get('events'))}</span></div>", unsafe_allow_html=True)
        with tabs[4]:
            _entities_tab(inc, report, members)
        with tabs[5]:
            _decision_tab(store, inc, report, actions_log)
        with tabs[6]:
            if analysis and analysis.get("validation"):
                v = analysis["validation"]
                st.markdown(f"**AI validation:** {v['status']} · kept {v['kept_items']} item(s) · "
                            f"rejected {len(v['rejected'])} · warnings {len(v['warnings'])}")
                if v["rejected"]:
                    st.dataframe(pd.DataFrame(v["rejected"]), hide_index=True, use_container_width=True)
                for w in v["warnings"]:
                    st.warning(w)
                with st.expander("Raw model output (before validation)"):
                    st.json(analysis["output"]["raw"], expanded=False)
            with st.expander("Full report JSON"):
                st.json(report, expanded=False)
            with st.expander("Incident record"):
                st.json(inc, expanded=False)


def _timeline_tab(report: dict[str, Any]) -> None:
    rows = []
    for t in report["timeline"]:
        start = parse_time(t["time"])
        end = parse_time(t["last"]) or start
        if start and end and (end - start).total_seconds() < 20:
            end = start + dt.timedelta(seconds=20)  # keep instant events visible
        rows.append({"ref": t["ref"], "Start": start, "End": end, "Event": f"{t['ref']} · {t['event']}",
                     "Stage": next((n for s, n, _ in STAGES if s == t["stage"]), "Operational / context"),
                     "Alerts": t["count"], "Source": t["source"], "Target": t["target"]})
    frame = pd.DataFrame(rows)
    if not frame.empty and frame["Start"].notna().all():
        colors = {"Reconnaissance": "#1f6fb2", "Access attempt": "#b98900", "Access gained": "#dc6803",
                  "Post-access": "#b42318", "Operational / context": "#9aa3af"}
        fig = px.timeline(frame, x_start="Start", x_end="End", y="Event", color="Stage", color_discrete_map=colors,
                          hover_data={"Alerts": True, "Source": True, "Target": True, "Start": "|%H:%M:%S",
                                      "End": False, "Event": False})
        fig.update_yaxes(autorange="reversed", title=None)
        fig.update_layout(height=max(220, 48 * len(frame) + 80), margin=dict(l=10, r=10, t=10, b=10),
                          legend=dict(orientation="h", y=1.12), xaxis_title=None)
        st.plotly_chart(fig, use_container_width=True)
    table = pd.DataFrame([{
        "Ref": t["ref"], "Time (UTC)": fmt_time(t["time"])[11:19], "Alerts": t["count"], "Event": t["event"],
        "Behaviour": t["behavior"].replace("_", " "), "Source": t["source"], "Target": t["target"],
        "How it relates": t["relation"],
    } for t in report["timeline"]])
    st.dataframe(table, hide_index=True, use_container_width=True,
                 column_config={"How it relates": st.column_config.TextColumn(width="large")})


def _analysis_tab(report: dict[str, Any]) -> None:
    a = report["analysis"]
    left, right = st.columns(2)
    with left:
        st.markdown("##### ✔️ Confirmed facts")
        for f in a["confirmed_facts"]:
            st.markdown(f"{chip(f['provenance'])}{esc(f['text'])} {refs(f.get('events'))}", unsafe_allow_html=True)
        st.markdown("##### 🔗 Why these events are one incident")
        for c in a["correlation_reasoning"]:
            score = c.get("score")
            st.markdown(f"{chip('correlation')}**{c['events'][0]}** "
                        + (f"score **{score:.0f}**/100 — " if score is not None else "seed — ")
                        + esc(c["text"].split(": ", 1)[-1]), unsafe_allow_html=True)
    with right:
        st.markdown("##### 🧭 Attack stages (AI interpretation)")
        if not a["attack_stages"]:
            st.caption("No AI interpretation for this version.")
        for s in a["attack_stages"]:
            st.markdown(f"{chip('ai_hypothesis')}**{esc(s.get('stage'))}** — {esc(s['explanation'])} "
                        f"{refs(s['events'])}", unsafe_allow_html=True)
        st.markdown("##### 💡 Hypotheses (to be verified)")
        if not a["hypotheses"]:
            st.caption("No AI hypothesis for this version.")
        for h in a["hypotheses"]:
            st.markdown(f"{chip('ai_hypothesis')}{esc(h['text'])} {refs(h['events'])}", unsafe_allow_html=True)
        if a.get("benign_explanation"):
            st.info(f"**Possible legitimate explanation (AI):** {a['benign_explanation']}")
    st.markdown("##### 🗺️ MITRE ATT&CK — all unconfirmed")
    if a["mitre"]:
        st.dataframe(pd.DataFrame([{
            "Technique": m["id"], "Name": m.get("name", ""),
            "Source": PROV[m["provenance"]][0],
            "AI view": ("—" if m["provenance"] == "wazuh_mitre_mapping"
                        else ("supported" if m.get("ai_supported") else "not supported")),
            "Events": ", ".join(m.get("events") or []), "Rationale": m.get("ai_rationale") or "",
        } for m in a["mitre"]]), hide_index=True, use_container_width=True)
        st.caption("Wazuh mapping = attached by the Wazuh rule. Candidate = keyword retrieval (BM25). "
                   "Neither is a confirmed detection.")
    else:
        st.caption("No MITRE mapping or candidate.")


def _evidence_tab(store: Store, report: dict[str, Any]) -> None:
    evidence = report["evidence"]
    if not evidence:
        st.info("No evidence item.")
        return
    st.caption("Every value below was read by code from the original Wazuh alert — never typed by the AI.")
    frame = pd.DataFrame([{"Event": e["event"], "Rule": e["rule_id"], "Field": e["field"], "Value": e["value"],
                           "Supports": ", ".join(e["supports"]), "Alert ID": e["alert_id"]} for e in evidence])
    st.dataframe(frame, hide_index=True, use_container_width=True,
                 column_config={"Value": st.column_config.TextColumn(width="large")})
    alert_ids = sorted(frame["Alert ID"].unique())
    chosen = st.selectbox("Show an original Wazuh alert", alert_ids)
    if chosen:
        with st.expander(f"Original alert {chosen}", expanded=False):
            st.json(store.get_alert(chosen), expanded=True)


def _entities_tab(inc: dict[str, Any], report: dict[str, Any], members: list[dict[str, Any]]) -> None:
    ents = inc.get("entities_json") or {}
    c1, c2, c3 = st.columns(3)
    def block(col: Any, title: str, values: list[str] | None, sep: str = ", ") -> None:
        col.markdown(f"**{title}**<br>" + (sep.join(esc(v) for v in values or []) or "—"), unsafe_allow_html=True)

    block(c1, "Targets", ents.get("targets"), "<br>")
    block(c1, "Sources", ents.get("src_ip"), "<br>")
    block(c2, "Accounts targeted", ents.get("attempted_users"))
    block(c2, "Accounts with access gained", ents.get("compromised_users"))
    block(c3, "Tool fingerprints", ents.get("tools"))
    block(c3, "Wazuh MITRE tactics", ents.get("wazuh_mitre_tactics"))
    context = [m for m in members if m["role"] == "context"]
    if context:
        st.markdown("##### Context events (not attack evidence)")
        for m in context:
            g = m["group"]
            st.markdown(f"- {fmt_time(g['first_seen'])} · {g['description']} (x{g['alert_count']}) — "
                        f"{m['reasons'][0]['text'] if m['reasons'] else ''}")
    st.markdown("##### Related incidents (never merged automatically)")
    links = report.get("related_incidents") or []
    if not links:
        st.caption("None.")
    for link in links:
        other = link["related_incident_id"] if link["incident_id"] == inc["incident_id"] else link["incident_id"]
        label = {"possible_link": "Possible link", "same_source": "Same source, separate attack"}.get(
            link["link_type"], link["link_type"])
        a, b = st.columns([5, 1])
        a.markdown(f"**{label}** → {other}" + (f" (score {link['score']:.0f})" if link.get("score") else ""))
        if b.button("Open", key=f"link_{other}"):
            goto_incident(other)


def _decision_tab(store: Store, inc: dict[str, Any], report: dict[str, Any], actions_log: list[dict]) -> None:
    decision = report["analyst_decision"]
    if decision["review_required"]:
        st.warning("**Human review required:** " + "; ".join(decision["review_reasons"]))
    else:
        st.success("No automatic review trigger. Classify the incident when you are done.")
    if decision.get("ai_severity_suggestion"):
        st.caption(f"AI severity suggestion (advisory): {decision['ai_severity_suggestion']} · "
                   f"deterministic severity: {inc['severity']}")
    with st.form(f"decision_{inc['incident_id']}"):
        c1, c2, c3 = st.columns(3)
        statuses = list(Store.ANALYST_STATUSES)
        current = inc["status"] if inc["status"] in statuses else "open"
        status = c1.selectbox("Status", statuses, index=statuses.index(current),
                              format_func=lambda s: STATUS_LABEL[s])
        resolution = c2.selectbox("Resolution (required to close)", ["—"] + list(Store.RESOLUTIONS),
                                  format_func=lambda r: r.replace("_", " "))
        analyst = c3.text_input("Analyst", value=st.session_state.get("analyst_name", ""))
        note = st.text_area("Note", placeholder="What did you check? What did you conclude?")
        if st.form_submit_button("💾 Save decision", type="primary"):
            try:
                store.record_analyst_action(inc["incident_id"], analyst, status,
                                            None if resolution == "—" else resolution, note)
                st.session_state["analyst_name"] = analyst
                st.toast("Decision saved", icon="💾")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
    if actions_log:
        st.markdown("##### History")
        st.dataframe(pd.DataFrame(actions_log)[["ts", "analyst", "old_status", "new_status", "action", "note"]],
                     hide_index=True, use_container_width=True)


def page_alerts() -> None:
    st.title("Alert Explorer")
    with open_store() as store:
        frame = pd.read_sql_query(
            """SELECT a.alert_id, a.ts_utc, a.agent, a.rule_id, a.rule_level, a.description, a.behavior_class,
                      json_extract(a.entities_json, '$.src_ip[0]') AS src_ip, ig.incident_id
               FROM alerts a LEFT JOIN incident_groups ig ON ig.group_id = a.group_id
               ORDER BY a.ts_utc DESC""", store.conn)
        if frame.empty:
            st.info("No alert stored yet.")
            return
        f1, f2, f3, f4 = st.columns([2, 2, 1, 3])
        agents = sorted(frame["agent"].dropna().unique())
        agent = f1.multiselect("Agent", agents, default=agents)
        classes = sorted(frame["behavior_class"].fillna("ungrouped").unique())
        cls = f2.multiselect("Behaviour", classes, default=classes)
        min_level = f3.number_input("Min level", 0, 15, 0)
        query = f4.text_input("Search", placeholder="rule, IP, description…")
        only = st.toggle("Only alerts that belong to an incident")
        view = frame[frame["agent"].isin(agent) & frame["behavior_class"].fillna("ungrouped").isin(cls)
                     & (frame["rule_level"] >= min_level)]
        if only:
            view = view[view["incident_id"].notna()]
        if query:
            view = view[view.astype(str).apply(lambda c: c.str.contains(query, case=False, na=False)).any(axis=1)]
        st.caption(f"{len(view)} of {len(frame)} alert(s)")
        shown = view.rename(columns={"ts_utc": "Time (UTC)", "agent": "Agent", "rule_id": "Rule",
                                     "rule_level": "Level", "description": "Description",
                                     "behavior_class": "Behaviour", "src_ip": "Source IP",
                                     "incident_id": "Incident"})
        event = st.dataframe(shown.drop(columns=["alert_id"]), hide_index=True, use_container_width=True,
                             on_select="rerun", selection_mode="single-row", key="alert_table")
        rows = event.selection.rows if event and event.selection else []
        if rows:
            alert_id = view.iloc[rows[0]]["alert_id"]
            st.markdown(f"**Alert {alert_id}**")
            st.json(store.get_alert(alert_id), expanded=True)


def page_mitre() -> None:
    st.title("MITRE ATT&CK")
    st.warning("Nothing on this page is a confirmed detection. Wazuh mappings come from the rules; candidates come "
               "from keyword retrieval and are only kept by the AI when cited events support them.")
    rows = []
    with open_store() as store:
        rag = load_rag(str(ROOT / "mitre_techniques.jsonl"))
        for inc in store.load_incidents():
            report = current_report(store, inc["incident_id"], rag)
            for m in report["analysis"]["mitre"]:
                rows.append({"Incident": inc["incident_id"], "Severity": inc["severity"], "Technique": m["id"],
                             "Name": m.get("name", ""), "Tactics": ", ".join(m.get("tactics") or []),
                             "Source": PROV[m["provenance"]][0],
                             "AI view": "—" if m["provenance"] == "wazuh_mitre_mapping"
                             else ("supported" if m.get("ai_supported") else "not supported")})
    if not rows:
        st.info("No MITRE information yet.")
        return
    frame = pd.DataFrame(rows)
    c1, c2 = st.columns([2, 3])
    with c1:
        counts = frame.groupby(["Source", "AI view"]).size().reset_index(name="Count")
        fig = px.bar(counts, x="Source", y="Count", color="AI view", barmode="stack",
                     color_discrete_map={"—": "#1f5fbf", "supported": "#dc6803", "not supported": "#c4c9d2"})
        fig.update_layout(height=300, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)
    with c2:
        st.dataframe(frame, hide_index=True, use_container_width=True)


def page_validation() -> None:
    st.title("Evidence & Validation")
    with open_store() as store:
        analyses = pd.read_sql_query(
            "SELECT incident_id, model, status, duration_ms, prompt_tokens, eval_tokens, created_at, validation_json, "
            "error FROM analyses ORDER BY analysis_id DESC", store.conn)
        decisions = pd.read_sql_query(
            "SELECT group_id, incident_id, decision, score, breakdown_json, reasons_json, decided_at "
            "FROM correlation_decisions ORDER BY decision_id DESC", store.conn)
    st.subheader("AI output validation")
    if analyses.empty:
        st.caption("No AI analysis yet.")
    else:
        def summary(raw: str | None, key: str) -> Any:
            v = json.loads(raw) if raw else {}
            return len(v.get(key, [])) if key in ("rejected", "warnings") else v.get(key)
        analyses["Validation"] = analyses["validation_json"].map(lambda r: summary(r, "status"))
        analyses["Kept"] = analyses["validation_json"].map(lambda r: summary(r, "kept_items"))
        analyses["Rejected"] = analyses["validation_json"].map(lambda r: summary(r, "rejected"))
        analyses["Warnings"] = analyses["validation_json"].map(lambda r: summary(r, "warnings"))
        analyses["LLM time (s)"] = (analyses["duration_ms"].fillna(0) / 1000).round(1)
        st.dataframe(analyses[["incident_id", "model", "status", "Validation", "Kept", "Rejected", "Warnings",
                               "LLM time (s)", "prompt_tokens", "eval_tokens", "created_at", "error"]],
                     hide_index=True, use_container_width=True)
    st.subheader("Correlation decisions")
    st.caption("Every evaluation of a group against an incident is kept — including rejected merges.")
    if decisions.empty:
        st.caption("No decision yet.")
        return
    labels = {"joined": "Joined", "created": "Created incident", "possible_link": "Possible link (not merged)",
              "rejected_gate": "Rejected by a gate", "rejected_score": "Score too low", "no_incident": "No incident",
              "context": "Context", "member_updated": "Member updated"}
    counts = decisions["decision"].map(labels).value_counts().reset_index()
    counts.columns = ["Decision", "Count"]
    c1, c2 = st.columns([2, 3])
    c1.plotly_chart(px.bar(counts, x="Count", y="Decision", orientation="h",
                           color_discrete_sequence=["#5b3fa0"]).update_layout(height=300,
                                                                              margin=dict(l=10, r=10, t=10, b=10)),
                    use_container_width=True)
    with c2:
        kinds = st.multiselect("Decision type", list(labels), default=["joined", "possible_link", "rejected_gate"],
                               format_func=labels.get)
        view = decisions[decisions["decision"].isin(kinds)].copy()
        view["Why"] = view["reasons_json"].map(
            lambda r: " · ".join(x["text"] for x in json.loads(r or "[]"))[:300])
        st.dataframe(view[["decided_at", "group_id", "incident_id", "decision", "score", "Why"]],
                     hide_index=True, use_container_width=True,
                     column_config={"Why": st.column_config.TextColumn(width="large")})


def page_history() -> None:
    st.title("History & Reports")
    with open_store() as store:
        incidents = store.load_incidents()
        actions = store.analyst_actions()
        runs = store.recent_runs(30)
        st.subheader("Export an incident report")
        if incidents:
            ids = [i["incident_id"] for i in incidents]
            chosen = st.selectbox("Incident", ids, index=len(ids) - 1)
            report = current_report(store, chosen, load_rag(str(ROOT / "mitre_techniques.jsonl")))
            c1, c2 = st.columns(2)
            c1.download_button("⬇️ Report (text)", render_text(report), file_name=f"{chosen}.txt",
                               use_container_width=True)
            c2.download_button("⬇️ Report (JSON)", json.dumps(report, ensure_ascii=False, indent=2),
                               file_name=f"{chosen}.json", use_container_width=True)
            with st.expander("Preview"):
                st.code(render_text(report), language=None)
    st.subheader("Closed and dormant incidents")
    past = [i for i in incidents if i["status"] in ("closed", "dormant")]
    if past:
        st.dataframe(pd.DataFrame([{"ID": i["incident_id"], "Severity": i["severity"],
                                    "Status": STATUS_LABEL[i["status"]], "Resolution": i.get("resolution") or "—",
                                    "Title": i["title"], "Last seen": fmt_time(i["last_seen"])} for i in past]),
                     hide_index=True, use_container_width=True)
    else:
        st.caption("None.")
    st.subheader("Analyst actions")
    if actions:
        st.dataframe(pd.DataFrame(actions)[["ts", "incident_id", "analyst", "old_status", "new_status", "note"]],
                     hide_index=True, use_container_width=True)
    else:
        st.caption("None yet.")
    with st.expander("Pipeline runs (technical)"):
        st.dataframe(pd.DataFrame([{"Run": r["run_id"], "Kind": r["kind"], "Status": r["status"],
                                    "Started": r["started_at"], "Finished": r.get("finished_at"),
                                    "Stats": json.dumps({k: v for k, v in (r.get("stats") or {}).items()
                                                         if k != "results"})[:300],
                                    "Error": r.get("error")} for r in runs]),
                     hide_index=True, use_container_width=True)


# --------------------------------------------------------------------------- navigation
PAGES = {
    "overview": st.Page(page_overview, title="SOC Overview", icon="📊", default=True),
    "center": st.Page(page_incident_center, title="Incident Center", icon="🚨", url_path="incidents"),
    "investigation": st.Page(page_investigation, title="Incident Investigation", icon="🔎", url_path="investigate"),
    "alerts": st.Page(page_alerts, title="Alert Explorer", icon="📜", url_path="alerts"),
    "mitre": st.Page(page_mitre, title="MITRE ATT&CK", icon="🗺️", url_path="mitre"),
    "validation": st.Page(page_validation, title="Evidence & Validation", icon="🧪", url_path="validation"),
    "history": st.Page(page_history, title="History & Reports", icon="🗂️", url_path="history"),
}

navigation = st.navigation({"Investigate": [PAGES["overview"], PAGES["center"], PAGES["investigation"]],
                            "Explore": [PAGES["alerts"], PAGES["mitre"], PAGES["validation"], PAGES["history"]]})
sidebar()
navigation.run()
