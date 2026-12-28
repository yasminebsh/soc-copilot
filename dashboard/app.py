"""SOC Copilot V6 - analyst console (Streamlit).

Run from the pfa-soc-v6 directory (so .streamlit/config.toml is applied):
    streamlit run dashboard/app.py
    streamlit run dashboard/app.py -- --db data/replay.db
"""
from __future__ import annotations

import datetime as dt
import hmac
import html
import json
import os
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from behavior import BehaviorModel  # noqa: E402
from correlation import CorrelationEngine  # noqa: E402
from entities import load_asset_map, load_excluded_targets  # noqa: E402
from grouping import run_grouping  # noqa: E402
from incident_analysis import OllamaClient, analyze_incident, current_report, select_incidents  # noqa: E402
from incident_store import Store  # noqa: E402
from ingest import parse_time  # noqa: E402
from report_builder import render_text  # noqa: E402

st.set_page_config(page_title="SOC Copilot", page_icon=":material/shield:", layout="wide",
                   initial_sidebar_state="expanded")

# --------------------------------------------------------------------------- design tokens
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
SEV_COLOR = {"Critical": "#e5484d", "High": "#f76b15", "Medium": "#e2b203", "Low": "#3e8ef7"}
STATUS = {"open": ("Open", "#3e8ef7"), "investigating": ("Investigating", "#e2b203"),
          "dormant": ("Dormant", "#6b7785"), "closed": ("Closed", "#30a46c")}
STAGES = [(1, "Reconnaissance"), (2, "Initial access attempt"), (3, "Access gained"), (4, "Post-access")]
STAGE_COLOR = {1: "#3e8ef7", 2: "#e2b203", 3: "#f76b15", 4: "#e5484d"}
PROV = {  # provenance -> (label, colour)
    "observed": ("Observed", "#30a46c"), "computed": ("Computed", "#8592a3"), "correlation": ("Correlation", "#8e7cf0"),
    "playbook": ("Playbook", "#2fb8c4"), "ai_hypothesis": ("AI", "#f0a35e"),
    "wazuh_mitre_mapping": ("Wazuh mapping", "#6aa5ff"), "mitre_candidate": ("Candidate", "#8592a3"),
}
FONT = "Inter, Segoe UI, system-ui, sans-serif"
MONO = "JetBrains Mono, Consolas, monospace"

st.markdown(f"""
<style>
:root {{
  --bg:#0b1017; --panel:#111923; --panel2:#0e151e; --border:#1f2b3a; --text:#d6dee8;
  --muted:#8592a3; --faint:#5c6878; --accent:#3b82f6;
}}
.block-container {{padding-top:1.4rem; padding-bottom:2.5rem; max-width:1560px;}}
h1, h2, h3, h4 {{letter-spacing:-0.01em;}}
[data-testid="stHeader"] {{background:transparent;}}
[data-testid="stSidebarNav"] a span {{font-size:0.86rem;}}
[data-testid="stTabs"] button p {{font-size:0.86rem; font-weight:500;}}
[data-testid="stMetric"] {{display:none;}}
.mono {{font-family:{MONO}; font-size:0.82rem;}}
.muted {{color:var(--muted);}}
.faint {{color:var(--faint);}}

/* page header */
.ph {{display:flex; justify-content:space-between; align-items:flex-end; border-bottom:1px solid var(--border);
      padding-bottom:10px; margin-bottom:18px;}}
.ph .crumb {{font-size:0.72rem; letter-spacing:0.08em; text-transform:uppercase; color:var(--faint); margin-bottom:4px;}}
.ph .title {{font-size:1.35rem; font-weight:600; color:var(--text); line-height:1.25;}}
.ph .meta {{font-size:0.76rem; color:var(--muted); text-align:right; font-family:{MONO};}}

/* section label */
.sl {{font-size:0.7rem; font-weight:600; letter-spacing:0.09em; text-transform:uppercase; color:var(--muted);
      margin:4px 0 8px 0;}}

/* KPI tiles */
.kpis {{display:grid; grid-template-columns:repeat(6, minmax(0,1fr)); gap:10px; margin-bottom:18px;}}
.kpi {{background:var(--panel); border:1px solid var(--border); border-radius:4px; padding:12px 14px;
       border-left:3px solid var(--kc, var(--border));}}
.kpi .l {{font-size:0.68rem; font-weight:600; letter-spacing:0.08em; text-transform:uppercase; color:var(--muted);}}
.kpi .v {{font-size:1.65rem; font-weight:600; color:var(--text); font-variant-numeric:tabular-nums; margin-top:4px;}}
.kpi .s {{font-size:0.74rem; color:var(--faint); margin-top:2px;}}

/* pills and tags */
.pill {{display:inline-block; padding:2px 8px; border-radius:3px; font-size:0.7rem; font-weight:600;
        letter-spacing:0.05em; text-transform:uppercase; border:1px solid; vertical-align:middle;}}
.tag {{display:inline-block; padding:0 6px; border-radius:3px; font-size:0.66rem; font-weight:600;
       letter-spacing:0.05em; text-transform:uppercase; border:1px solid; margin-right:8px; font-family:{MONO};
       vertical-align:1px;}}
.ref {{font-family:{MONO}; font-size:0.74rem; color:var(--muted); background:#16202c; border:1px solid var(--border);
       border-radius:3px; padding:0 4px; margin-left:3px;}}

/* incident header meta grid */
.meta-grid {{display:grid; grid-template-columns:1.1fr 1.1fr 1.45fr 1.45fr 0.7fr 0.6fr; border:1px solid var(--border);
             border-radius:4px; background:var(--panel); margin:12px 0 14px 0;}}
.meta-grid div {{padding:10px 14px; border-right:1px solid var(--border);}}
.meta-grid div:last-child {{border-right:none;}}
.meta-grid .l {{font-size:0.66rem; font-weight:600; letter-spacing:0.08em; text-transform:uppercase; color:var(--muted);}}
.meta-grid .v {{font-family:{MONO}; font-size:0.78rem; color:var(--text); margin-top:3px; white-space:nowrap;
                overflow:hidden; text-overflow:ellipsis;}}

/* kill chain */
.chain {{display:grid; grid-template-columns:repeat(4, minmax(0,1fr)); gap:4px; margin-bottom:16px;}}
.chain div {{padding:8px 12px; border-top:3px solid var(--sc, #26323f); background:var(--panel);
             border-radius:0 0 3px 3px;}}
.chain .n {{font-family:{MONO}; font-size:0.68rem; color:var(--faint);}}
.chain .t {{font-size:0.82rem; font-weight:600; color:var(--text);}}
.chain .d {{font-size:0.74rem; color:var(--muted); margin-top:2px;}}
.chain .off .t {{color:var(--faint); font-weight:500;}}

/* summary + list rows */
.summary {{background:var(--panel); border:1px solid var(--border); border-left:3px solid var(--accent);
           border-radius:4px; padding:14px 16px; font-size:0.93rem; line-height:1.55; color:var(--text);}}
.row {{padding:7px 0; border-bottom:1px solid #18222e; font-size:0.88rem; line-height:1.5;}}
.row:last-child {{border-bottom:none;}}
.note {{font-size:0.78rem; color:var(--muted); margin-top:6px;}}
.callout {{border:1px solid var(--border); border-left:3px solid var(--cc, var(--accent)); background:var(--panel);
           border-radius:4px; padding:10px 14px; font-size:0.86rem; margin-bottom:12px;}}
.brand {{font-size:0.95rem; font-weight:700; letter-spacing:0.12em; color:var(--text);}}
.brand-sub {{font-size:0.72rem; color:var(--muted); letter-spacing:0.02em;}}
.env {{font-family:{MONO}; font-size:0.72rem; color:var(--muted); line-height:1.7;}}
.env b {{color:var(--text); font-weight:500;}}
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------------------------------- helpers
def esc(value: Any) -> str:
    """Alert fields and LLM text are untrusted: escape before any HTML rendering."""
    return html.escape(str(value if value is not None else ""))


def sev_pill(severity: str | None) -> str:
    color = SEV_COLOR.get(severity or "", "#6b7785")
    return (f'<span class="pill" style="color:{color};border-color:{color}55;background:{color}1f">'
            f'{esc(severity or "unknown")}</span>')


def status_pill(status: str | None) -> str:
    label, color = STATUS.get(status or "", (status or "unknown", "#6b7785"))
    return f'<span class="pill" style="color:{color};border-color:{color}55;background:transparent">{esc(label)}</span>'


def tag(provenance: str) -> str:
    label, color = PROV.get(provenance, (provenance, "#8592a3"))
    return f'<span class="tag" style="color:{color};border-color:{color}66">{esc(label)}</span>'


def ref_html(items: list[str] | None) -> str:
    return "".join(f'<span class="ref">{esc(r)}</span>' for r in (items or []))


def section(label: str) -> None:
    st.markdown(f'<div class="sl">{esc(label)}</div>', unsafe_allow_html=True)


def page_header(title: str, crumb: str, meta: str = "") -> None:
    st.markdown(f'<div class="ph"><div><div class="crumb">{esc(crumb)}</div><div class="title">{esc(title)}</div>'
                f'</div><div class="meta">{esc(meta)}</div></div>', unsafe_allow_html=True)


def kpi_row(items: list[tuple[str, Any, str, str | None]]) -> None:
    tiles = "".join(
        f'<div class="kpi" style="--kc:{color or "var(--border)"}"><div class="l">{esc(label)}</div>'
        f'<div class="v">{esc(value)}</div><div class="s">{esc(sub)}</div></div>'
        for label, value, sub, color in items)
    st.markdown(f'<div class="kpis">{tiles}</div>', unsafe_allow_html=True)


def fmt_time(value: str | None, short: bool = False) -> str:
    parsed = parse_time(value)
    if not parsed:
        return "-"
    return parsed.strftime("%m-%d %H:%M:%S") if short else parsed.strftime("%Y-%m-%d %H:%M:%S UTC")


def duration(first: str | None, last: str | None) -> str:
    a, b = parse_time(first), parse_time(last)
    if not a or not b:
        return "-"
    seconds = int((b - a).total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60:02d}s"
    return f"{seconds // 3600}h {seconds % 3600 // 60:02d}m"


def style_fig(fig: go.Figure, height: int = 260) -> go.Figure:
    fig.update_layout(
        template="plotly_dark", height=height, margin=dict(l=8, r=8, t=8, b=8),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family=FONT, size=12, color="#aab4c3"),
        legend=dict(orientation="h", y=1.08, x=0, title=None, font=dict(size=11)),
        hoverlabel=dict(font=dict(family=MONO, size=11)),
    )
    fig.update_xaxes(gridcolor="#18222e", zerolinecolor="#18222e", linecolor="#1f2b3a", title=None)
    fig.update_yaxes(gridcolor="#18222e", zerolinecolor="#18222e", linecolor="#1f2b3a", title=None)
    return fig


def color_severity(value: Any) -> str:
    color = SEV_COLOR.get(str(value))
    return f"color: {color}; font-weight: 600" if color else ""


def color_status(value: Any) -> str:
    for label, color in STATUS.values():
        if value == label:
            return f"color: {color}"
    return ""


def open_store() -> Store:
    return Store(st.session_state["db_path"])


@st.cache_resource(show_spinner="Loading MITRE ATT&CK knowledge base")
def load_rag(path: str):
    from mitre_rag import MitreRAG
    return MitreRAG(path)


def rag():
    return load_rag(str(ROOT / "mitre_techniques.jsonl"))


def ai_state(store: Store, inc: dict[str, Any]) -> str:
    analysis = store.get_analysis(inc["incident_id"], inc["content_hash"])
    if analysis and analysis["status"] == "success":
        return "Current"
    if analysis and analysis["status"] == "error":
        return "Failed"
    if store.get_analysis(inc["incident_id"]):
        return "Outdated"
    return "Not run"


def stage_name(stage: int) -> str:
    return next((name for s, name in STAGES if s == stage), "-")


def incidents_frame(store: Store) -> pd.DataFrame:
    rows = []
    for inc in store.load_incidents():
        ents = inc.get("entities_json") or {}
        basis = inc.get("severity_basis_json") or {}
        rows.append({
            "Severity": inc["severity"], "ID": inc["incident_id"], "Title": inc["title"],
            "Status": STATUS.get(inc["status"], (inc["status"],))[0], "status": inc["status"],
            "Confidence": inc["confidence"], "Stage": stage_name(int(basis.get("max_stage") or 0)),
            "Host": inc["primary_target"], "Source": inc["suspected_source"], "Alerts": ents.get("alert_count"),
            "First seen": fmt_time(inc["first_seen"], short=True), "Last activity": fmt_time(inc["last_seen"], short=True),
            "last_raw": inc["last_seen"] or "", "AI": ai_state(store, inc),
        })
    frame = pd.DataFrame(rows)
    if not frame.empty:
        frame["sev_rank"] = frame["Severity"].map({s: i for i, s in enumerate(SEVERITY_ORDER)})
        frame = frame.sort_values(["sev_rank", "last_raw"], ascending=[True, False]).reset_index(drop=True)
    return frame


def incident_table(view: pd.DataFrame, columns: list[str], key: str, wide_title: bool = True):
    styled = view[columns].style.map(color_severity, subset=["Severity"]).map(color_status, subset=["Status"])
    config = {"Alerts": st.column_config.NumberColumn(width="small"),
              "Severity": st.column_config.TextColumn(width="small")}
    if wide_title:
        config["Title"] = st.column_config.TextColumn(width="large")
    return st.dataframe(styled, hide_index=True, use_container_width=True, on_select="rerun",
                        selection_mode="single-row", key=key, column_config=config)


def goto_incident(incident_id: str) -> None:
    st.session_state["selected_incident"] = incident_id
    st.switch_page(PAGES["investigation"])


def db_meta() -> str:
    return f"source {Path(st.session_state['db_path']).name}  |  {dt.datetime.now(dt.timezone.utc):%H:%M UTC}"


# --------------------------------------------------------------------------- sidebar
def sidebar() -> None:
    st.logo(str(ROOT / "dashboard" / "assets" / "logo.svg"), size="large",
            icon_image=str(ROOT / "dashboard" / "assets" / "icon.svg"))
    with st.sidebar:
        section("Environment")
        default_db = os.getenv("SOC_V6_DB", str(ROOT / "data" / "soc_v6.db"))
        if "--db" in sys.argv[:-1]:  # streamlit run dashboard/app.py -- --db path/to.db
            default_db = sys.argv[sys.argv.index("--db") + 1]
        st.session_state.setdefault("db_path", default_db)
        st.session_state.setdefault("ollama_url", os.getenv("OLLAMA_URL", "http://192.168.114.1:11434/api/chat"))
        st.session_state.setdefault("ollama_model", os.getenv("MODEL", "qwen2.5:7b"))
        st.session_state.setdefault("ai_language", os.getenv("SOC_LANGUAGE", "fr"))
        if not Path(st.session_state["db_path"]).exists():
            st.error("Database not found. Run `soc_agent_v6.py ingest` or `import-jsonl` first.")
            with st.expander("Settings", expanded=True):
                st.text_input("Database file", key="db_path")
            st.stop()

        with open_store() as store:
            summary = store.summary()
            runs = store.recent_runs(1)
        counts = summary["counts"]
        last = runs[0] if runs else None
        st.markdown(
            '<div class="env">'
            f'database <b>{esc(Path(st.session_state["db_path"]).name)}</b><br>'
            f'alerts <b>{counts["alerts"]:,}</b> · groups <b>{counts["event_groups"]:,}</b> · incidents <b>{counts["incidents"]}</b><br>'
            f'last run <b>{esc(last["kind"]) if last else "-"}</b> {esc(last["status"]) if last else ""}<br>'
            f'<span class="faint">{esc((last or {}).get("started_at", ""))}</span>'
            '</div>', unsafe_allow_html=True)
        st.write("")
        if st.button("Update incidents", icon=":material/sync:", use_container_width=True,
                     help="Group new alerts and correlate them into incidents. No LLM call; takes a few seconds."):
            with open_store() as store, st.spinner("Grouping and correlating"):
                model = BehaviorModel()
                grouped = run_grouping(store, model, asset_map=load_asset_map())
                correlated = CorrelationEngine(store, model, excluded_targets=load_excluded_targets()).run()
            st.toast(f"{grouped['alerts_processed']} alert(s) grouped, "
                     f"{correlated.get('incidents_created', 0)} incident(s) created, "
                     f"{correlated.get('groups_joined', 0)} group(s) joined")
        with st.expander("Settings"):
            st.text_input("Database file", key="db_path")
            st.text_input("Ollama API URL", key="ollama_url")
            st.text_input("Ollama model", key="ollama_model")
            st.selectbox("AI report language", ["fr", "en"], key="ai_language")
        st.caption("New alerts are fetched from Wazuh with `soc_agent_v6.py ingest`.")


# --------------------------------------------------------------------------- overview
def page_overview() -> None:
    page_header("Security operations overview", "Monitor", db_meta())
    with open_store() as store:
        summary = store.summary()
        frame = incidents_frame(store)
        pending_ai = len(select_incidents(store))
        alerts = pd.read_sql_query(
            "SELECT a.ts_utc, a.agent, ig.incident_id FROM alerts a "
            "LEFT JOIN incident_groups ig ON ig.group_id = a.group_id AND ig.role = 'member'", store.conn)
    counts = summary["counts"]
    active = frame[frame["status"].isin(["open", "investigating"])] if not frame.empty else frame
    n_sev = {s: int((active["Severity"] == s).sum()) if len(active) else 0 for s in SEVERITY_ORDER}
    in_incidents = int(alerts["incident_id"].notna().sum()) if not alerts.empty else 0

    kpi_row([
        ("Alerts ingested", f"{counts['alerts']:,}", f"{in_incidents:,} linked to incidents", None),
        ("Active incidents", len(active), f"{counts['incidents']} total", "#3b82f6"),
        ("Critical", n_sev["Critical"], "active", SEV_COLOR["Critical"]),
        ("High", n_sev["High"], "active", SEV_COLOR["High"]),
        ("Medium / Low", n_sev["Medium"] + n_sev["Low"], "active", SEV_COLOR["Medium"]),
        ("Pending AI analysis", pending_ai, f"{counts['analyses']} analyses stored", "#8e7cf0"),
    ])

    left, right = st.columns([7, 3], gap="large")
    with left:
        section("Incident queue")
        if active.empty:
            st.markdown('<div class="callout" style="--cc:#30a46c">No active incident.</div>', unsafe_allow_html=True)
        else:
            event = incident_table(active, ["Severity", "ID", "Title", "Status", "Alerts", "Last activity"],
                                   key="ov_queue", wide_title=False)
            rows = event.selection.rows if event and event.selection else []
            if rows and st.button(f"Investigate {active.iloc[rows[0]]['ID']}", type="primary",
                                  icon=":material/arrow_forward:"):
                goto_incident(active.iloc[rows[0]]["ID"])
            st.markdown('<div class="note">Select a row to open the investigation.</div>', unsafe_allow_html=True)
    with right:
        section("Severity distribution")
        sev_df = pd.DataFrame({"Severity": SEVERITY_ORDER,
                               "Active": [n_sev[s] for s in SEVERITY_ORDER],
                               "All": [int((frame["Severity"] == s).sum()) if len(frame) else 0
                                       for s in SEVERITY_ORDER]})
        fig = go.Figure(go.Bar(x=sev_df["All"], y=sev_df["Severity"], orientation="h",
                               marker_color=[SEV_COLOR[s] for s in SEVERITY_ORDER], text=sev_df["All"],
                               textposition="outside", cliponaxis=False))
        fig.update_yaxes(autorange="reversed")
        fig.update_xaxes(dtick=1, tickformat="d", rangemode="tozero")
        st.plotly_chart(style_fig(fig, 170), use_container_width=True, config={"displayModeBar": False})
        section("Alert reduction")
        groups, incidents = counts["event_groups"], counts["incidents"]
        ratio = f"{counts['alerts'] / incidents:.0f} : 1" if incidents else "-"
        stats = [("Alerts", f"{counts['alerts']:,}"), ("Event groups", f"{groups:,}"),
                 ("Alerts in incidents", f"{in_incidents:,}"), ("Incidents", f"{incidents:,}"),
                 ("Alerts per incident", ratio), ("LLM analyses", f"{counts['analyses']:,}")]
        st.markdown("".join(
            f'<div class="row" style="display:flex;justify-content:space-between"><span class="muted">{esc(k)}</span>'
            f'<span class="mono">{esc(v)}</span></div>' for k, v in stats), unsafe_allow_html=True)

    section("Alert volume")
    if not alerts.empty:
        alerts["time"] = pd.to_datetime(alerts["ts_utc"], utc=True, errors="coerce")
        alerts["Type"] = alerts["incident_id"].map(lambda x: "Linked to incident" if isinstance(x, str) else "Other")
        fig = px.histogram(alerts.dropna(subset=["time"]), x="time", color="Type", nbins=80,
                           color_discrete_map={"Linked to incident": "#f76b15", "Other": "#334155"})
        fig.update_layout(bargap=0.08)
        st.plotly_chart(style_fig(fig, 230), use_container_width=True, config={"displayModeBar": False})


# --------------------------------------------------------------------------- incident center
def page_incident_center() -> None:
    page_header("Incident center", "Investigate", db_meta())
    with open_store() as store:
        frame = incidents_frame(store)
    if frame.empty:
        st.markdown('<div class="callout">No incident yet. Use Update incidents in the sidebar after ingesting alerts.'
                    '</div>', unsafe_allow_html=True)
        return
    f1, f2, f3, f4 = st.columns([2, 2, 2, 3])
    sev = f1.multiselect("Severity", SEVERITY_ORDER, default=SEVERITY_ORDER)
    statuses = f2.multiselect("Status", list(STATUS), default=["open", "investigating", "dormant"],
                              format_func=lambda s: STATUS[s][0])
    hosts = sorted(t for t in frame["Host"].dropna().unique())
    host = f3.multiselect("Host", hosts, default=hosts)
    query = f4.text_input("Search", placeholder="IP, host, title, incident ID")
    view = frame[frame["Severity"].isin(sev) & frame["status"].isin(statuses) & frame["Host"].isin(host)]
    if query:
        mask = view.astype(str).apply(lambda col: col.str.contains(query, case=False, na=False)).any(axis=1)
        view = view[mask]
    view = view.reset_index(drop=True)
    st.markdown(f'<div class="note">{len(view)} of {len(frame)} incidents</div>', unsafe_allow_html=True)
    event = incident_table(view, ["Severity", "ID", "Title", "Status", "Confidence", "Stage", "Host", "Source",
                                  "Alerts", "First seen", "Last activity", "AI"], key="incident_table")
    rows = event.selection.rows if event and event.selection else []
    if rows and st.button(f"Investigate {view.iloc[rows[0]]['ID']}", type="primary", icon=":material/arrow_forward:"):
        goto_incident(view.iloc[rows[0]]["ID"])


# --------------------------------------------------------------------------- investigation
def _run_ai(store: Store, incident_id: str, force: bool) -> None:
    llm = OllamaClient(st.session_state["ollama_url"], st.session_state["ollama_model"], timeout=900)
    with st.spinner(f"{st.session_state['ollama_model']} is analysing {incident_id} (typically 1-4 min)"):
        result = analyze_incident(store, incident_id, llm, rag(), force=force,
                                  language=st.session_state.get("ai_language", "fr"))
    if result["status"] == "error":
        st.error(f"AI analysis failed: {result['error']}")
    elif result["status"] == "cached":
        st.info("The AI analysis is already current for this incident version.")
    else:
        st.toast(f"AI analysis completed in {result['duration_ms'] / 1000:.0f}s, validation {result['validation']}")
        st.rerun()


def page_investigation() -> None:
    with open_store() as store:
        incidents = store.load_incidents()
        if not incidents:
            page_header("Incident investigation", "Investigate")
            st.markdown('<div class="callout">No incident yet.</div>', unsafe_allow_html=True)
            return
        ids = [i["incident_id"] for i in incidents]
        by_id = {i["incident_id"]: i for i in incidents}
        default = st.session_state.get("selected_incident")
        pick, _ = st.columns([4, 6])
        incident_id = pick.selectbox("Incident", ids, index=ids.index(default) if default in ids else len(ids) - 1,
                                     format_func=lambda i: f"{i}  ·  {by_id[i]['severity']}  ·  {by_id[i]['title'][:70]}",
                                     label_visibility="collapsed")
        st.session_state["selected_incident"] = incident_id
        inc = store.get_incident(incident_id)
        report = current_report(store, incident_id, rag())
        members = store.incident_members(incident_id)
        actions_log = store.analyst_actions(incident_id)
        analysis = store.get_analysis(incident_id, inc["content_hash"])
        o = report["overview"]
        ai = report.get("ai") or {}

        # ---- header
        alt = (f'<div class="faint" style="font-size:0.78rem;margin-top:2px">Correlation title: '
               f'{esc(o["deterministic_title"])}</div>' if o["title"] != o["deterministic_title"] else "")
        st.markdown(
            f'<div class="ph"><div><div class="crumb">Incidents / <span class="mono">{esc(o["incident_id"])}</span></div>'
            f'<div class="title">{esc(o["title"])}</div>{alt}</div>'
            f'<div class="meta">{sev_pill(o["severity"])} {status_pill(o["status"])}<br>'
            f'<span style="line-height:2.2">confidence {esc(o["confidence"])} · v{o["version"]}</span></div></div>',
            unsafe_allow_html=True)
        cells = [("Affected host", o["affected_host"]), ("Suspected source", o["suspected_source"]),
                 ("First seen (UTC)", fmt_time(o["first_seen"])[:19]), ("Last seen (UTC)", fmt_time(o["last_seen"])[:19]),
                 ("Duration", duration(o["first_seen"], o["last_seen"])), ("Alerts", o["alert_count"])]
        st.markdown('<div class="meta-grid">' + "".join(
            f'<div><div class="l">{esc(l)}</div><div class="v" title="{esc(v)}">{esc(v if v not in (None, "") else "-")}'
            f'</div></div>' for l, v in cells) + '</div>', unsafe_allow_html=True)

        reached = {s["stage"]: s for s in inc.get("stages_json") or []}
        st.markdown('<div class="chain">' + "".join(
            (f'<div style="--sc:{STAGE_COLOR[n]}"><div class="n">STAGE {n}</div><div class="t">{name}</div>'
             f'<div class="d">{esc(", ".join(c.replace("_", " ") for c in reached[n]["classes"]))}</div></div>')
            if n in reached else
            (f'<div class="off"><div class="n">STAGE {n}</div><div class="t">{name}</div>'
             f'<div class="d">not observed</div></div>')
            for n, name in STAGES) + '</div>', unsafe_allow_html=True)

        main, rail = st.columns([7, 3], gap="large")
        with main:
            section("Executive summary")
            summary = report["executive_summary"]
            st.markdown(f'<div class="summary">{tag(summary["provenance"])}{esc(summary["text"])}</div>',
                        unsafe_allow_html=True)
            if ai.get("status") == "success":
                note = (f'AI analysis: {esc(ai.get("model"))}, {(ai.get("duration_ms") or 0) / 1000:.0f}s, validation '
                        f'{esc(ai.get("validation_status"))}. AI statements are hypotheses; facts and evidence are read '
                        'from the Wazuh alerts.')
            else:
                note = {"outdated": "The incident changed after the last AI analysis. The deterministic report is shown.",
                        "error": f"Last AI analysis failed: {esc(ai.get('error'))}"}.get(
                    ai.get("status"), "No AI analysis yet. The deterministic report is shown.")
            st.markdown(f'<div class="note">{note}</div>', unsafe_allow_html=True)
            st.write("")
            tabs = st.tabs(["Timeline", "Analysis", "Evidence", "Response actions", "Entities", "Technical"])
            with tabs[0]:
                _timeline_tab(report)
            with tabs[1]:
                _analysis_tab(report)
            with tabs[2]:
                _evidence_tab(store, report)
            with tabs[3]:
                _actions_tab(incident_id, report)
            with tabs[4]:
                _entities_tab(inc, report, members)
            with tabs[5]:
                _technical_tab(inc, report, analysis)
        with rail:
            _triage_rail(store, inc, report, actions_log, analysis)


def _timeline_tab(report: dict[str, Any]) -> None:
    rows = []
    for t in report["timeline"]:
        start = parse_time(t["time"])
        end = parse_time(t["last"]) or start
        if start and end and (end - start).total_seconds() < 20:
            end = start + dt.timedelta(seconds=20)  # keep instant events visible
        label = t["event"] if len(t["event"]) <= 44 else t["event"][:43] + "…"
        rows.append({"Start": start, "End": end, "Event": f"{t['ref']}  {label}",
                     "Stage": stage_name(t["stage"]) if t["role"] == "member" else "Context",
                     "Alerts": t["count"], "Source": t["source"], "Target": t["target"]})
    frame = pd.DataFrame(rows)
    if not frame.empty and frame["Start"].notna().all():
        colors = {stage_name(s): c for s, c in STAGE_COLOR.items()} | {"Context": "#5c6878"}
        fig = px.timeline(frame, x_start="Start", x_end="End", y="Event", color="Stage", color_discrete_map=colors,
                          hover_data={"Alerts": True, "Source": True, "Target": True, "Start": "|%H:%M:%S",
                                      "End": False, "Event": False})
        fig.update_yaxes(autorange="reversed", tickfont=dict(family=MONO, size=11))
        st.plotly_chart(style_fig(fig, max(200, 40 * len(frame) + 70)), use_container_width=True,
                        config={"displayModeBar": False})
    table = pd.DataFrame([{
        "Ref": t["ref"], "Time (UTC)": fmt_time(t["time"])[11:19], "Alerts": t["count"], "Event": t["event"],
        "Behaviour": t["behavior"].replace("_", " "), "Source": t["source"], "Target": t["target"],
        "Correlation": t["relation"],
    } for t in report["timeline"]])
    st.dataframe(table, hide_index=True, use_container_width=True,
                 column_config={"Correlation": st.column_config.TextColumn(width="large"),
                                "Event": st.column_config.TextColumn(width="medium")})


def _rows(items: list[str]) -> None:
    st.markdown("".join(f'<div class="row">{i}</div>' for i in items) or '<div class="note">None.</div>',
                unsafe_allow_html=True)


def _analysis_tab(report: dict[str, Any]) -> None:
    a = report["analysis"]
    left, right = st.columns(2, gap="large")
    with left:
        section("Confirmed facts")
        _rows([f'{tag(f["provenance"])}{esc(f["text"])}{ref_html(f.get("events"))}' for f in a["confirmed_facts"]])
        st.write("")
        section("Correlation reasoning")
        _rows([f'{tag("correlation")}<span class="mono">{esc(c["events"][0])}</span> '
               + (f'<b>{c["score"]:.0f}</b>/100 · ' if c.get("score") is not None else "seed · ")
               + esc(c["text"].split(": ", 1)[-1]) for c in a["correlation_reasoning"]])
    with right:
        section("Attack stages (AI interpretation)")
        _rows([f'{tag("ai_hypothesis")}<b>{esc(s.get("stage"))}</b> · {esc(s["explanation"])}{ref_html(s["events"])}'
               for s in a["attack_stages"]])
        st.write("")
        section("Hypotheses to verify")
        _rows([f'{tag("ai_hypothesis")}{esc(h["text"])}{ref_html(h["events"])}' for h in a["hypotheses"]])
        if a.get("benign_explanation"):
            st.markdown(f'<div class="callout" style="--cc:#30a46c;margin-top:12px"><b>Possible legitimate explanation'
                        f'</b><br>{esc(a["benign_explanation"])}</div>', unsafe_allow_html=True)
    st.write("")
    section("MITRE ATT&CK (unconfirmed)")
    if a["mitre"]:
        st.dataframe(pd.DataFrame([{
            "Technique": m["id"], "Name": m.get("name", ""), "Source": PROV[m["provenance"]][0],
            "AI assessment": ("-" if m["provenance"] == "wazuh_mitre_mapping"
                              else ("supported" if m.get("ai_supported") else "not supported")),
            "Events": ", ".join(m.get("events") or []), "Rationale": m.get("ai_rationale") or "",
        } for m in a["mitre"]]), hide_index=True, use_container_width=True)
        st.markdown('<div class="note">Wazuh mapping: attached by the detection rule. Candidate: keyword retrieval '
                    '(BM25). Neither is a confirmed detection.</div>', unsafe_allow_html=True)
    else:
        st.markdown('<div class="note">No MITRE mapping or candidate.</div>', unsafe_allow_html=True)


def _evidence_tab(store: Store, report: dict[str, Any]) -> None:
    evidence = report["evidence"]
    if not evidence:
        st.markdown('<div class="note">No evidence item.</div>', unsafe_allow_html=True)
        return
    st.markdown('<div class="note" style="margin-bottom:8px">All values are read from the original Wazuh alerts by the '
                'pipeline. The AI only cites event references.</div>', unsafe_allow_html=True)
    frame = pd.DataFrame([{"Event": e["event"], "Rule": e["rule_id"], "Field": e["field"], "Value": e["value"],
                           "Supports": ", ".join(e["supports"]), "Alert ID": e["alert_id"]} for e in evidence])
    st.dataframe(frame, hide_index=True, use_container_width=True,
                 column_config={"Value": st.column_config.TextColumn(width="large")})
    chosen = st.selectbox("Original alert", sorted(frame["Alert ID"].unique()))
    if chosen:
        with st.expander(f"Raw alert {chosen}"):
            st.json(store.get_alert(chosen), expanded=True)


def _actions_tab(incident_id: str, report: dict[str, Any]) -> None:
    st.markdown('<div class="note" style="margin-bottom:8px">Diagnostic and reversible steps first. The checklist is '
                'for this session only.</div>', unsafe_allow_html=True)
    for i, action in enumerate(report["recommended_actions"]):
        c1, c2 = st.columns([0.6, 9.4])
        c1.checkbox("done", key=f"act_{incident_id}_{i}", label_visibility="collapsed")
        c2.markdown(f'{tag(action["provenance"])}{esc(action["action"])}{ref_html(action.get("events"))}',
                    unsafe_allow_html=True)


def _entities_tab(inc: dict[str, Any], report: dict[str, Any], members: list[dict[str, Any]]) -> None:
    ents = inc.get("entities_json") or {}
    rows = [("Targets", ents.get("targets")), ("Source addresses", ents.get("src_ip")),
            ("Accounts targeted", ents.get("attempted_users")), ("Accounts with access gained", ents.get("compromised_users")),
            ("Tool fingerprints", ents.get("tools")), ("Wazuh MITRE tactics", ents.get("wazuh_mitre_tactics"))]
    st.dataframe(pd.DataFrame([{"Entity": k, "Values": ", ".join(v or []) or "-"} for k, v in rows]),
                 hide_index=True, use_container_width=True)
    context = [m for m in members if m["role"] == "context"]
    if context:
        section("Context events (not attack evidence)")
        _rows([f'<span class="mono">{esc(fmt_time(m["group"]["first_seen"]))}</span> · {esc(m["group"]["description"])}'
               f' (x{m["group"]["alert_count"]}) · <span class="muted">{esc(m["reasons"][0]["text"] if m["reasons"] else "")}'
               '</span>' for m in context])
    section("Related incidents (never merged automatically)")
    links = report.get("related_incidents") or []
    if not links:
        st.markdown('<div class="note">None.</div>', unsafe_allow_html=True)
    for link in links:
        other = link["related_incident_id"] if link["incident_id"] == inc["incident_id"] else link["incident_id"]
        label = {"possible_link": "Possible link", "same_source": "Same source, separate activity"}.get(
            link["link_type"], link["link_type"])
        c1, c2 = st.columns([8, 2])
        c1.markdown(f'<div class="row">{esc(label)} · <span class="mono">{esc(other)}</span>'
                    + (f' · score {link["score"]:.0f}' if link.get("score") else "") + '</div>', unsafe_allow_html=True)
        if c2.button("Open", key=f"link_{other}", use_container_width=True):
            goto_incident(other)


def _technical_tab(inc: dict[str, Any], report: dict[str, Any], analysis: dict[str, Any] | None) -> None:
    if analysis and analysis.get("validation"):
        v = analysis["validation"]
        st.markdown(f'<div class="env">validation <b>{esc(v["status"])}</b> · kept <b>{v["kept_items"]}</b> · rejected '
                    f'<b>{len(v["rejected"])}</b> · warnings <b>{len(v["warnings"])}</b></div>', unsafe_allow_html=True)
        if v["rejected"]:
            st.dataframe(pd.DataFrame(v["rejected"]), hide_index=True, use_container_width=True)
        for w in v["warnings"]:
            st.markdown(f'<div class="callout" style="--cc:#e2b203">{esc(w)}</div>', unsafe_allow_html=True)
        with st.expander("Model output before validation"):
            st.json(analysis["output"]["raw"], expanded=False)
    with st.expander("Report (JSON)"):
        st.json(report, expanded=False)
    with st.expander("Incident record (JSON)"):
        st.json(inc, expanded=False)


def _triage_rail(store: Store, inc: dict[str, Any], report: dict[str, Any], actions_log: list[dict],
                 analysis: dict[str, Any] | None) -> None:
    decision = report["analyst_decision"]
    section("Triage")
    if decision["review_required"]:
        st.markdown('<div class="callout" style="--cc:#f76b15"><b>Human review required</b><br>'
                    + "<br>".join(esc(r) for r in decision["review_reasons"]) + '</div>', unsafe_allow_html=True)
    else:
        st.markdown('<div class="callout" style="--cc:#30a46c">No automatic review trigger.</div>',
                    unsafe_allow_html=True)
    if decision.get("ai_severity_suggestion"):
        st.markdown(f'<div class="note">AI severity suggestion (advisory): {esc(decision["ai_severity_suggestion"])}'
                    f' · system severity: {esc(inc["severity"])}</div>', unsafe_allow_html=True)
    st.write("")
    with st.form(f"decision_{inc['incident_id']}", border=True):
        statuses = list(Store.ANALYST_STATUSES)
        current = inc["status"] if inc["status"] in statuses else "open"
        status = st.selectbox("Status", statuses, index=statuses.index(current), format_func=lambda s: STATUS[s][0])
        resolution = st.selectbox("Resolution (required to close)", ["-"] + list(Store.RESOLUTIONS),
                                  format_func=lambda r: r.replace("_", " ").capitalize() if r != "-" else "-")
        analyst = st.text_input("Analyst", value=st.session_state.get("analyst_name", ""))
        note = st.text_area("Note", placeholder="Checks performed and conclusion", height=90)
        if st.form_submit_button("Save decision", type="primary", use_container_width=True):
            try:
                store.record_analyst_action(inc["incident_id"], analyst, status,
                                            None if resolution == "-" else resolution, note)
                st.session_state["analyst_name"] = analyst
                st.toast("Decision saved")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
    st.write("")
    section("AI analysis")
    label = "Re-run AI analysis" if analysis and analysis["status"] == "success" else "Run AI analysis"
    if st.button(label, icon=":material/psychology:", use_container_width=True,
                 help=f"Model {st.session_state['ollama_model']} at {st.session_state['ollama_url']}"):
        _run_ai(store, inc["incident_id"], force=bool(analysis))
    if actions_log:
        st.write("")
        section("History")
        _rows([f'<span class="mono">{esc(a["ts"])}</span><br>{esc(a["analyst"])} · '
               f'{esc(STATUS.get(a["old_status"], (a["old_status"],))[0])} to {esc(STATUS.get(a["new_status"], (a["new_status"],))[0])}'
               + (f'<br><span class="muted">{esc(a["note"])}</span>' if a.get("note") else "") for a in actions_log])


# --------------------------------------------------------------------------- alert explorer
def page_alerts() -> None:
    page_header("Alert explorer", "Explore", db_meta())
    with open_store() as store:
        frame = pd.read_sql_query(
            """SELECT a.alert_id, a.ts_utc, a.agent, a.rule_id, a.rule_level, a.description, a.behavior_class,
                      json_extract(a.entities_json, '$.src_ip[0]') AS src_ip, ig.incident_id
               FROM alerts a LEFT JOIN incident_groups ig ON ig.group_id = a.group_id
               ORDER BY a.ts_utc DESC""", store.conn)
        if frame.empty:
            st.markdown('<div class="callout">No alert stored yet.</div>', unsafe_allow_html=True)
            return
        f1, f2, f3, f4, f5 = st.columns([2, 2, 1, 3, 1.4])
        agents = sorted(frame["agent"].dropna().unique())
        agent = f1.multiselect("Agent", agents, default=agents)
        classes = sorted(frame["behavior_class"].fillna("ungrouped").unique())
        cls = f2.multiselect("Behaviour", classes, default=classes)
        min_level = f3.number_input("Min level", 0, 15, 0)
        query = f4.text_input("Search", placeholder="Rule, IP, description")
        f5.write("")
        only = f5.toggle("In incidents")
        view = frame[frame["agent"].isin(agent) & frame["behavior_class"].fillna("ungrouped").isin(cls)
                     & (frame["rule_level"] >= min_level)]
        if only:
            view = view[view["incident_id"].notna()]
        if query:
            view = view[view.astype(str).apply(lambda c: c.str.contains(query, case=False, na=False)).any(axis=1)]
        view = view.reset_index(drop=True)
        st.markdown(f'<div class="note">{len(view)} of {len(frame)} alerts</div>', unsafe_allow_html=True)
        shown = view.rename(columns={"ts_utc": "Time (UTC)", "agent": "Agent", "rule_id": "Rule",
                                     "rule_level": "Level", "description": "Description",
                                     "behavior_class": "Behaviour", "src_ip": "Source IP", "incident_id": "Incident"})
        event = st.dataframe(shown.drop(columns=["alert_id"]), hide_index=True, use_container_width=True,
                             on_select="rerun", selection_mode="single-row", key="alert_table",
                             column_config={"Description": st.column_config.TextColumn(width="large"),
                                            "Level": st.column_config.NumberColumn(width="small")})
        rows = event.selection.rows if event and event.selection else []
        if rows:
            alert_id = view.iloc[rows[0]]["alert_id"]
            section(f"Raw alert {alert_id}")
            st.json(store.get_alert(alert_id), expanded=True)


# --------------------------------------------------------------------------- MITRE
def page_mitre() -> None:
    page_header("MITRE ATT&CK", "Explore", db_meta())
    st.markdown('<div class="callout" style="--cc:#e2b203">No technique on this page is a confirmed detection. Wazuh '
                'mappings come from the detection rules; candidates come from keyword retrieval and are marked as '
                'supported only when the AI cites events that support them.</div>', unsafe_allow_html=True)
    rows = []
    with open_store() as store:
        for inc in store.load_incidents():
            report = current_report(store, inc["incident_id"], rag())
            for m in report["analysis"]["mitre"]:
                rows.append({"Incident": inc["incident_id"], "Severity": inc["severity"], "Technique": m["id"],
                             "Name": m.get("name", ""), "Tactics": ", ".join(m.get("tactics") or []),
                             "Source": PROV[m["provenance"]][0],
                             "AI assessment": "-" if m["provenance"] == "wazuh_mitre_mapping"
                             else ("supported" if m.get("ai_supported") else "not supported")})
    if not rows:
        st.markdown('<div class="note">No MITRE information yet.</div>', unsafe_allow_html=True)
        return
    frame = pd.DataFrame(rows)
    c1, c2 = st.columns([3, 7], gap="large")
    with c1:
        section("By source and assessment")
        counts = frame.groupby(["Source", "AI assessment"]).size().reset_index(name="Count")
        fig = px.bar(counts, x="Source", y="Count", color="AI assessment", barmode="stack",
                     color_discrete_map={"-": "#6aa5ff", "supported": "#f76b15", "not supported": "#334155"})
        st.plotly_chart(style_fig(fig, 280), use_container_width=True, config={"displayModeBar": False})
    with c2:
        section("Techniques per incident")
        st.dataframe(frame.style.map(color_severity, subset=["Severity"]), hide_index=True, use_container_width=True)


# --------------------------------------------------------------------------- validation
def page_validation() -> None:
    page_header("Evidence and validation", "Explore", db_meta())
    with open_store() as store:
        analyses = pd.read_sql_query(
            "SELECT incident_id, model, status, duration_ms, prompt_tokens, eval_tokens, created_at, validation_json, "
            "error FROM analyses ORDER BY analysis_id DESC", store.conn)
        decisions = pd.read_sql_query(
            "SELECT group_id, incident_id, decision, score, reasons_json, decided_at "
            "FROM correlation_decisions ORDER BY decision_id DESC", store.conn)
    section("AI output validation")
    if analyses.empty:
        st.markdown('<div class="note">No AI analysis yet.</div>', unsafe_allow_html=True)
    else:
        def val(raw: str | None, key: str) -> Any:
            v = json.loads(raw) if raw else {}
            return len(v.get(key, [])) if key in ("rejected", "warnings") else v.get(key)
        analyses["Validation"] = analyses["validation_json"].map(lambda r: val(r, "status"))
        analyses["Kept"] = analyses["validation_json"].map(lambda r: val(r, "kept_items"))
        analyses["Rejected"] = analyses["validation_json"].map(lambda r: val(r, "rejected"))
        analyses["Warnings"] = analyses["validation_json"].map(lambda r: val(r, "warnings"))
        analyses["LLM time (s)"] = (analyses["duration_ms"].fillna(0) / 1000).round(1)
        st.dataframe(analyses[["incident_id", "model", "status", "Validation", "Kept", "Rejected", "Warnings",
                               "LLM time (s)", "prompt_tokens", "eval_tokens", "created_at", "error"]].rename(
            columns={"incident_id": "Incident", "model": "Model", "status": "Status", "prompt_tokens": "Prompt tokens",
                     "eval_tokens": "Output tokens", "created_at": "Created", "error": "Error"}),
            hide_index=True, use_container_width=True)
    st.write("")
    section("Correlation decisions")
    st.markdown('<div class="note" style="margin-bottom:8px">Every evaluation of an event group against an incident is '
                'recorded, including rejected merges.</div>', unsafe_allow_html=True)
    if decisions.empty:
        st.markdown('<div class="note">No decision yet.</div>', unsafe_allow_html=True)
        return
    labels = {"joined": "Joined", "created": "Created incident", "possible_link": "Possible link",
              "rejected_gate": "Rejected by gate", "rejected_score": "Score below threshold", "no_incident": "No incident",
              "context": "Context", "member_updated": "Member updated"}
    counts = decisions["decision"].map(labels).value_counts().reset_index()
    counts.columns = ["Decision", "Count"]
    c1, c2 = st.columns([3, 7], gap="large")
    with c1:
        fig = go.Figure(go.Bar(x=counts["Count"], y=counts["Decision"], orientation="h", marker_color="#8e7cf0",
                               text=counts["Count"], textposition="outside", cliponaxis=False))
        fig.update_yaxes(autorange="reversed")
        st.plotly_chart(style_fig(fig, 300), use_container_width=True, config={"displayModeBar": False})
    with c2:
        kinds = st.multiselect("Decision type", list(labels), default=["joined", "possible_link", "rejected_gate"],
                               format_func=labels.get)
        view = decisions[decisions["decision"].isin(kinds)].copy()
        view["Reasons"] = view["reasons_json"].map(lambda r: " · ".join(x["text"] for x in json.loads(r or "[]"))[:300])
        view["decision"] = view["decision"].map(labels)
        st.dataframe(view[["decided_at", "group_id", "incident_id", "decision", "score", "Reasons"]].rename(
            columns={"decided_at": "Time", "group_id": "Group", "incident_id": "Incident", "decision": "Decision",
                     "score": "Score"}),
            hide_index=True, use_container_width=True,
            column_config={"Reasons": st.column_config.TextColumn(width="large")})


# --------------------------------------------------------------------------- history
def page_history() -> None:
    page_header("History and reports", "Explore", db_meta())
    with open_store() as store:
        incidents = store.load_incidents()
        actions = store.analyst_actions()
        runs = store.recent_runs(30)
        section("Export incident report")
        if incidents:
            ids = [i["incident_id"] for i in incidents]
            c1, c2, c3, c4 = st.columns([4, 2, 2, 2])
            chosen = c1.selectbox("Incident", ids, index=len(ids) - 1, label_visibility="collapsed")
            report = current_report(store, chosen, rag())
            try:
                from report_pdf import report_to_bytes
                c2.download_button("PDF report", report_to_bytes(report), file_name=f"{chosen}.pdf",
                                   mime="application/pdf", icon=":material/picture_as_pdf:",
                                   use_container_width=True)
            except Exception as exc:  # fpdf2 missing or render error: keep the other exports working
                c2.button("PDF report", disabled=True, help=f"PDF unavailable: {exc}", use_container_width=True)
            c3.download_button("Text report", render_text(report), file_name=f"{chosen}.txt",
                               icon=":material/description:", use_container_width=True)
            c4.download_button("JSON report", json.dumps(report, ensure_ascii=False, indent=2),
                               file_name=f"{chosen}.json", icon=":material/data_object:", use_container_width=True)
            with st.expander("Preview"):
                st.code(render_text(report), language=None)
    st.write("")
    section("Closed and dormant incidents")
    past = [i for i in incidents if i["status"] in ("closed", "dormant")]
    if past:
        frame = pd.DataFrame([{"Severity": i["severity"], "ID": i["incident_id"], "Status": STATUS[i["status"]][0],
                               "Resolution": (i.get("resolution") or "-").replace("_", " "), "Title": i["title"],
                               "Last activity": fmt_time(i["last_seen"])} for i in past])
        st.dataframe(frame.style.map(color_severity, subset=["Severity"]).map(color_status, subset=["Status"]),
                     hide_index=True, use_container_width=True)
    else:
        st.markdown('<div class="note">None.</div>', unsafe_allow_html=True)
    st.write("")
    section("Analyst actions")
    if actions:
        st.dataframe(pd.DataFrame(actions)[["ts", "incident_id", "analyst", "old_status", "new_status", "note"]].rename(
            columns={"ts": "Time", "incident_id": "Incident", "analyst": "Analyst", "old_status": "From",
                     "new_status": "To", "note": "Note"}), hide_index=True, use_container_width=True)
    else:
        st.markdown('<div class="note">None yet.</div>', unsafe_allow_html=True)
    with st.expander("Pipeline runs"):
        st.dataframe(pd.DataFrame([{"Run": r["run_id"], "Kind": r["kind"], "Status": r["status"],
                                    "Started": r["started_at"], "Finished": r.get("finished_at"),
                                    "Stats": json.dumps({k: v for k, v in (r.get("stats") or {}).items()
                                                         if k != "results"})[:300],
                                    "Error": r.get("error")} for r in runs]),
                     hide_index=True, use_container_width=True)


# --------------------------------------------------------------------------- navigation
PAGES = {
    "overview": st.Page(page_overview, title="Overview", icon=":material/monitoring:", default=True),
    "center": st.Page(page_incident_center, title="Incident center", icon=":material/inbox:", url_path="incidents"),
    "investigation": st.Page(page_investigation, title="Investigation", icon=":material/manage_search:",
                             url_path="investigate"),
    "alerts": st.Page(page_alerts, title="Alert explorer", icon=":material/table_rows:", url_path="alerts"),
    "mitre": st.Page(page_mitre, title="MITRE ATT&CK", icon=":material/grid_view:", url_path="mitre"),
    "validation": st.Page(page_validation, title="Evidence and validation", icon=":material/fact_check:",
                          url_path="validation"),
    "history": st.Page(page_history, title="History and reports", icon=":material/history:", url_path="history"),
}

def _configured_users() -> dict[str, str]:
    """username -> password, from .streamlit/secrets.toml or env vars (neither is committed)."""
    users: dict[str, str] = {}
    try:  # [dashboard_users] table in secrets.toml -> one entry per user
        users.update({str(k): str(v) for k, v in dict(st.secrets["dashboard_users"]).items()})
    except Exception:
        pass
    env_user, env_pw = os.environ.get("SOC_DASHBOARD_USER"), os.environ.get("SOC_DASHBOARD_PASSWORD")
    if env_user and env_pw:
        users[env_user] = env_pw
    elif env_pw:  # back-compat: password-only env defaults to the 'admin' username
        users.setdefault("admin", env_pw)
    if not users:  # back-compat: single dashboard_password in secrets.toml
        try:
            users[str(st.secrets.get("dashboard_username", "admin"))] = str(st.secrets["dashboard_password"])
        except Exception:
            pass
    return users


def require_login() -> None:
    """Gate the console behind username + password (it listens on all interfaces for host access)."""
    users = _configured_users()
    if not users:
        st.error("No dashboard credentials are configured. Set SOC_DASHBOARD_USER and "
                 "SOC_DASHBOARD_PASSWORD, or add a [dashboard_users] table to "
                 ".streamlit/secrets.toml, then reload.")
        st.stop()
    if st.session_state.get("auth_ok"):
        return
    st.markdown(f"""<style>
      .block-container {{max-width:440px !important; padding-top:9vh !important;}}
      section[data-testid="stSidebar"] {{display:none;}}
      .login-head {{text-align:center; margin-bottom:22px;}}
      .login-head svg {{filter:drop-shadow(0 4px 16px rgba(59,130,246,.35));}}
      .login-logo {{font-family:{FONT}; font-size:1.9rem; font-weight:700; letter-spacing:-0.02em;
        margin-top:12px; background:linear-gradient(90deg,#e6ecf3,#6aa5ff);
        -webkit-background-clip:text; -webkit-text-fill-color:transparent;}}
      .login-sub {{color:var(--muted); font-size:.9rem; margin-top:4px;}}
      [data-testid="stForm"] {{border:1px solid var(--border); background:var(--panel);
        border-radius:12px; padding:22px 22px 12px;}}
      [data-testid="stForm"] label p {{color:var(--muted); font-size:.8rem; font-weight:500;}}
    </style>""", unsafe_allow_html=True)
    st.markdown(
        "<div class='login-head'>"
        "<svg xmlns='http://www.w3.org/2000/svg' width='56' height='70' viewBox='0 0 32 40'>"
        "<path d='M16 4 L28 8.5 V19 C28 27 22.8 32.8 16 35.5 C9.2 32.8 4 27 4 19 V8.5 Z' "
        "fill='none' stroke='#3b82f6' stroke-width='2.2' stroke-linejoin='round'/>"
        "<path d='M10.5 19.5 L14.5 23.5 L21.5 15.5' fill='none' stroke='#d6dee8' "
        "stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'/></svg>"
        "<div class='login-logo'>SOC Copilot</div>"
        "<div class='login-sub'>Incident investigation console</div>"
        "</div>",
        unsafe_allow_html=True)
    with st.form("login_form", clear_on_submit=False):
        user = st.text_input("Username", key="auth_user", placeholder="Username")
        pw = st.text_input("Password", type="password", key="auth_pw", placeholder="Password")
        submit = st.form_submit_button("Sign in", type="primary", use_container_width=True)
    if submit:
        expected = users.get(user, "")
        if expected and hmac.compare_digest(pw, expected):
            st.session_state["auth_ok"] = True
            st.session_state["auth_user_name"] = user
            st.rerun()
        st.error("Invalid username or password.")
    st.stop()


require_login()

navigation = st.navigation({"Investigate": [PAGES["overview"], PAGES["center"], PAGES["investigation"]],
                            "Explore": [PAGES["alerts"], PAGES["mitre"], PAGES["validation"], PAGES["history"]]})
sidebar()
navigation.run()
