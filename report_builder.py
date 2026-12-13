#!/usr/bin/env python3
"""SOC Copilot V6 - deterministic incident dossier and analyst report.

The *dossier* is everything the system knows about an incident, built without
any LLM: a numbered timeline (E1..En, one entry per event group), observed
field values with their alert/rule provenance, correlation reasons, Wazuh MITRE
mappings and BM25 candidates. It is both the LLM input and the ground truth the
LLM output is validated against.

The *report* is the analyst-facing view (brief section 6). Every item carries a
``provenance``:
  observed            value read from a Wazuh alert
  computed            deterministic aggregation (counts, durations, severity)
  correlation         correlation-engine decision and its reasons
  playbook            deterministic recommendation for an observed behaviour
  ai_hypothesis       LLM text, kept only if it cites existing events
  wazuh_mitre_mapping MITRE ID attached by the Wazuh rule (not proof)
  mitre_candidate     BM25 retrieval candidate (unconfirmed)
"""
from __future__ import annotations

import datetime as dt
from typing import Any

from ingest import parse_time

MAX_EVENTS_IN_PROMPT = 25
STAGE_LABELS = {0: "Operational/context", 1: "Reconnaissance", 2: "Initial access attempt",
                3: "Access gained", 4: "Post-access"}
EVIDENCE_FIELDS = [
    ("data.srcip", ("srcip",)), ("data.src_ip", ("src_ip",)), ("data.dest_ip", ("dest_ip",)),
    ("data.dstuser", ("dstuser",)), ("data.srcuser", ("srcuser",)), ("data.command", ("command",)),
    ("data.url", ("url",)), ("data.id", ("id",)), ("data.package", ("package",)),
    ("data.alert.signature", ("alert", "signature")),
]

# Deterministic, reversible first steps per observed behaviour ({users}/{target}/{src} filled in).
PLAYBOOK = {
    "network_scan": "Check which services on {target} were reachable from {src} and whether they need exposure.",
    "web_probe": "Review the web server access log on {target} for requests from {src} that returned 200.",
    "web_enum": "Review the web server access log on {target} for requests from {src} that returned 200.",
    "web_attack": "Inspect the targeted application on {target} (input validation, database logs) for successful injection.",
    "web_attack_success": "Treat {target} as potentially compromised: inspect web application files and running processes.",
    "exploit_attempt": "Verify the patch level of the targeted service on {target}.",
    "ids_alert": "Review the full IDS event and payload for traffic from {src} to {target}.",
    "auth_failure": "Review authentication logs on {target} for {users}; confirm no unexpected successful login.",
    "brute_force": "Review authentication logs on {target} for {users}; consider temporarily blocking {src} after validation.",
    "auth_success": "Verify with the owner whether the login of {users} on {target} from {src} was legitimate; review the session.",
    "session_opened": "Review the session opened for {users} on {target} and the commands executed during it.",
    "service_connection": "Review the service logs on {target} for the connection from {src}.",
    "privilege_use": "Review the commands run with sudo by {users} on {target}.",
    "persistence_change": "Inspect the modified crontab/persistence entries on {target}.",
    "execution": "Inspect running processes and network connections on {target}.",
}
ALWAYS = "Validate whether this activity was an authorized test (lab exercise, scheduled pentest) before escalating."


def _get(data: dict[str, Any], path: tuple[str, ...]) -> Any:
    cur: Any = data
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _duration(first: str | None, last: str | None) -> str:
    a, b = parse_time(first), parse_time(last)
    if not a or not b:
        return "unknown"
    seconds = (b - a).total_seconds()
    return f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.1f} min"


def _event_evidence(ref: str, alert: dict[str, Any]) -> list[dict[str, Any]]:
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    out = []
    for field, path in EVIDENCE_FIELDS:
        value = _get(data, path)
        if value is None or isinstance(value, (dict, list)) or str(value).strip() == "":
            continue
        out.append({"id": f"{ref}.{len(out) + 1}", "field": field, "value": str(value),
                    "alert_id": alert["alert_id"], "rule_id": alert.get("rule_id"), "provenance": "observed"})
    log = str(alert.get("full_log") or "").strip()
    if log:
        out.append({"id": f"{ref}.{len(out) + 1}", "field": "full_log", "value": log[:300],
                    "alert_id": alert["alert_id"], "rule_id": alert.get("rule_id"), "provenance": "observed"})
    return out


def build_dossier(store: Any, incident_id: str, rag: Any = None, platform: str | None = "Linux") -> dict[str, Any]:
    incident = store.get_incident(incident_id)
    if incident is None:
        raise ValueError(f"Unknown incident {incident_id}")
    members = sorted(store.incident_members(incident_id),
                     key=lambda m: (m["group"].get("first_seen") or "", m["group"]["group_id"]))
    events, context = [], []
    for member in members:
        group = member["group"]
        ents = group.get("entities_json") or {}
        beh = group.get("behavior_json") or {}
        rep = store.get_alert(group["representative_alert_id"]) or {}
        item = {
            "group_id": group["group_id"],
            "first_seen": group.get("first_seen"), "last_seen": group.get("last_seen"),
            "duration": _duration(group.get("first_seen"), group.get("last_seen")),
            "alert_count": group.get("alert_count"), "rule_id": group.get("rule_id"),
            "rule_level": group.get("max_level"), "description": group.get("description"),
            "behavior_class": group.get("behavior_class"), "stage": group.get("stage"),
            "src_ip": ents.get("src_ip") or [], "targets": ents.get("targets") or [],
            "target_users": ents.get("target_user") or [], "actor_users": ents.get("actor_user") or [],
            "tools": beh.get("offensive_tools") or [],
            "variants": {k: v.get("distinct_count") for k, v in (group.get("variants_json") or {}).items()},
            "wazuh_mitre": beh.get("wazuh_mitre") or {"ids": [], "tactics": []},
            "representative_alert_id": group.get("representative_alert_id"),
            "role": member["role"],
            "correlation": {
                "score": member["score"],
                "reasons": [r["text"] for r in member["reasons"] if r.get("points") or r.get("dimension") in ("seed", "context")],
            },
            "_rep": rep,
        }
        (events if member["role"] == "member" else context).append(item)

    for prefix, items in (("E", events), ("C", context)):
        for index, item in enumerate(items, 1):
            item["ref"] = f"{prefix}{index}"
            item["evidence"] = _event_evidence(item["ref"], item.pop("_rep"))

    wazuh_ids = sorted({i for e in events for i in e["wazuh_mitre"]["ids"]})
    mitre = {"wazuh_mapping": [], "candidates": [], "candidate_event": None}
    if rag is not None:
        valid, _invalid = rag.validate_ids(wazuh_ids)
        mitre["wazuh_mapping"] = [{"id": v["id"], "name": v["name"], "tactics": v.get("tactics", []),
                                   "events": [e["ref"] for e in events if v["id"] in e["wazuh_mitre"]["ids"]]}
                                  for v in valid]
        dominant = max(events, key=lambda e: ((e["stage"] or 0), e["alert_count"] or 0), default=None)
        if dominant is not None:
            alert = store.get_alert(dominant["representative_alert_id"]) or {}
            result = rag.retrieve_for_alert(alert, platform=platform, top_k=3)
            mitre["candidate_event"] = dominant["ref"]
            mitre["candidates"] = [{"id": c["id"], "name": c["name"], "tactics": c.get("tactics", []),
                                    "relevance_index": c.get("relevance_index"),
                                    "matched_terms": c.get("matched_terms", [])}
                                   for c in result.get("candidates", [])]
    else:
        mitre["wazuh_mapping"] = [{"id": i, "name": "", "tactics": [],
                                   "events": [e["ref"] for e in events if i in e["wazuh_mitre"]["ids"]]}
                                  for i in wazuh_ids]

    return {
        "incident": {k: incident.get(k) for k in (
            "incident_id", "title", "status", "severity", "confidence", "first_seen", "last_seen",
            "primary_target", "suspected_source", "version", "content_hash")},
        "severity_basis": incident.get("severity_basis_json") or {},
        "entities": incident.get("entities_json") or {},
        "stages": incident.get("stages_json") or [],
        "events": events,
        "context": context,
        "mitre": mitre,
        "links": store.incident_links(incident_id),
    }


def allowed_refs(dossier: dict[str, Any]) -> set[str]:
    return {e["ref"] for e in dossier["events"]} | {c["ref"] for c in dossier["context"]}


def prompt_view(dossier: dict[str, Any]) -> dict[str, Any]:
    """Compact LLM input: facts once, no raw JSON, events referenced by E#."""
    inc, ents = dossier["incident"], dossier["entities"]

    def line(e: dict[str, Any]) -> dict[str, Any]:
        view = {
            "ref": e["ref"], "time_utc": f"{e['first_seen']} -> {e['last_seen']} ({e['duration']})",
            "alerts": e["alert_count"], "rule": f"{e['rule_id']} (level {e['rule_level']}): {e['description']}",
            "behavior": e["behavior_class"],
            "stage": f"stage {e['stage']} / {STAGE_LABELS.get(e['stage'], 'Unclassified')}",
            "source": e["src_ip"], "target": e["targets"],
        }
        for key in ("target_users", "actor_users", "tools"):
            if e[key]:
                view[key] = e[key]
        if e["variants"]:
            view["distinct_values"] = e["variants"]
        view["observed"] = {ev["field"]: ev["value"] for ev in e["evidence"]}
        if e["role"] == "member":
            view["why_correlated"] = e["correlation"]["reasons"]
        return view

    events = dossier["events"][:MAX_EVENTS_IN_PROMPT]
    return {
        "incident": {
            "id": inc["incident_id"], "deterministic_title": inc["title"],
            "deterministic_severity": inc["severity"], "severity_basis": dossier["severity_basis"].get("basis"),
            "correlation_confidence": inc["confidence"], "first_seen": inc["first_seen"],
            "last_seen": inc["last_seen"], "target": inc["primary_target"], "source": inc["suspected_source"],
            "attempted_users": ents.get("attempted_users"), "compromised_users": ents.get("compromised_users"),
            "total_alerts": ents.get("alert_count"),
        },
        "events": [line(e) for e in events],
        "omitted_events": max(0, len(dossier["events"]) - len(events)),
        "context_events_not_attack_evidence": [line(c) for c in dossier["context"]],
        "mitre_allowed_ids": {
            "wazuh_rule_mapping_unconfirmed": [{"id": m["id"], "name": m["name"], "events": m["events"]}
                                               for m in dossier["mitre"]["wazuh_mapping"]],
            "bm25_candidates_unconfirmed": [{"id": c["id"], "name": c["name"], "tactics": c["tactics"]}
                                            for c in dossier["mitre"]["candidates"]],
            "bm25_candidates_retrieved_for": dossier["mitre"]["candidate_event"],
        },
    }


def playbook_actions(dossier: dict[str, Any]) -> list[dict[str, Any]]:
    actions, seen = [], set()
    inc = dossier["incident"]
    for e in dossier["events"]:
        template = PLAYBOOK.get(e["behavior_class"])
        if not template:
            continue
        users = ", ".join(e["target_users"] or e["actor_users"]) or "the affected accounts"
        text = template.format(target=", ".join(e["targets"]) or inc["primary_target"] or "the target",
                               src=", ".join(e["src_ip"]) or "the source", users=users)
        if text in seen:
            for action in actions:
                if action["action"] == text:
                    action["events"].append(e["ref"])
            continue
        seen.add(text)
        actions.append({"action": text, "events": [e["ref"]], "provenance": "playbook"})
    actions.append({"action": ALWAYS, "events": [], "provenance": "playbook"})
    return actions


def render_text(report: dict[str, Any]) -> str:
    """Plain-text rendering of the analyst report (terminal / export)."""
    o, a = report["overview"], report["analysis"]
    tag = {"observed": "OBS", "computed": "CALC", "correlation": "CORR", "playbook": "PLAYBOOK",
           "ai_hypothesis": "AI", "wazuh_mitre_mapping": "WAZUH-MAP", "mitre_candidate": "CANDIDATE"}

    def refs(item: dict[str, Any]) -> str:
        return f" [{', '.join(item['events'])}]" if item.get("events") else ""

    ai = report.get("ai") or {}
    lines = [
        f"=== {o['incident_id']} — {o['title']}",
        f"Severity {o['severity']} | Confidence {o['confidence']} | Status {o['status']} | v{o['version']}",
        f"Host {o['affected_host']} | Source {o['suspected_source']} | {o['first_seen']} -> {o['last_seen']} "
        f"| {o['alert_count']} alerts",
        f"AI: {ai.get('status')}" + (f" ({ai.get('model')}, {ai.get('duration_ms')} ms, validation "
                                     f"{ai.get('validation_status')})" if ai.get("status") == "success" else
                                     f" {ai.get('error') or ai.get('note') or ''}"),
        "", "1. EXECUTIVE SUMMARY [" + tag[report["executive_summary"]["provenance"]] + "]",
        "   " + report["executive_summary"]["text"],
        "", "2. TIMELINE",
    ]
    for t in report["timeline"]:
        lines.append(f"   {t['ref']:<4}{(t['time'] or '')[:19]}Z  x{t['count']:<4} {t['event'][:55]:<55} "
                     f"{t['source']:<16} -> {t['target']}")
        lines.append(f"       {t['behavior']} (stage {t['stage']}) — {t['relation'][:150]}")
    lines += ["", "3. ANALYSIS", "   Confirmed facts:"]
    lines += [f"   - [{tag[f['provenance']]}] {f['text']}{refs(f)}" for f in a["confirmed_facts"]]
    if a["attack_stages"]:
        lines.append("   Attack stages (AI interpretation):")
        lines += [f"   - [AI] {s.get('stage')}: {s['explanation']}{refs(s)}" for s in a["attack_stages"]]
    if a["hypotheses"]:
        lines.append("   Hypotheses:")
        lines += [f"   - [AI] {h['text']}{refs(h)}" for h in a["hypotheses"]]
    if a.get("benign_explanation"):
        lines.append(f"   Possible benign explanation [AI]: {a['benign_explanation']}")
    lines.append("   MITRE ATT&CK (all unconfirmed):")
    for m in a["mitre"]:
        flag = "" if m["provenance"] == "wazuh_mitre_mapping" else (" ai-supported" if m.get("ai_supported") else
                                                                     " not supported by AI")
        lines.append(f"   - [{tag[m['provenance']]}] {m['id']} {m.get('name', '')}{flag}{refs(m)}"
                     + (f" — {m['ai_rationale']}" if m.get("ai_rationale") else ""))
    lines += ["", "4. EVIDENCE (resolved from cited events)"]
    for ev in report["evidence"]:
        lines.append(f"   {ev['event']:<4} rule {ev['rule_id']:<6} {ev['field']:<18} {ev['value'][:90]}")
        lines.append(f"        alert {ev['alert_id']} — supports: {', '.join(ev['supports'])}")
    lines += ["", "5. RECOMMENDED ACTIONS"]
    lines += [f"   - [{tag[x['provenance']]}] {x['action']}{refs(x)}" for x in report["recommended_actions"]]
    d = report["analyst_decision"]
    lines += ["", "6. ANALYST DECISION",
              f"   Review required: {'yes' if d['review_required'] else 'no'}"
              + (f" ({'; '.join(d['review_reasons'])})" if d["review_reasons"] else ""),
              f"   AI severity suggestion (advisory): {d.get('ai_severity_suggestion')}"]
    for link in report.get("related_incidents") or []:
        lines.append(f"   Related: {link['link_type']} {link['incident_id']} <-> {link['related_incident_id']}")
    return "\n".join(lines)


def build_report(dossier: dict[str, Any], analysis: dict[str, Any] | None = None,
                 validation: dict[str, Any] | None = None, llm_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Assemble the analyst report. ``analysis`` is the *validated* LLM output (or None)."""
    inc, ents = dossier["incident"], dossier["entities"]
    by_ref = {e["ref"]: e for e in dossier["events"] + dossier["context"]}

    timeline = [{
        "ref": e["ref"], "time": e["first_seen"], "last": e["last_seen"], "count": e["alert_count"],
        "event": e["description"], "behavior": e["behavior_class"], "stage": e["stage"],
        "source": ", ".join(e["src_ip"]) or "-", "target": ", ".join(e["targets"]) or "-",
        "role": e["role"],
        "relation": "; ".join(e["correlation"]["reasons"]) if e["role"] == "member" else "context only",
        "provenance": "observed",
    } for e in sorted(dossier["events"] + dossier["context"], key=lambda x: x["first_seen"] or "")]

    facts = [{"text": f"{e['alert_count']} alert(s) '{e['description']}' (rule {e['rule_id']}) "
                      f"from {', '.join(e['src_ip']) or 'local source'} on {', '.join(e['targets']) or '?'} "
                      f"over {e['duration']}", "events": [e["ref"]], "provenance": "observed"}
             for e in dossier["events"]]
    computed = [
        {"text": f"Severity {inc['severity']}: " + "; ".join(dossier["severity_basis"].get("basis", [])),
         "events": [], "provenance": "computed"},
        {"text": f"Correlation confidence {inc['confidence']}: {dossier['severity_basis'].get('confidence_basis')}",
         "events": [], "provenance": "computed"},
    ]
    correlation = [{"text": f"{e['ref']}: " + "; ".join(e["correlation"]["reasons"]), "events": [e["ref"]],
                    "score": e["correlation"]["score"], "provenance": "correlation"} for e in dossier["events"]]

    analysis = analysis or {}
    cited: dict[str, list[str]] = {}

    def cite(refs: list[str], label: str) -> None:
        for ref in refs:
            cited.setdefault(ref, []).append(label)

    hypotheses = [{**h, "provenance": "ai_hypothesis"} for h in analysis.get("hypotheses", [])]
    stages_ai = [{**s, "provenance": "ai_hypothesis"} for s in analysis.get("stage_interpretation", [])]
    for i, h in enumerate(hypotheses, 1):
        cite(h["events"], f"hypothesis {i}")
    for s in stages_ai:
        cite(s["events"], f"stage: {s.get('stage')}")
    for f in facts:
        cite(f["events"], "observed fact")

    mitre = [{**m, "provenance": "wazuh_mitre_mapping", "status": "unconfirmed"} for m in dossier["mitre"]["wazuh_mapping"]]
    ai_mitre = {m["id"]: m for m in analysis.get("mitre_assessment", [])}
    for m in mitre:
        if m["id"] in ai_mitre:
            m["ai_rationale"] = ai_mitre[m["id"]].get("rationale")
    for c in dossier["mitre"]["candidates"]:
        item = {**c, "provenance": "mitre_candidate", "status": "unconfirmed",
                "events": [dossier["mitre"]["candidate_event"]] if dossier["mitre"]["candidate_event"] else []}
        if c["id"] in ai_mitre:
            item["ai_rationale"] = ai_mitre[c["id"]].get("rationale")
            item["ai_supported"] = True
            item["events"] = ai_mitre[c["id"]].get("events") or item["events"]
        else:
            item["ai_supported"] = False
        mitre.append(item)

    evidence = []
    for ref in sorted(cited, key=lambda r: (r[0], int(r[1:]) if r[1:].isdigit() else 0)):
        event = by_ref.get(ref)
        if not event:
            continue
        for ev in event["evidence"]:
            evidence.append({**ev, "event": ref, "supports": sorted(set(cited[ref]))})

    actions = [{**a, "provenance": "ai_hypothesis"} for a in analysis.get("recommended_actions", [])]
    actions += playbook_actions(dossier)

    review_reasons = []
    if inc["severity"] in ("High", "Critical"):
        review_reasons.append(f"severity {inc['severity']}")
    if validation:
        review_reasons += validation.get("review_reasons", [])
    summary = analysis.get("executive_summary") or (
        f"{inc['title']}. {ents.get('alert_count')} alert(s) in {len(dossier['events'])} correlated event "
        f"group(s) between {inc['first_seen']} and {inc['last_seen']}. Deterministic summary (no AI analysis).")

    return {
        "overview": {**{k: inc[k] for k in ("incident_id", "status", "severity", "confidence", "first_seen",
                                            "last_seen", "version")},
                     "title": analysis.get("title") or inc["title"], "deterministic_title": inc["title"],
                     "affected_host": inc["primary_target"], "suspected_source": inc["suspected_source"],
                     "alert_count": ents.get("alert_count")},
        "executive_summary": {"text": summary,
                              "provenance": "ai_hypothesis" if analysis.get("executive_summary") else "computed"},
        "timeline": timeline,
        "analysis": {
            "confirmed_facts": facts + computed,
            "correlation_reasoning": correlation,
            "attack_stages": stages_ai,
            "hypotheses": hypotheses,
            "benign_explanation": analysis.get("benign_explanation"),
            "mitre": mitre,
        },
        "evidence": evidence,
        "recommended_actions": actions,
        "analyst_decision": {
            "review_required": bool(review_reasons), "review_reasons": review_reasons,
            "status": inc["status"],
            "ai_severity_suggestion": analysis.get("severity_suggestion"),
        },
        "related_incidents": dossier["links"],
        "ai": llm_meta or {"status": "not_analyzed"},
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    }
