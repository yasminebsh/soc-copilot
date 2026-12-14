#!/usr/bin/env python3
"""SOC Copilot V6 - correlation evaluation harness (Phase 6).

Reads a V6 store (read-only) and a ground-truth scenario file, then measures how
well the deterministic correlation engine reconstructed the incidents:

  - pairwise correlation precision / recall / F1 over event groups,
  - false merges (two different attack scenarios in one incident),
  - missed correlations (one attack scenario split across incidents, or not in one),
  - benign false positives (benign activity that produced an incident),
  - per-scenario outcome vs expectation,
  - duplicate processing rate, pipeline timing and LLM inference time,
  - evidence/AI validation totals.

Ground truth (eval/ground_truth.jsonl), one JSON object per line (``#`` lines and
objects with "_comment" are ignored):

  {"scenario_id": "S1_ssh_bruteforce", "description": "...",
   "attacker_ip": "192.168.114.139", "targets": ["metasploitable3"],
   "start": "2026-12-14T10:00:00Z", "end": "2026-12-14T10:15:00Z",
   "expect_incident": true, "expected_incidents": 1, "expected_min_stage": 2}

A group is assigned to the scenario it best matches: time overlap is required,
then attacker_ip and/or targets must match (most specific match wins). Attack
scenarios (expect_incident true) should each form exactly one incident; benign
scenarios (expect_incident false) should form none.

Usage:
  python3 eval/evaluate.py --db data/soc_v6.db --ground-truth eval/ground_truth.jsonl
  python3 eval/evaluate.py --db data/soc_v6.db --ground-truth eval/ground_truth.jsonl --json out.json
"""
from __future__ import annotations

import argparse
import json
import sys
from itertools import combinations
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from incident_store import Store  # noqa: E402
from ingest import parse_time  # noqa: E402


# --------------------------------------------------------------------------- ground truth
def load_ground_truth(path: str | Path) -> list[dict[str, Any]]:
    source = Path(path).expanduser()
    if not source.is_file():
        raise FileNotFoundError(f"Ground-truth file not found: {source}")
    scenarios, seen = [], set()
    for line_no, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            row = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{source.name}:{line_no} invalid JSON: {exc}") from exc
        if not isinstance(row, dict) or "_comment" in row:
            continue
        sid = str(row.get("scenario_id") or "").strip()
        if not sid:
            raise ValueError(f"{source.name}:{line_no} missing scenario_id")
        if sid in seen:
            raise ValueError(f"duplicate scenario_id {sid}")
        seen.add(sid)
        if not (parse_time(row.get("start")) and parse_time(row.get("end"))):
            raise ValueError(f"scenario {sid}: start/end must be valid UTC timestamps")
        row.setdefault("targets", [])
        row.setdefault("expect_incident", True)
        scenarios.append(row)
    if not scenarios:
        raise ValueError("No scenarios found in ground-truth file.")
    return scenarios


# --------------------------------------------------------------------------- matching
def _overlaps(g_first: str, g_last: str, s_start: str, s_end: str) -> bool:
    gf, gl = parse_time(g_first), parse_time(g_last)
    ss, se = parse_time(s_start), parse_time(s_end)
    if not (gf and gl and ss and se):
        return False
    return gf <= se and gl >= ss


def match_group(group: dict[str, Any], scenarios: list[dict[str, Any]]) -> str | None:
    """Return the scenario_id a group best matches, or None.

    Required: time overlap. Then attacker_ip (if set) and/or targets (if set) must
    match. Specificity = 2*ip_match + target_match; ties break to the earliest start.
    """
    ents = group.get("entities_json") or {}
    src = set(ents.get("src_ip") or [])
    targets = set(ents.get("targets") or [])
    best, best_key = None, None
    for s in scenarios:
        if not _overlaps(group.get("first_seen"), group.get("last_seen"), s["start"], s["end"]):
            continue
        ip = s.get("attacker_ip")
        s_targets = set(s.get("targets") or [])
        ip_match = bool(ip) and ip in src
        target_match = bool(s_targets) and bool(s_targets & targets)
        if ip and not ip_match and s_targets and not target_match:
            continue  # neither dimension matched a scenario that constrains both
        if ip and not ip_match and not s_targets:
            continue  # scenario keyed on attacker only, attacker absent
        if s_targets and not target_match and not ip:
            continue  # scenario keyed on target only, target absent
        if not ip and not s_targets:
            pass  # time-only scenario: overlap is enough
        key = (2 * ip_match + target_match, -(parse_time(s["start"]).timestamp()))
        if best_key is None or key > best_key:
            best, best_key = s["scenario_id"], key
    return best


# --------------------------------------------------------------------------- metrics
def pairwise_metrics(gt: dict[str, str], system: dict[str, str]) -> dict[str, Any]:
    """Pairwise precision/recall over the items present in both label maps.

    gt[item] = the cluster the item ought to be in; system[item] = the cluster it is in.
    Singletons must carry unique labels so "must stay separate" is expressed correctly.
    """
    items = sorted(set(gt) & set(system))
    tp = fp = fn = tn = 0
    for a, b in combinations(items, 2):
        same_gt = gt[a] == gt[b]
        same_sys = system[a] == system[b]
        if same_gt and same_sys:
            tp += 1
        elif same_gt and not same_sys:
            fn += 1
        elif not same_gt and same_sys:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"items": len(items), "pairs": tp + fp + fn + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}


def evaluate_correlation(groups: list[dict[str, Any]], memberships: dict[str, tuple[str, str]],
                         scenarios: list[dict[str, Any]]) -> dict[str, Any]:
    # A group belongs to an incident whether attached as member or context (both are
    # "correlated"); a benign group only counts as a false positive if it is a member.
    inc_of = {gid: inc for gid, (inc, _role) in memberships.items()}
    member_inc_of = {gid: inc for gid, (inc, role) in memberships.items() if role == "member"}
    stage_of = {g["group_id"]: (g.get("stage") or 0) for g in groups}
    assignment = {g["group_id"]: match_group(g, scenarios) for g in groups}
    matched = {gid: sid for gid, sid in assignment.items() if sid}
    attack_sids = {s["scenario_id"] for s in scenarios if s.get("expect_incident")}

    # Pairwise clustering quality. For an attack scenario, operational events (stage 0) that merely
    # happened during the window are not part of the attack, so they are excluded from its cluster;
    # otherwise they would count as "missed correlations". Benign scenarios keep every group (each
    # must stay on its own).
    gt_labels, sys_labels = {}, {}
    for gid, sid in matched.items():
        if sid in attack_sids:
            if stage_of.get(gid, 0) < 1:
                continue
            gt_labels[gid] = sid
        else:
            gt_labels[gid] = f"benign:{gid}"
        sys_labels[gid] = inc_of.get(gid) or f"none:{gid}"
    metrics = pairwise_metrics(gt_labels, sys_labels)

    # Detection recall: did each attack scenario produce at least one incident (was it detected at all)?
    attack_scenarios = [s for s in scenarios if s.get("expect_incident")]
    detected = 0
    for s in attack_scenarios:
        attack_groups = [g for g, v in matched.items() if v == s["scenario_id"] and stage_of.get(g, 0) >= 1]
        if any(inc_of.get(g) for g in attack_groups):
            detected += 1
    detection_recall = round(detected / len(attack_scenarios), 4) if attack_scenarios else 1.0

    # False merges: distinct attack scenarios sharing one incident.
    incident_scenarios: dict[str, set[str]] = {}
    for gid, sid in matched.items():
        inc = inc_of.get(gid)
        if inc and sid in attack_sids:
            incident_scenarios.setdefault(inc, set()).add(sid)
    false_merges = [{"incident_id": inc, "scenarios": sorted(sids)}
                    for inc, sids in incident_scenarios.items() if len(sids) > 1]

    # Per scenario outcome.
    per_scenario = []
    benign_false_positives = []
    for s in scenarios:
        sid = s["scenario_id"]
        gids = [g for g, v in matched.items() if v == sid]
        incs = sorted({inc_of[g] for g in gids if inc_of.get(g)})
        row = {"scenario_id": sid, "description": s.get("description", ""),
               "expect_incident": bool(s.get("expect_incident")), "groups_matched": len(gids),
               "system_incidents": incs}
        if s.get("expect_incident"):
            expected = int(s.get("expected_incidents", 1))
            row["outcome"] = ("ok" if len(incs) == expected else
                              "split" if len(incs) > expected else
                              "missed")  # len(incs) == 0
            row["groups_not_in_any_incident"] = sum(1 for g in gids if not inc_of.get(g))
        else:
            member_incs = sorted({member_inc_of[g] for g in gids if member_inc_of.get(g)})
            row["outcome"] = "ok" if not member_incs else "false_positive_incident"
            if member_incs:
                benign_false_positives.append({"scenario_id": sid, "incidents": member_incs})
        per_scenario.append(row)

    return {
        "groups_total": len(groups),
        "groups_matched_to_scenario": len(matched),
        "groups_unmatched": len(groups) - len(matched),
        "detection_recall": detection_recall,
        "attack_scenarios_detected": f"{detected}/{len(attack_scenarios)}",
        "pairwise": metrics,
        "false_merges": false_merges,
        "benign_false_positives": benign_false_positives,
        "per_scenario": per_scenario,
    }


def operational_metrics(store: Store) -> dict[str, Any]:
    runs = store.recent_runs(1000)
    timing: dict[str, dict[str, int]] = {}
    attempts = duplicates = 0
    for r in runs:
        stats = r.get("stats") or {}
        slot = timing.setdefault(r["kind"], {"runs": 0, "duration_ms": 0})
        slot["runs"] += 1
        slot["duration_ms"] += int(stats.get("duration_ms") or 0)
        if r["kind"] in ("ingest", "import"):
            attempts += int(stats.get("new_alerts") or 0) + int(stats.get("duplicates_skipped") or 0)
            duplicates += int(stats.get("duplicates_skipped") or 0)

    rows = store.conn.execute(
        "SELECT status, duration_ms, validation_json FROM analyses").fetchall()
    llm_ms = sorted(int(r["duration_ms"]) for r in rows if r["status"] == "success" and r["duration_ms"])
    kept = rejected = warnings = 0
    for r in rows:
        v = json.loads(r["validation_json"]) if r["validation_json"] else {}
        kept += int(v.get("kept_items") or 0)
        rejected += len(v.get("rejected") or [])
        warnings += len(v.get("warnings") or [])
    counts = store.summary()["counts"]
    analysed_incidents = store.conn.execute(
        "SELECT COUNT(DISTINCT incident_id) FROM analyses WHERE status = 'success'").fetchone()[0]

    return {
        "alerts_stored": counts["alerts"],
        "event_groups": counts["event_groups"],
        "incidents": counts["incidents"],
        "duplicate_processing": {
            "ingest_attempts": attempts, "duplicates_skipped": duplicates,
            "duplicate_rate": round(duplicates / attempts, 4) if attempts else 0.0},
        "llm": {
            "analyses": len(rows), "incidents_analysed": int(analysed_incidents),
            "calls_per_analysed_incident": round(len(rows) / analysed_incidents, 2) if analysed_incidents else 0,
            "inference_ms": {"count": len(llm_ms),
                             "min": llm_ms[0] if llm_ms else None,
                             "median": llm_ms[len(llm_ms) // 2] if llm_ms else None,
                             "max": llm_ms[-1] if llm_ms else None,
                             "total": sum(llm_ms)}},
        "validation": {"kept_items": kept, "rejected_items": rejected, "warnings": warnings},
        "pipeline_timing_ms": timing,
    }


def evaluate(store: Store, scenarios: list[dict[str, Any]]) -> dict[str, Any]:
    groups = store.list_groups()
    correlation = evaluate_correlation(groups, store.group_memberships(), scenarios)
    return {"scenarios": len(scenarios), "correlation": correlation,
            "operational": operational_metrics(store)}


# --------------------------------------------------------------------------- reporting
def _bar(value: float, width: int = 24) -> str:
    filled = round(max(0.0, min(1.0, value)) * width)
    return "#" * filled + "." * (width - filled)


def render(result: dict[str, Any]) -> str:
    c = result["correlation"]
    p = c["pairwise"]
    o = result["operational"]
    lines = [
        "=" * 70, "SOC COPILOT V6 - CORRELATION EVALUATION", "=" * 70,
        f"Scenarios: {result['scenarios']}   Event groups: {c['groups_total']} "
        f"(matched {c['groups_matched_to_scenario']}, unmatched {c['groups_unmatched']})",
        "",
        "DETECTION",
        f"  Attack campaigns detected: {c['attack_scenarios_detected']}  "
        f"(detection recall {c['detection_recall']:.3f})  {_bar(c['detection_recall'])}",
        "",
        "CORRELATION QUALITY (pairwise over attack groups; operational events excluded)",
        f"  Precision  {p['precision']:.3f}  {_bar(p['precision'])}",
        f"  Recall     {p['recall']:.3f}  {_bar(p['recall'])}",
        f"  F1         {p['f1']:.3f}",
        f"  pairs TP={p['tp']} FP={p['fp']} FN={p['fn']} TN={p['tn']}",
        "",
        f"FALSE MERGES (unrelated attacks combined): {len(c['false_merges'])}",
    ]
    for fm in c["false_merges"]:
        lines.append(f"  - {fm['incident_id']}: {', '.join(fm['scenarios'])}")
    lines.append(f"BENIGN FALSE POSITIVES (benign activity -> incident): {len(c['benign_false_positives'])}")
    for bf in c["benign_false_positives"]:
        lines.append(f"  - {bf['scenario_id']}: {', '.join(bf['incidents'])}")

    lines += ["", "PER-SCENARIO OUTCOME", f"  {'scenario':<26}{'expect':<11}{'groups':<8}{'incidents':<11}outcome"]
    for s in c["per_scenario"]:
        lines.append(f"  {s['scenario_id']:<26}{('incident' if s['expect_incident'] else 'none'):<11}"
                     f"{s['groups_matched']:<8}{len(s['system_incidents']):<11}{s['outcome']}")

    dp = o["duplicate_processing"]
    llm = o["llm"]
    inf = llm["inference_ms"]
    lines += [
        "", "OPERATIONAL",
        f"  Alerts stored {o['alerts_stored']}   groups {o['event_groups']}   incidents {o['incidents']}",
        f"  Duplicate processing: {dp['duplicates_skipped']}/{dp['ingest_attempts']} "
        f"ingest attempts skipped (rate {dp['duplicate_rate']:.3f})",
        f"  LLM: {llm['analyses']} analysis/analyses for {llm['incidents_analysed']} incident(s) "
        f"({llm['calls_per_analysed_incident']} per incident)",
    ]
    if inf["count"]:
        lines.append(f"  LLM inference ms: min {inf['min']} / median {inf['median']} / max {inf['max']} "
                     f"(total {inf['total']})")
    v = o["validation"]
    lines.append(f"  Validation: kept {v['kept_items']}, rejected {v['rejected_items']}, warnings {v['warnings']}")
    lines.append("  Pipeline time (ms): " + ", ".join(
        f"{k} {d['duration_ms']}" for k, d in o["pipeline_timing_ms"].items()) or "  Pipeline time: -")
    lines.append("=" * 70)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", required=True, help="V6 SQLite store (read-only)")
    parser.add_argument("--ground-truth", default=str(Path(__file__).resolve().parent / "ground_truth.jsonl"))
    parser.add_argument("--json", help="Also write the full result as JSON to this path")
    args = parser.parse_args(argv)
    try:
        scenarios = load_ground_truth(args.ground_truth)
        with Store(Path(args.db).expanduser()) as store:
            result = evaluate(store, scenarios)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Evaluation failed: {exc}", file=sys.stderr)
        return 2
    print(render(result))
    if args.json:
        Path(args.json).expanduser().write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nFull result written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
