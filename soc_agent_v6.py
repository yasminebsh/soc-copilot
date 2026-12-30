#!/usr/bin/env python3
"""SOC Copilot V6 - command line entry point.

Commands:
  ingest        Fetch alerts from the Wazuh Indexer into the V6 store (paginated, checkpointed).
  import-jsonl  Import alerts.json lines, Indexer hits or V5 analysis files (offline replay).
  group         Extract entities, classify behaviour, group similar alerts (incremental).
  correlate     Correlate groups into incidents with scored, explained decisions.
  incident      List incidents, or explain one (timeline + correlation reasons).
  analyze       One LLM interpretation per incident version (cached, validated).
  report        Analyst report for an incident (AI if up to date, otherwise deterministic).
  status        Show store contents, checkpoint and recent runs.

Later phases add: correlate, analyze.
"""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
from pathlib import Path

from behavior import DEFAULT_CONFIG, BehaviorModel
from entities import DEFAULT_ASSETS, load_asset_map, load_excluded_targets
from correlation import CorrelationEngine, CorrelationSettings
from grouping import DEFAULT_WINDOW_MINUTES, run_grouping
from incident_store import Store
from ingest import IndexerClient, import_jsonl, run_ingest

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB = os.getenv("SOC_V6_DB", str(BASE_DIR / "data" / "soc_v6.db"))
DEFAULT_LOG = os.getenv("SOC_V6_LOG", str(BASE_DIR / "data" / "logs" / "soc_v6.log"))


def _env_bool(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).lower() in ("1", "true", "yes")


def configure_logging(level: str, log_file: str) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if log_file:
        Path(log_file).expanduser().parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(Path(log_file).expanduser(), encoding="utf-8"))
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        handlers=handlers)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", default=DEFAULT_DB, help="SQLite store path")
    parser.add_argument("--log-level", default=os.getenv("SOC_LOG_LEVEL", "INFO"))
    parser.add_argument("--log-file", default=DEFAULT_LOG, help="Log file ('' disables file logging)")
    sub = parser.add_subparsers(dest="command", required=True)

    ing = sub.add_parser("ingest", help="Fetch alerts from the Wazuh Indexer")
    ing.add_argument("--indexer-url", default=os.getenv("WAZUH_INDEXER_URL", "https://127.0.0.1:9200"))
    ing.add_argument("--index-pattern", default=os.getenv("WAZUH_INDEX_PATTERN", "wazuh-alerts-*"))
    # Least-privilege by default: a read-only account scoped to wazuh-alerts-*, not admin.
    ing.add_argument("--indexer-user", default=os.getenv("WAZUH_INDEXER_USER", "soc_readonly"))
    ing.add_argument("--verify-tls", action="store_true", default=_env_bool("WAZUH_VERIFY_TLS"),
                     help="Verify the Indexer TLS certificate against the system CA bundle")
    ing.add_argument("--ca-cert", default=os.getenv("WAZUH_INDEXER_CA", ""),
                     help="Path to the Indexer root CA (e.g. /etc/wazuh-indexer/certs/root-ca.pem); "
                          "verifies a self-signed certificate against this CA")
    ing.add_argument("--hours", type=int, default=24,
                     help="Lookback used when there is no checkpoint (or with --ignore-checkpoint)")
    ing.add_argument("--ignore-checkpoint", action="store_true",
                     help="Fetch the last --hours regardless of the checkpoint (duplicates are skipped)")
    ing.add_argument("--min-level", type=int, default=3,
                     help="Minimum rule level. Default 3: auth successes/sessions (5501, 5715) are "
                          "level 3 and are needed to correlate brute force -> login.")
    ing.add_argument("--page-size", type=int, default=500)
    ing.add_argument("--max-alerts", type=int, default=20_000,
                     help="Cap per run; the remainder is fetched by the next run, never dropped")
    ing.add_argument("--overlap-minutes", type=int, default=2,
                     help="Re-read this margin before the checkpoint to catch late-indexed alerts")
    ing.add_argument("--include-syscheck", action="store_true")
    ing.add_argument("--exclude-rules", default=os.getenv("EXCLUDE_RULES", ""),
                     help="Comma-separated rule IDs to exclude")

    imp = sub.add_parser("import-jsonl", help="Import JSONL alerts for offline replay")
    imp.add_argument("files", nargs="+")
    imp.add_argument("--min-level", type=int, default=0)

    grp = sub.add_parser("group", help="Extract entities, classify behaviour and group stored alerts")
    grp.add_argument("--window-minutes", type=int, default=DEFAULT_WINDOW_MINUTES,
                     help="Quiet gap that starts a new group (V5 value: 5)")
    grp.add_argument("--config", default=str(DEFAULT_CONFIG), help="Behaviour mapping JSON")
    grp.add_argument("--assets", default=str(DEFAULT_ASSETS),
                     help="IP -> host-name map so network-sensor alerts resolve to a host")
    grp.add_argument("--rebuild", action="store_true",
                     help="Drop existing groups first (after editing the behaviour or asset mapping)")

    cor = sub.add_parser("correlate", help="Correlate new/updated groups into incidents (deterministic)")
    cor.add_argument("--config", default=str(DEFAULT_CONFIG), help="Behaviour mapping JSON")
    cor.add_argument("--assets", default=str(DEFAULT_ASSETS),
                     help="Asset map; its infrastructure/attackers lists are excluded as incident targets")
    cor.add_argument("--timeout-minutes", type=int, default=CorrelationSettings.incident_timeout_minutes)
    cor.add_argument("--context-minutes", type=int, default=CorrelationSettings.context_window_minutes)
    cor.add_argument("--join-threshold", type=int, default=CorrelationSettings.join_threshold)
    cor.add_argument("--link-threshold", type=int, default=CorrelationSettings.link_threshold)
    cor.add_argument("--reset", action="store_true",
                     help="Delete incidents/decisions first and replay correlation (refused after analyst actions)")

    inc = sub.add_parser("incident", help="List incidents, or explain one incident")
    inc.add_argument("incident_id", nargs="?")
    inc.add_argument("--json", action="store_true", help="Raw JSON instead of text")

    ana = sub.add_parser("analyze", help="Incident-level LLM analysis (cached per incident version)")
    ana.add_argument("incident_ids", nargs="*", help="Default: every incident at stage >= --min-stage "
                                                     "without an analysis of its current content")
    ana.add_argument("--ollama-url", default=os.getenv("OLLAMA_URL", "http://192.168.114.1:11434/api/chat"))
    ana.add_argument("--model", default=os.getenv("MODEL", "qwen2.5:7b"))
    ana.add_argument("--ollama-timeout", type=int, default=1200)
    ana.add_argument("--min-stage", type=int, default=2)
    ana.add_argument("--max-incidents", type=int, default=10)
    ana.add_argument("--force", action="store_true", help="Re-analyse even if a cached analysis exists")
    ana.add_argument("--language", default=os.getenv("SOC_LANGUAGE", "fr"), choices=["fr", "en"])
    ana.add_argument("--platform", default="Linux", help="MITRE platform filter; '' disables")
    ana.add_argument("--knowledge", default=str(BASE_DIR / "mitre_techniques.jsonl"))

    rep = sub.add_parser("report", help="Analyst report for one incident (AI if current, else deterministic)")
    rep.add_argument("incident_id")
    rep.add_argument("--json", action="store_true")
    rep.add_argument("--pdf", help="Write the report as a PDF to this path (needs fpdf2)")
    rep.add_argument("--platform", default="Linux")
    rep.add_argument("--knowledge", default=str(BASE_DIR / "mitre_techniques.jsonl"))

    sub.add_parser("status", help="Show store summary")
    return parser


def cmd_ingest(args: argparse.Namespace, store: Store) -> int:
    if args.hours < 1 or args.page_size < 1 or args.max_alerts < 1 or args.min_level < 0:
        print("Invalid limits: hours, page-size, max-alerts must be >= 1; min-level >= 0.", file=sys.stderr)
        return 2
    password = os.getenv("WAZUH_INDEXER_PASSWORD") or getpass.getpass("Mot de passe Indexer : ")
    client = IndexerClient(args.indexer_url, args.index_pattern, args.indexer_user, password,
                           verify_tls=args.verify_tls, ca_cert=(args.ca_cert or None))
    stats = run_ingest(
        store, client, hours=args.hours, min_level=args.min_level, page_size=args.page_size,
        max_alerts=args.max_alerts, overlap_minutes=args.overlap_minutes,
        include_syscheck=args.include_syscheck,
        exclude_rules=[x.strip() for x in args.exclude_rules.split(",") if x.strip()],
        ignore_checkpoint=args.ignore_checkpoint,
    )
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return 0


def cmd_import(args: argparse.Namespace, store: Store) -> int:
    results = [import_jsonl(store, path, args.min_level) for path in args.files]
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


def cmd_group(args: argparse.Namespace, store: Store) -> int:
    if args.window_minutes < 1:
        print("--window-minutes must be >= 1", file=sys.stderr)
        return 2
    model = BehaviorModel(args.config)
    asset_map = load_asset_map(args.assets)
    result = {}
    if args.rebuild:
        result["groups_removed"] = store.rebuild_groups()
    result.update(run_grouping(store, model, args.window_minutes, asset_map))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_correlate(args: argparse.Namespace, store: Store) -> int:
    if args.link_threshold > args.join_threshold or args.timeout_minutes < 1:
        print("Need link-threshold <= join-threshold and timeout-minutes >= 1.", file=sys.stderr)
        return 2
    settings = CorrelationSettings(args.timeout_minutes, args.context_minutes, args.join_threshold,
                                   args.link_threshold)
    result: dict = {}
    if args.reset:
        result["incidents_removed"] = store.reset_incidents()
    if store.summary()["ungrouped_alerts"]:
        print("Note: some alerts are not grouped yet; run 'group' first.", file=sys.stderr)
    excluded = load_excluded_targets(args.assets)
    result.update(CorrelationEngine(store, BehaviorModel(args.config), settings, excluded).run())
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _explain_incident(store: Store, incident_id: str) -> str:
    inc = store.get_incident(incident_id)
    if inc is None:
        raise ValueError(f"Unknown incident {incident_id}")
    ents = inc["entities_json"] or {}
    basis = inc["severity_basis_json"] or {}
    lines = [
        f"{inc['incident_id']}  [{inc['severity']} | confidence {inc['confidence']} | {inc['status']} | v{inc['version']}]",
        f"  {inc['title']}",
        f"  {inc['first_seen']} -> {inc['last_seen']}   alerts: {ents.get('alert_count')}",
        f"  target: {inc['primary_target']}   source: {inc['suspected_source']}   tools: {ents.get('tools')}",
        f"  users attempted: {ents.get('attempted_users')}   compromised: {ents.get('compromised_users')}",
        f"  severity basis: {'; '.join(basis.get('basis', []))}",
        f"  confidence basis: {basis.get('confidence_basis')}",
        f"  Wazuh MITRE mapping (unconfirmed): {ents.get('wazuh_mitre_ids')}",
        "", "  TIMELINE (event groups)",
    ]
    members = sorted(store.incident_members(incident_id), key=lambda m: m["group"]["first_seen"] or "")
    for m in members:
        g = m["group"]
        score = "seed" if m["score"] is None and m["role"] == "member" else (
            "context" if m["role"] == "context" else f"score {m['score']:.0f}")
        lines.append(f"  {g['first_seen'][:19]}Z  x{g['alert_count']:<4} {g['behavior_class']:<20} "
                     f"rule {g['rule_id']:<6} {str(g['description'])[:50]:<50} [{score}]")
        for r in m["reasons"]:
            if r.get("points") or r.get("dimension") in ("seed", "context"):
                lines.append(f"      - {r['dimension']}: +{r['points']} {r['text']}")
    links = store.incident_links(incident_id)
    if links:
        lines += ["", "  RELATED INCIDENTS (not merged)"]
        for link in links:
            other = link["related_incident_id"] if link["incident_id"] == incident_id else link["incident_id"]
            lines.append(f"  {link['link_type']}: {other} (score {link['score']})")
    return "\n".join(lines)


def cmd_incident(args: argparse.Namespace, store: Store) -> int:
    if args.incident_id:
        if args.json:
            payload = {"incident": store.get_incident(args.incident_id),
                       "members": store.incident_members(args.incident_id),
                       "links": store.incident_links(args.incident_id)}
            print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
        else:
            print(_explain_incident(store, args.incident_id))
        return 0
    for inc in store.load_incidents():
        print(f"{inc['incident_id']}  {inc['severity']:<8} {inc['confidence']:<6} {inc['status']:<9} "
              f"{inc['first_seen'][:19]}  {inc['title']}")
    return 0


def _rag(path: str):
    from mitre_rag import MitreRAG
    return MitreRAG(path)


def cmd_analyze(args: argparse.Namespace, store: Store) -> int:
    from incident_analysis import OllamaClient, run_analysis
    llm = OllamaClient(args.ollama_url, args.model, timeout=args.ollama_timeout)
    stats = run_analysis(store, llm, _rag(args.knowledge), incident_ids=args.incident_ids or None,
                         min_stage=args.min_stage, max_incidents=args.max_incidents, force=args.force,
                         language=args.language, platform=args.platform or None)
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return 0 if not stats["errors"] else 1


def cmd_report(args: argparse.Namespace, store: Store) -> int:
    from incident_analysis import current_report
    from report_builder import render_text
    report = current_report(store, args.incident_id, _rag(args.knowledge), args.platform or None)
    if args.pdf:
        from report_pdf import report_to_pdf
        report_to_pdf(report, args.pdf)
        print(f"PDF written to {args.pdf}")
        return 0
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else render_text(report))
    return 0


def cmd_status(_: argparse.Namespace, store: Store) -> int:
    print(json.dumps(store.summary(), ensure_ascii=False, indent=2, default=str))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level, args.log_file)
    commands = {"ingest": cmd_ingest, "import-jsonl": cmd_import, "group": cmd_group,
                "correlate": cmd_correlate, "incident": cmd_incident, "analyze": cmd_analyze,
                "report": cmd_report, "status": cmd_status}
    try:
        with Store(Path(args.db).expanduser()) as store:
            return commands[args.command](args, store)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        logging.getLogger("soc").error("SOC Copilot V6 failed: %s", exc)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
