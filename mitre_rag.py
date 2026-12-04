#!/usr/bin/env python3
"""Lightweight MITRE ATT&CK retrieval for SOC Copilot V5.

BM25 returns unconfirmed candidates only. Platform filtering is strict when
--platform is supplied. SCA compliance/remediation metadata is kept out of the
behavior query so it cannot dominate retrieval.
"""
from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

TOKEN_RE = re.compile(r"T\d{4}(?:\.\d{3})?|[a-zA-Z][a-zA-Z0-9_-]{1,}|\d{2,}", re.I)
STOPWORDS = set("""
a an the and or for with from this that was were are has have had into when where what which
then than not but its their they system systems event events alert alerts detected detection
status changed change new old host machine ubuntu linux debian package packages dpkg service
services file files result results check checks rule rules level occurrence occurrences data
full_log timestamp agent mode profiles profile ensure all follow may used use using one two
three une des les dans pour avec sur par est sont ete niveau alerte de du la le un une et en
configuration configure configured failed failure failuree failuree application applications
""".split())

# Fields that describe a behavior/event. Do not turn policy metadata, remediation
# instructions, SCA compliance references, or scan identifiers into attack evidence.
BEHAVIOR_KEYS = {
    "file", "path", "process", "process_name", "parent_process", "command", "cmd",
    "user", "username", "srcip", "dstip", "srcport", "dstport", "protocol", "url",
    "domain", "service", "service_name", "action", "status", "package", "registry",
    "sha256", "md5", "event_id", "syscall", "syscheck", "title", "description", "result",
}
EXCLUDED_KEYS = {
    "remediation", "rationale", "compliance", "mitre_techniques", "mitre_tactics",
    "scan_id", "policy", "cis", "pci_dss_v3", "pci_dss_v4", "hipaa", "nist_sp_800-53",
}
MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)


def normalize_token(token: str) -> str:
    token = token.lower()
    if re.fullmatch(r"t\d{4}(?:\.\d{3})?", token):
        return token
    if len(token) > 6 and token.endswith("ing"):
        token = token[:-3]
        if len(token) > 3 and token[-1] == token[-2] and token[-1] != "s":
            token = token[:-1]
    elif len(token) > 5 and token.endswith("ed"):
        token = token[:-2]
    elif len(token) > 5 and token.endswith("es"):
        token = token[:-2]
    elif len(token) > 4 and token.endswith("s"):
        token = token[:-1]
    return token


def tokenize(text: str) -> list[str]:
    return [t for t in (normalize_token(m.group(0)) for m in TOKEN_RE.finditer(text or ""))
            if len(t) > 2 and t not in STOPWORDS]


def _get_mitre_ids(alert: dict[str, Any]) -> list[str]:
    mitre = alert.get("mitre") or {}
    raw = mitre.get("id", []) if isinstance(mitre, dict) else []
    if isinstance(raw, str):
        raw = [raw]
    return [str(x).strip().upper() for x in raw if x]


def extract_sca_compliance_refs(alert: dict[str, Any]) -> list[str]:
    """Return SCA MITRE IDs separately; these are compliance references, not detections."""
    data = alert.get("data") or {}
    sca = data.get("sca") if isinstance(data, dict) else None
    check = (sca or {}).get("check") if isinstance(sca, dict) else None
    compliance = (check or {}).get("compliance") if isinstance(check, dict) else None
    values = []
    if isinstance(compliance, dict):
        values.append(compliance.get("mitre_techniques", ""))
    elif compliance:
        values.append(compliance)
    refs: list[str] = []
    for value in values:
        refs.extend(MITRE_ID_RE.findall(str(value)))
    return sorted(set(x.upper() for x in refs))


def _event_data_terms(data: Any, parent_key: str = "") -> list[str]:
    terms: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            key_l = str(key).lower()
            if key_l in EXCLUDED_KEYS or any(x in key_l for x in ("remediation", "compliance", "rationale")):
                continue
            if key_l == "sca" and isinstance(value, dict):
                check = value.get("check") or {}
                if isinstance(check, dict):
                    # The check title/description/result are the observed control result.
                    for subkey in ("title", "description", "result"):
                        subvalue = check.get(subkey)
                        if isinstance(subvalue, (str, int, float)) and subvalue:
                            terms.append(str(subvalue))
                continue
            if isinstance(value, (dict, list)):
                terms.extend(_event_data_terms(value, key_l))
            elif isinstance(value, (str, int, float, bool)) and value is not None:
                # Include the value; include its key only when it is a behavior-specific field.
                if key_l in BEHAVIOR_KEYS:
                    terms.append(str(key))
                terms.append(str(value))
    elif isinstance(data, list):
        for item in data:
            terms.extend(_event_data_terms(item, parent_key))
    return terms


def build_alert_query(alert: dict[str, Any]) -> str:
    """Build a deduplicated behavior-focused query; never include remediation text."""
    parts: list[str] = []
    description = str(alert.get("description") or "").strip()
    if description:
        parts.append(description)
    parts.extend(_event_data_terms(alert.get("data") or {}))
    full_log = str(alert.get("full_log") or "").strip()
    if full_log:
        # Avoid repeated description prefix if full_log starts with it.
        if description and full_log.lower().startswith(description.lower()):
            full_log = full_log[len(description):].strip(" :\n")
        parts.append(full_log[:1800])
    parts.extend(_get_mitre_ids(alert))
    # Stable de-duplication of whole source fields (not tokens) to avoid artificial BM25 boosts.
    deduped = list(dict.fromkeys(p for p in parts if p))
    return " ".join(deduped).strip()


def load_techniques(path: str | Path) -> list[dict[str, Any]]:
    source = Path(path).expanduser()
    if not source.is_file():
        raise FileNotFoundError(f"MITRE knowledge file not found: {source}")
    raw = source.read_text(encoding="utf-8")
    if not raw.strip():
        raise ValueError(f"MITRE knowledge file is empty: {source}")
    if raw.lstrip().startswith("{") and '"objects"' in raw[:3000]:
        from mitre_ingest import extract_techniques
        bundle = json.loads(raw)
        records = extract_techniques(bundle)
    else:
        records = []
        for line_no, line in enumerate(raw.splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at line {line_no}: {exc}") from exc
            if row.get("id") and row.get("name"):
                records.append(row)
    if not records:
        raise ValueError("No valid MITRE technique records found.")
    # Keep only active-looking records with usable platform metadata.
    cleaned = []
    seen = set()
    for row in records:
        tid = str(row.get("id", "")).upper()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        row = dict(row)
        row["id"] = tid
        row.setdefault("tactics", [])
        row.setdefault("platforms", [])
        row.setdefault("description", "")
        row.setdefault("detection", "")
        row["search_text"] = " ".join([
            tid, str(row.get("name", "")), str(row.get("description", "")),
            str(row.get("detection", "")), " ".join(map(str, row.get("tactics", []))),
            " ".join(map(str, row.get("platforms", []))),
            " ".join(map(str, row.get("data_sources", []))),
        ])
        cleaned.append(row)
    return cleaned


class MitreRAG:
    def __init__(self, knowledge_path: str | Path):
        self.knowledge_path = str(knowledge_path)
        self.records = load_techniques(knowledge_path)
        self.doc_freq: Counter[str] = Counter()
        self.term_freqs: list[Counter[str]] = []
        self.doc_lengths: list[int] = []
        self.id_to_record: dict[str, dict[str, Any]] = {}
        for record in self.records:
            tid = record["id"]
            self.id_to_record[tid] = record
            terms = tokenize(record["search_text"])
            tf = Counter(terms)
            self.term_freqs.append(tf)
            self.doc_lengths.append(len(terms))
            self.doc_freq.update(tf.keys())
        self.avgdl = sum(self.doc_lengths) / len(self.doc_lengths) if self.doc_lengths else 0.0

    def validate_ids(self, ids: Iterable[Any]) -> tuple[list[dict[str, Any]], list[str]]:
        valid, invalid = [], []
        for raw_id in ids:
            tid = str(raw_id).strip().upper()
            record = self.id_to_record.get(tid)
            if record:
                valid.append({"id": tid, "name": record["name"],
                              "tactics": record.get("tactics", []),
                              "platforms": record.get("platforms", []),
                              "description": str(record.get("description", ""))[:650],
                              "status": "source_mapping_only_unconfirmed"})
            else:
                invalid.append(tid)
        return valid, invalid

    def search(self, query: str, top_k: int = 3, platform: str | None = "Linux",
               min_score: float = 2.5, min_matched_terms: int = 2) -> list[dict[str, Any]]:
        q_tokens = tokenize(query)
        if not q_tokens:
            return []
        q_counts = Counter(q_tokens)
        n_docs = len(self.records)
        k1, b = 1.5, 0.75
        ranked = []
        for idx, record in enumerate(self.records):
            platforms = [str(x).strip().lower() for x in record.get("platforms", [])]
            if platform and platforms and platform.lower() not in platforms:
                continue  # Hard filter: incompatible platforms are not returned.
            tf = self.term_freqs[idx]
            matched = [term for term in q_counts if tf.get(term, 0) > 0]
            if len(matched) < min_matched_terms:
                continue
            score = 0.0
            dl = self.doc_lengths[idx] or 1
            for term, qf in q_counts.items():
                freq = tf.get(term, 0)
                if not freq:
                    continue
                df = self.doc_freq.get(term, 0)
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                denom = freq + k1 * (1.0 - b + b * dl / (self.avgdl or 1.0))
                score += idf * (freq * (k1 + 1.0) / denom) * min(qf, 2)
            if score < min_score:
                continue
            rank_index = score / (score + 10.0)  # Ranking indicator, not a probability.
            ranked.append({
                "id": record["id"], "name": record["name"],
                "tactics": record.get("tactics", []), "platforms": record.get("platforms", []),
                "description": str(record.get("description", ""))[:650],
                "detection": str(record.get("detection", ""))[:400],
                "bm25_score": round(score, 4), "relevance_index": round(rank_index, 4),
                "matched_terms": matched[:10], "platform_match": True if platform and platforms else None,
                "mapping_status": "candidate_unconfirmed", "source": "local_bm25",
            })
        ranked.sort(key=lambda item: item["bm25_score"], reverse=True)
        return ranked[:max(1, min(int(top_k), 10))]

    def retrieve_for_alert(self, alert: dict[str, Any], platform: str | None = "Linux",
                           top_k: int = 3, min_score: float = 2.5) -> dict[str, Any]:
        valid, invalid = self.validate_ids(_get_mitre_ids(alert))
        sca_refs = extract_sca_compliance_refs(alert)
        valid_sca, invalid_sca = self.validate_ids(sca_refs)
        query = build_alert_query(alert)
        candidates = self.search(query, top_k=top_k, platform=platform, min_score=min_score)
        status = "source_ids_present_unconfirmed" if valid else (
            "candidates_found_unconfirmed" if candidates else "no_candidate_above_threshold")
        return {
            "status": status,
            "query": query[:1200],
            "platform_filter": platform,
            "source_mitre_ids": valid,
            "invalid_source_mitre_ids": invalid,
            "sca_compliance_references": valid_sca,
            "invalid_sca_references": invalid_sca,
            "candidates": candidates,
            "warning": "BM25 output is retrieval only, not proof of an attack. SCA references are compliance mappings, not detected behavior.",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knowledge", default="mitre_techniques.jsonl")
    parser.add_argument("--alert-file")
    parser.add_argument("--query")
    parser.add_argument("--platform", default="Linux")
    parser.add_argument("--top-k", type=int, default=3)
    parser.add_argument("--min-score", type=float, default=2.5)
    args = parser.parse_args()
    rag = MitreRAG(args.knowledge)
    if args.alert_file:
        results = []
        for line_no, line in enumerate(Path(args.alert_file).read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                row = json.loads(line)
                alert = row.get("alert", row)
                result = rag.retrieve_for_alert(alert, args.platform, args.top_k, args.min_score)
                results.append({"line": line_no, "rule_id": alert.get("rule_id"), "mitre_rag": result})
    elif args.query:
        results = rag.search(args.query, args.top_k, args.platform, args.min_score)
    else:
        parser.error("Provide --alert-file or --query")
    print(json.dumps({"technique_count": len(rag.records), "results": results}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
