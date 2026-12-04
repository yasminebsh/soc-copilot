#!/usr/bin/env python3
"""Normalize the official MITRE ATT&CK Enterprise STIX bundle to JSONL.

This replaces the fragile first-external-reference extraction in the reference
script. It is deliberately local/lightweight: no ChromaDB or embedding model is
required. The output can be indexed by mitre_rag.py.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

MITRE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
CITATION_RE = re.compile(r"\(Citation:[^)]*\)")


def clean_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    value = CITATION_RE.sub("", value)
    return re.sub(r"\s+", " ", value).strip()


def extract_techniques(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract only active Enterprise ATT&CK technique attack-patterns."""
    output: list[dict[str, Any]] = []
    seen: set[str] = set()

    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        ext_id = None
        external_url = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ext_id = str(ref["external_id"]).strip().upper()
                external_url = ref.get("url")
                break
        if not ext_id or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", ext_id):
            continue
        if ext_id in seen:
            continue
        seen.add(ext_id)

        tactics = sorted({
            str(phase.get("phase_name", "")).strip()
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name")
        })
        technique = {
            "id": ext_id,
            "name": clean_text(obj.get("name")) or ext_id,
            "description": clean_text(obj.get("description")),
            "detection": clean_text(obj.get("x_mitre_detection")),
            "tactics": tactics,
            "platforms": sorted(set(obj.get("x_mitre_platforms") or [])),
            "data_sources": sorted(set(obj.get("x_mitre_data_sources") or [])),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique", "." in ext_id)),
            "stix_id": obj.get("id"),
            "url": external_url,
        }
        # Include the procedure examples where available; these help retrieval,
        # but the LLM must still treat a retrieved technique as a candidate.
        examples = []
        for example in obj.get("x_mitre_system_requirements", []) or []:
            if isinstance(example, str):
                examples.append(clean_text(example))
        technique["search_text"] = "\n".join(filter(None, [
            f"Technique {ext_id}: {technique['name']}",
            "Tactics: " + ", ".join(tactics),
            "Platforms: " + ", ".join(technique["platforms"]),
            "Data sources: " + ", ".join(technique["data_sources"]),
            "Description: " + technique["description"],
            "Detection: " + technique["detection"],
        ]))
        output.append(technique)

    return sorted(output, key=lambda item: item["id"])


def load_bundle(source: Path, download: bool = False) -> dict[str, Any]:
    if download:
        request = urllib.request.Request(
            MITRE_URL,
            headers={"User-Agent": "SOC-Copilot-MITRE-Ingest/1.0"},
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read()
        # Save the downloaded source atomically, retaining an auditable local copy.
        source.parent.mkdir(parents=True, exist_ok=True)
        temp_source = source.with_suffix(source.suffix + ".tmp")
        temp_source.write_bytes(raw)
        temp_source.replace(source)
    if not source.is_file():
        raise FileNotFoundError(
            f"MITRE STIX file not found: {source}. Put enterprise-attack.json beside this script "
            "or run with --download."
        )
    return json.loads(source.read_text(encoding="utf-8"))


def write_jsonl(records: list[dict[str, Any]], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_suffix(destination.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    tmp.replace(destination)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default="enterprise-attack.json", help="Local MITRE STIX bundle")
    parser.add_argument("--output", default="mitre_techniques.jsonl", help="Normalized JSONL output")
    parser.add_argument("--download", action="store_true", help="Download the latest Enterprise STIX bundle first")
    args = parser.parse_args()

    try:
        source = Path(args.source).expanduser().resolve()
        bundle = load_bundle(source, download=args.download)
        techniques = extract_techniques(bundle)
        if not techniques:
            raise ValueError("No active Enterprise ATT&CK techniques were extracted.")
        output = Path(args.output).expanduser().resolve()
        write_jsonl(techniques, output)
        print(f"STIX objects: {len(bundle.get('objects', []))}")
        print(f"Active Enterprise techniques: {len(techniques)}")
        print(f"Output: {output}")
        return 0
    except Exception as exc:
        print(f"MITRE ingestion failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
