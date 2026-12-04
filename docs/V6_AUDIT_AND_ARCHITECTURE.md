# SOC Copilot — V5 Audit and V6 Architecture Proposal

Status: **proposal, awaiting approval**. Nothing in `pfa-soc-v5/` has been modified.
Audited: `soc_agent_v5.py`, `soc_guardrails.py`, `mitre_rag.py`, `mitre_ingest.py`, `dashboard/app.py`,
`changes.diff`, `README.md`, and the three result files (`analyses_v5.jsonl` 5 rows,
`analyses_v5_replay.jsonl` 10 rows, `analyses_v5_live_tests.jsonl` 62 rows).

---

## Part 1 — Audit of V5

### 1.1 What each file actually does

| File | Real behaviour |
|---|---|
| `soc_agent_v5.py` | CLI orchestrator. One `_search` request to the Indexer (`size=max_hits`, default 500, sorted by `rule.level` desc then `timestamp` desc, syscheck excluded). Normalizes each hit, groups them, keeps the top `max_groups` (default **5**), skips keys already in the results file, then per group: BM25 retrieval → one Ollama call (JSON-schema output) → `validate_verdict` → append one JSONL record. Alternative input: `--input-jsonl` replays alerts from a previous results file (no grouping in that path). |
| `soc_guardrails.py` | Deterministic post-checks. `validate_evidence` accepts an evidence string only if it equals a leaf value of the alert, or is a verbatim excerpt of `full_log`/`description` (metadata such as agent, timestamp, rule_id is excluded). `validate_mitre_assessment` keeps only IDs that were in the Wazuh mapping or BM25 candidates, always as *unconfirmed*, and drops items the model itself marked `supported=false`. `severity_review` applies keyword-based advisory ceilings (dpkg, netstat, systemd, SCA). Also holds `SYSTEM_PROMPT_ADDENDUM` and the MITRE prompt-context builder. |
| `mitre_rag.py` | In-memory BM25 (k1=1.5, b=0.75) over the 706 techniques. Builds a "behaviour query" from description + selected `data` values + `full_log[:1800]` + Wazuh MITRE IDs, excludes SCA remediation/compliance text, strict platform filter (default Linux), `min_score=2.5`, `min_matched_terms=2`, top 3. Also validates Wazuh-supplied MITRE IDs against the KB and separates SCA compliance references. |
| `mitre_ingest.py` | Offline, one-shot: STIX bundle → `mitre_techniques.jsonl` (active, non-revoked techniques, citations stripped). Fine as is. |
| `dashboard/app.py` | Streamlit, alert-centric. Reads one results JSONL; pages Overview / Alert Explorer / AI Analysis / MITRE Mapping / Evidence Validation / History. Can launch `soc_agent_v5.py` as a blocking subprocess (up to 60 min). The AI Analysis page shows the verdict as raw `st.json`. |
| `changes.diff` | The last V5 patch: time-window group splitting, `supported` flag, metadata exclusion from evidence, prompt stripping of SCA text. Already applied to the current files. |

Housekeeping findings:
- The parent `soc/` folder contains byte-identical copies of `soc_agent_v5.py`, `soc_guardrails.py`, `analyses_v5.jsonl`, `changes.diff`, `dashboard/app.py`. Risk of editing the wrong copy. `pfa-soc-v5/` is treated as the reference.
- The README mentions `tests/test_v5_pipeline.py` and `requirements.txt`; **neither exists in this folder** (probably only on the VM).
- `app_backup.py`, `soc_guardrails.py.bak` are stale copies.
- Python is not installed on the Windows host; the pipeline evidently runs on the Ubuntu VM hosting the Wazuh manager (`wazuh-manager`).
- Ollama on the host currently has `llama3.2:3b` and `qwen2.5:7b`. **All 75 stored analyses were produced by `llama3.2:3b`** (V5 default).

### 1.2 Data flow

```
Indexer _search (1 request, ≤500 hits, level-desc)
  └─ normalize_alert()  → flat dict {timestamp, agent, agent_id, rule_id, rule_level, description,
  │                                  mitre, data, full_log, occurrences, first_seen, last_seen, manager}
  │                       (Wazuh alert `id`, `_id`, `rule.groups`, `location`, `decoder` are DROPPED)
  └─ group_wazuh_sources() → one representative alert per group (the latest), + occurrences,
  │                          first/last_seen, max level, group_variants{url,srcport}
  └─ sort by (level, last_seen) desc → keep first 5
  └─ alert_key = agent|rule_id|last_seen|sha1(data)[:10] → skip if already "success" in results file
  └─ per group: MitreRAG.retrieve_for_alert → call_ollama → validate_verdict → append_jsonl
```

Stored record (≈7.7 KB average): `analyzed_at, pipeline_version, key, alert, mitre_retrieval, llm,
verdict_raw, verdict, validation, pipeline_duration_ms, status`.

### 1.3 How grouping works today

`_signature()`:
- **Network events** (have `srcip`/`src_ip`): `(agent, rule_id, description, srcip, dstip, dest_ip, srcuser, dstuser)` — URL and source port ignored, then split into clusters when the gap between consecutive alerts exceeds 5 min.
- **Local events**: `(agent, rule_id, description, full JSON of data)` — no time split at all.

The group carries only the **latest** alert's `data`/`full_log`; the other members' content survives only as a count and up to 10 URL/port examples. Member alert identities are not kept.

### 1.4 Why different groups are not correlated

There is no step that compares two groups. Concretely:
1. **The grouping key contains `rule_id`**, so a scan that triggers rule 31101 (HTTP 4xx), 11203 (ProFTPD unknown user) and 5706 (sshd scan) produces three unrelated groups even with the same source, target and minute. This happened in the live tests: `192.168.114.132 → metasploitable3`, 2026-11-07 11:28–11:29, Nmap user-agent — analysed as **10 independent items** (8× rule 31101, 1× 11203, 1× 5706).
2. **No entity model.** Source IP is read only for grouping; target asset, users, processes, ports and tool fingerprints (e.g. the `Nmap Scripting Engine` user-agent present in `full_log`) are never extracted.
3. **No behaviour model.** Nothing says "auth failures followed by auth success" or "recon → exploitation". Wazuh `rule.groups` (e.g. `authentication_failed`, `web`, `attack`, `sqlinjection`), which would be the cheapest behaviour signal, is dropped during normalization.
4. **No state.** Each run is stateless apart from the "already analysed" key set; there is no notion of an open incident that a later group could join.
5. **The LLM sees one group at a time**, so it cannot relate them either (and should not be the one deciding that anyway).

### 1.5 Where duplicate / redundant information is generated

| # | Source of redundancy | Evidence in the data |
|---|---|---|
| D1 | `alert_key` includes `last_seen` and a hash of the latest alert's `data`. When the lookback window changes or a group gains one more alert, the key changes and the **whole group is re-analysed**. | Live tests: 13 rows re-analyse an identical (agent, rule, data); 51/62 rows share (agent, rule_id) with another row. Rule 31101 analysed 8× for one 70-second scan; overlapping groups (`first_seen` 11:28:19.906 and 11:28:19.915). |
| D2 | No alert-level identity: the Wazuh alert `id` / `_id` is discarded, so the same alert can be part of two groups across runs. | Overlapping first/last_seen across the 31101 groups. |
| D3 | Same logic replayed in `--input-jsonl` mode is not grouped at all. | Replay file: 6/10 rows duplicate (agent, rule, data). |
| D4 | One LLM call per group, ≈47 s average (max 154 s) with llama3.2:3b. The 8 redundant 31101 calls cost ≈6 min of inference for one scan. | `llm.duration_ms` min/avg/max = 25 003 / 47 354 / 154 232. |
| D5 | Prompt repeats itself: `SYSTEM_PROMPT` and `SYSTEM_PROMPT_ADDENDUM` restate ~8 of the same rules; MITRE context ships 3 × 350-char descriptions to every call. | `prompt_eval_count` ≈1 370 tokens for a 3-field web alert. |
| D6 | Record stores the same thing several times: `verdict_raw` + `verdict`; `verdict.mitre_assessment` == `validation.mitre_validation.items`; `verdict.severity_review` == `validation.severity_review`; full `mitre_retrieval` with 650-char descriptions on every record. | 7.7 KB/record for alerts of a few hundred bytes. |
| D7 | The LLM copies every BM25 candidate into **hypotheses, mitre_assessment and recommended_actions** — the same 3 techniques appear 3 times in one report. | 31101 example: T1567.004 "Exfiltration Over Webhook", T1095, T1218.015 each appear in hypotheses, MITRE and actions. |
| D8 | `observed_facts` restates the alert fields (agent, timestamp, IP) that the dashboard already shows. | Same example: 7 "facts" that are field echoes. |

### 1.6 How the LLM output is structured — and what the data says about its quality

Schema (`OUTPUT_SCHEMA`): `alert_name, category, severity, confidence, summary, observed_facts[], hypotheses[], evidence[], mitre_assessment[{id,name,status,rationale,supported}], recommended_actions[], analyst_review_required`, written in French, `temperature 0.2`, `num_ctx 8192`.

Measured on the 61 successful live-test analyses:
- **Severity is uninformative: 61/61 = "Medium"** (also 10/10 replay, and every successful analysis in `analyses_v5.jsonl`, including the level-12 Suricata XXE alerts). The model is not discriminating.
- **Evidence validation failed in 22/61 (36 %)**, partial in 2. Cause: the model writes paraphrases ("l'adresse IP source est 192.168.114.132") instead of verbatim values. The guardrail is right to reject them; the *task design* is wrong — a 3B model should not be asked to reproduce exact strings.
- **MITRE**: BM25 candidates are often lexically driven noise (HTTP 404 → "Exfiltration Over Webhook", "Electron Applications"), and the model sets `supported=true` on them, so the `supported` filter does not help in practice.
- `category` is unreliable (the 404 scan is categorized "Execution").
- `analyst_review_required` is true on almost every record because it is OR-ed with "any warning" and "any MITRE item" → it no longer separates anything.

### 1.7 Other reliability weaknesses

- **Silent loss of alerts**: single request capped at 500 hits sorted by level → in a Gobuster/Hydra burst (thousands of level-5 alerts) older or lower-level alerts are never fetched; `track_total_hits` is requested but the total is never compared or logged. Then `max_groups=5` drops the remaining groups without recording them.
- No checkpoint/cursor: every run re-queries the full lookback.
- Timestamps compared as strings with mixed offsets (`+0100`, `Z`) in sorting.
- Errors are written as records with the same key, which is fine, but there is no retry/status queue.
- Dashboard runs the backend synchronously inside the Streamlit request, with a Linux-specific default interpreter path.

### 1.8 Preserve / improve / redesign

| Component | Decision | Reason |
|---|---|---|
| `mitre_ingest.py`, `mitre_techniques.jsonl` | **Preserve** (copy unchanged) | Correct and offline. |
| `mitre_rag.py` | **Preserve, small improvement** | BM25 engine is sound. Add an optional behaviour-class hint to the query; run it **per incident stage**, not per alert. |
| `normalize_alert` | **Improve** | Keep `id`, `_id`, `rule.groups`, `location`, `decoder.name`, `data.src_ip/dest_ip/dest_port`. |
| Grouping (`_signature`, `_split_by_window`) | **Preserve the logic, improve identity** | Grouping is correct as *aggregation*; add stable `group_id`, keep the list of member alert IDs, compute variants from all members. |
| `soc_guardrails.py` | **Preserve and extend** | Keep every existing check. Add reference-based evidence validation for incident reports. Do not loosen. |
| `alert_key` / results-file dedup | **Replace** | Alert-ID based dedup + incident content hash. |
| Fetch | **Replace** | Paginated, checkpointed, counted. |
| Correlation | **New** | Does not exist. |
| Per-group LLM call | **Redesign** | Incident-level call, cached by content hash; LLM no longer outputs evidence strings or authoritative severity. |
| Dashboard | **Rewrite (new file in V6)** | Incident-centric; reuse the JSONL reading/filter helpers. |

---

## Part 2 — V6 Architecture

### 2.1 Pipeline

```
Wazuh Indexer
  │ (1) Ingestion: search_after pagination, checkpoint, total-hit accounting
  ▼
Alert store (dedup by Wazuh alert id)                         ◄── idempotent
  │ (2) Normalization + entity extraction + behaviour classification (deterministic)
  ▼
Event groups (V5 grouping logic, stable group_id, member alert ids)
  │ (3) Correlation engine (deterministic, scored, explained)
  ▼
Incidents (create / update / link / dormant / close)          ◄── persistent
  │ (4) Incident report builder (deterministic: timeline, entities, evidence, severity)
  │ (5) MITRE retrieval per incident stage (BM25, unconfirmed)
  │ (6) LLM interpretation — only if incident content hash changed
  │ (7) Guardrails: reference-based evidence validation, MITRE allow-list
  ▼
Incident report (provenance-tagged)  →  Streamlit incident-centric dashboard
```

### 2.2 Directory layout (V5 untouched)

```
soc/pfa-soc-v6/
  soc_agent_v6.py        CLI orchestrator (run once / replay JSONL / --dry-run without LLM)
  ingest.py              Indexer pagination, checkpoint, normalization (adapted from V5)
  grouping.py            V5 grouping moved here + group_id + members
  entities.py            entity extraction + tool fingerprints
  behavior.py            rule → behaviour class + attack stage (table-driven)
  correlation.py         scoring, gates, decisions with reasons
  incident_store.py      SQLite persistence (stdlib sqlite3)
  report_builder.py      deterministic report sections + severity
  incident_analysis.py   LLM prompt/cache/call (Ollama)
  soc_guardrails.py      V5 copy + incident-level validators
  mitre_rag.py, mitre_ingest.py, mitre_techniques.jsonl   (copied from V5)
  config/behavior_rules.yaml|json   editable rule→behaviour mapping
  dashboard/app.py
  eval/  scenarios.md, ground_truth.jsonl, evaluate.py
  tests/
```

**Storage choice:** SQLite through Python's built-in `sqlite3` — a single file, no server, no new dependency. It gives unique constraints (the core of dedup), atomic incident updates and simple queries for the dashboard. JSONL remains the export/replay format. (Alternative if you prefer zero schema: JSON files per incident — but dedup and concurrent dashboard reads become manual.)

### 2.3 Data model

```
alerts(alert_id PK,            -- Wazuh "id" (fallback: index _id)
       ts_utc, agent, agent_id, rule_id, rule_level, rule_groups, description,
       entities_json, raw_json, group_id, ingested_at)

event_groups(group_id PK,      -- sha1(signature + first member alert_id); "groups" is an SQL keyword
       signature, behavior_class, stage, first_seen, last_seen, count,
       entities_json, representative_alert_id, status)   -- status: new|correlated|context_only

incidents(incident_id PK,      -- INC-YYYYMMDD-NNNN
          title, status, severity, severity_basis_json, confidence,
          first_seen, last_seen, primary_target, suspected_source,
          entities_json, stages_json, content_hash, version, created_at, updated_at)

incident_groups(incident_id, group_id, role, score, reasons_json, decided_at,
                UNIQUE(incident_id, group_id))           -- role: member|context

correlation_decisions(id, group_id, incident_id, score, breakdown_json, decision, reasons_json, ts)
   -- every evaluation, including rejections: needed for evaluation and explainability

analyses(incident_id, content_hash, model, prompt_tokens, eval_tokens, duration_ms,
         output_json, validation_json, created_at, UNIQUE(incident_id, content_hash))

analyst_actions(incident_id, ts, analyst, action, old_status, new_status, note)
ingest_state(key PK, value)    -- cursor, last run stats
```

### 2.4 Entity extraction

Per alert, deterministic, with the source field recorded for each entity:

| Entity | Sources |
|---|---|
| `src_ip` | `data.srcip`, `data.src_ip`, regex in `full_log` only for known decoders (apache/nginx access) |
| `target_asset` | `agent.name` (the monitored host) — or `data.dest_ip`/`dstip` for Suricata/OPNsense, resolved to an agent through an IP→agent map built from `agent.ip` |
| `dst_port`, `protocol` | `data.dest_port`, `data.dstport`, `data.protocol` |
| `user` | `data.dstuser`, `data.srcuser`, `data.user` (normalized; `root` kept as is) |
| `process` / `command` | `data.command`, `data.process`, audit fields |
| `url`, `http_status` | `data.url`, `data.id` (web decoder) |
| `tool_fingerprint` | user-agent patterns in `full_log`: Nmap, gobuster, sqlmap, Hydra, Nikto, dirb, curl/python-requests |

Rule: **an empty or missing value is never equal to another empty value**.

### 2.5 Behaviour classification

Table-driven (editable JSON), using `rule.groups` first, then rule IDs, then keywords. Each class has an attack stage:

| Stage | Classes (examples) |
|---|---|
| 0 operational | `package_change`, `service_failure`, `sca_check`, `port_inventory`, `normal_session` (PAM open/close with no prior attack) |
| 1 recon | `network_scan` (5706, Suricata scan sigs), `web_enum` (31101/31120 bursts with ≥N distinct URLs, Gobuster/Nmap UA) |
| 2 initial access attempt | `auth_failure` / `brute_force` (5503, 5710, 5712, 2501, 11203), `web_attack` (31103/31164 SQLi, XSS, Suricata web sigs) |
| 3 access gained | `auth_success_after_failures` (5715/5501 following stage-2 on same user/target), `web_attack_success` (HTTP 200 on attack signature) |
| 4 post-access | `privilege_escalation` (5402 sudo to root after stage 3), `execution`, `persistence` (2832 crontab), `defense_evasion` |

Stage-0 groups **never create incidents**. They may be attached as `context` to an existing incident only when they share target + user + a ≤15 min window with a stage ≥3 event (e.g. a `dpkg install` right after an attacker's root shell).

### 2.6 Correlation logic

Evaluated for each new group against every **open** incident (bounded: same target asset or same src_ip, last_seen within the timeout).

**Hard gates (all required, otherwise score is not even computed):**
1. Shared **target asset** (or for multi-host incidents, a shared asset with an already-compromised user/host chain). A shared source IP alone never passes.
2. Time distance from incident window ≤ incident timeout (default 60 min).
3. Behaviour not contradictory (stage-0 cannot join as member; a stage cannot jump backwards by more than one unless same tool fingerprint).

**Score (0–100), each component with written reasons:**

| Component | Max | Rules |
|---|---|---|
| Entity | 40 | same src_ip **and** same target: 20 · same user on same target: +10 · same tool fingerprint: +5 · same dst_port/service: +5 |
| Temporal | 20 | Δt ≤ 5 min: 20 · ≤ 15 min: 14 · ≤ 30 min: 8 · ≤ 60 min: 4 |
| Behaviour | 30 | known progression (recon→auth_failure, auth_failure→auth_success, auth_success→privesc, web_enum→web_attack, web_attack→execution): 30 · same stage continuation: 15 · unrelated stage pair: 0 |
| MITRE context | 10 | tactic order progresses using **Wazuh rule mappings only**: +10; BM25 candidates are given **0 weight** (the live data shows they are too noisy) |

**Decision:** score ≥ 60 → join as member · 40–59 → recorded as *possible link* (shown to the analyst, not merged) · < 40 → new incident if the group is stage ≥1, otherwise stays an alert.

Every decision stores the breakdown, e.g.
`{"entity": 20, "temporal": 20, "behavior": 30, "mitre": 0, "reasons": ["same src 192.168.114.132 → metasploitable3 (alerts A12, A31)", "Δt 54 s", "web_enum → auth_failure (known progression)"]}`.

**Two independent attacks from the same Kali IP:** scan of metasploitable3 at 10:00 and SQLi on DVWA host at 10:20 → different target → gate 1 fails → two incidents. Same target but 2 h apart → gate 2 fails → new incident, with an informational "same source as INC-…" link.

### 2.7 Incident lifecycle

- `open` on creation → `investigating` (analyst) → `closed` with resolution `true_positive | false_positive | authorized_test | benign`.
- Automatic `dormant` after inactivity timeout (default 60 min). Dormant incidents do not absorb new groups; a later related group creates a new incident with a `related_to` link.
- `first_seen` / `last_seen` from member alerts; `version` increments on every change; `content_hash` = hash of sorted member alert IDs + status → drives LLM re-analysis.
- **Deterministic severity** from the highest stage reached and the context: stage 1 → Low, 2 → Medium, 3 → High, 4 → Critical, adjusted ±1 by max rule level and outcome; the basis is stored (`severity_basis_json`). The LLM may *suggest* a different severity, shown as advisory only.
- **Confidence** = function of correlation scores and evidence validation rate (not an LLM opinion).

### 2.8 Evidence provenance

Every statement shown in a report carries `provenance` and `refs`:

| provenance | Produced by | Example |
|---|---|---|
| `observed` | ingestion | "47 HTTP 404 from 192.168.114.132" → refs: alert IDs, field `data.id` |
| `computed` | deterministic code | "214 distinct URLs in 70 s" |
| `correlation` | correlation engine | "Auth success follows 37 failures for user msfadmin (score 84)" |
| `wazuh_mitre_mapping` | Wazuh rule | T1110 from rule 5712 |
| `mitre_candidate` | BM25 | always "unconfirmed" |
| `ai_hypothesis` | LLM | "Credentials likely obtained by brute force" — must cite ≥1 event ref |

### 2.9 Incident-level LLM analysis

- **When:** only when an incident's `content_hash` has no analysis yet, and only for incidents with stage ≥ 2 or analyst request. Grouped/duplicate alerts never trigger a call.
- **Input:** a compact deterministic dossier: numbered timeline `E1..En` (one line per group, not per alert), entities, correlation reasons, Wazuh MITRE mappings, ≤3 BM25 candidates for the dominant stage. One merged system prompt (V5 rules deduplicated).
- **Output schema (smaller):** `title, executive_summary, stage_interpretation[{stage, events[E#], explanation}], hypotheses[{text, events[E#]}], recommended_actions[{action, events[E#]}], mitre_assessment[{id, events[E#], rationale}], severity_suggestion`.
- **Evidence by reference:** the model cites `E#` identifiers; code resolves them to alert IDs, rule IDs and the exact field values. The model never types evidence strings, so paraphrase failures (36 % in V5) disappear, while the guardrail stays strict: a claim citing a non-existent `E#` or no `E#` is rejected; a MITRE ID outside the allow-list is rejected (V5 rule kept).
- **Model:** with ~1 call per incident instead of per group, `qwen2.5:7b` becomes affordable; keep `llama3.2:3b` as fallback and compare both in evaluation.
- **Cache:** `analyses(incident_id, content_hash)` unique → re-runs cost zero LLM time.

### 2.10 Ingestion reliability

- Query sorted by `timestamp` asc + `_id` tiebreak, `size=500`, `search_after` loop until exhausted or `--max-alerts` reached; **if the cap is hit, log and store the shortfall** (total vs fetched) instead of dropping silently.
- Checkpoint the last `(timestamp, _id)` in `ingest_state`; each run starts from checkpoint minus an overlap margin (2 min) — overlap is harmless because `alert_id` is a primary key.
- `max_groups` no longer limits what is stored/correlated; it limits only LLM work per run, with the remainder left as `pending_analysis`.
- Structured run log: fetched, new, duplicates skipped, groups, incidents created/updated, LLM calls, durations per stage.

### 2.11 Dashboard (incident-centric)

1. **SOC Overview** — alerts ingested, open incidents by severity, incidents last 24 h, pending analyses, last run status.
2. **Incident Center** — table: ID, title, severity badge, status, confidence, target, source, stages reached, first/last seen.
3. **Incident Investigation** — overview header → executive summary (always visible) → timeline table (Time | Event | Source | Target | stage) → attack analysis split into *Confirmed facts / Correlation reasoning / AI hypotheses / MITRE (mapping vs candidate)* → evidence table with alert ID, rule ID, field, value → recommended actions → analyst decision (status + resolution + note). Raw JSON and prompt behind expanders.
4. **Alert Explorer** — original alerts, filter by incident/group, raw JSON on demand.
5. **MITRE ATT&CK** — per incident: Wazuh mappings vs BM25 candidates, clearly labelled.
6. **Evidence & Validation** — accepted/rejected references, rejected LLM claims, correlation decisions incl. rejected merges.
7. **History & Reports** — closed incidents, analyst actions, export (JSON/Markdown per incident).

The backend run button becomes non-blocking (launch and poll the run log) or is removed in favour of running the agent from the CLI/cron on the VM.

---

## Part 3 — Evaluation plan

Ground truth: for every lab scenario record `scenario_id`, attacker IP, target, start/end time and expected incident membership in `eval/ground_truth.jsonl`. `evaluate.py` replays the stored alerts and computes:

- **Pairwise correlation precision/recall** over group pairs (same incident in truth vs in V6).
- **False merges** (pairs merged but different scenarios) and **missed links**.
- Incident count vs expected; benign events that produced an incident.
- Duplicate processing rate (alerts seen vs unique stored; LLM calls vs unique content hashes).
- Processing time per stage and LLM inference time per incident.
- Evidence validation acceptance/rejection counts.

Scenarios: (1) SSH brute force (Hydra) → Metasploitable3; (2) Gobuster on DVWA; (3) SQLi on DVWA (manual + sqlmap); (4) multi-stage: Nmap → SSH/FTP brute force → login → sudo/command execution; (5) two independent attacks from the same Kali IP on two targets, and on the same target 2 h apart; (6) benign: package updates, admin sudo, normal SSH logins.
A ready-made replay case already exists in `analyses_v5_live_tests.jsonl` (Nmap 192.168.114.132 → metasploitable3, 2026-11-07 11:28–11:29, rules 31101/11203/5706), which should become **one** incident.

---

## Part 4 — Roadmap

| Phase | Deliverable | Done when |
|---|---|---|
| 3a | `pfa-soc-v6/` scaffold, V5 reusable modules copied, `ingest.py` (pagination, checkpoint, alert-ID dedup), SQLite schema | Re-running ingestion twice yields 0 new alerts; totals logged |
| 3b | `entities.py`, `behavior.py` + mapping table, `grouping.py` with group IDs | Unit tests on real alert samples from the V5 files |
| 3c | `correlation.py` + `incident_store.py`, `--dry-run` (no LLM) | Nmap replay → 1 incident; synthetic "same IP, two targets" → 2 incidents; every decision has reasons |
| 4 | `report_builder.py`, `incident_analysis.py`, guardrail extension, cache | 1 LLM call per incident version; 0 evidence paraphrase rejections by construction; llama3.2 vs qwen2.5 comparison |
| 5 | New dashboard | All 7 pages on real data; no raw JSON by default |
| 6 | Lab scenarios, `evaluate.py`, results + limitations write-up | Metrics table for all six scenarios |

Each phase ends with a review before the next starts.

## Open decisions

1. SQLite (recommended) vs plain JSON files for incident storage.
2. Report language: keep French for LLM text (V5) — and should the dashboard be French or English?
3. Where V6 runs: on the Ubuntu VM like V5 (tests run there), or install Python 3.11+ on Windows so development and tests can run on the host.
