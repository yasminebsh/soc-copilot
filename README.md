# SOC Copilot V6

V6 is an incident-centric evolution of V5. V5 (`../pfa-soc-v5/`) is untouched.
Design and audit: [`docs/V6_AUDIT_AND_ARCHITECTURE.md`](docs/V6_AUDIT_AND_ARCHITECTURE.md).

## Status

| Phase | Content | State |
|---|---|---|
| 3a | Store (SQLite), paginated + checkpointed ingestion, stable alert IDs, JSONL import | done (live ingest to validate on the VM) |
| 3b | Entities, behaviour classes, incremental grouping with group IDs | done |
| 3c | Correlation engine, incidents | done |
| 4 | Incident-level LLM analysis | done |
| 5 | Dashboard | done |
| 6 | Evaluation harness | done (run the lab scenarios to produce results) |

## Files (phase 3a)

- `soc_agent_v6.py` — CLI: `ingest`, `import-jsonl`, `status`.
- `ingest.py` — normalization (V5 shape + `alert_id`, `ts_utc`, `rule_groups`, `decoder`, `location`, `agent_ip`), Indexer `search_after` pagination, checkpoint, JSONL import.
- `incident_store.py` — SQLite schema (all V6 tables) and alert/state/run methods.
- Copied from V5: `mitre_rag.py`, `mitre_ingest.py`, `mitre_techniques.jsonl`, `soc_guardrails.py` (only change: V6 metadata fields are excluded from evidence matching — stricter, not looser).
- `tests/test_ingest.py` — offline tests (no Wazuh, no Ollama).

## Files (phase 3b)

- `entities.py` — source/destination IP, target asset (IDS alerts resolve `dest_ip` to the victim host), ports, target/actor users, command, URL, HTTP status, tool fingerprint from the user-agent. Each entity records the field it came from. Missing values stay empty and never match.
- `config/assets.json` — static IP → host-name map plus `infrastructure` / `attackers` lists. The `assets` map resolves a network-sensor destination IP to the **same name the host's own agent uses**, so a Suricata detection and the host's agent alerts share one target and correlate into one incident (otherwise the target shows as `ip:<addr>`). The `infrastructure` (Wazuh manager, OPNsense) and `attackers` lists name hosts that must **never** be an incident target, so the correlation engine raises no incident "against" the manager or against the attacker's own address (return / scan-back traffic). Edit for your lab, then `group --rebuild` and `correlate --reset`.
- `behavior.py` + `config/behavior_rules.json` — editable mapping rule ID → rule group → pattern → behaviour class and attack stage (0 operational … 4 post-access), with the matching rule recorded. Decides whether a group may *create* an incident on its own (`can_seed`); context-dependent classes (login success, sudo, crontab) never do.
- `grouping.py` — V5 grouping made persistent and incremental: stable `group_id`, members kept, aggregates from all members, late alerts extend their group (status `updated`).
- `tests/test_grouping.py`.

```bash
python3 soc_agent_v6.py --db data/replay.db group            # after ingest / import-jsonl
python3 soc_agent_v6.py --db data/replay.db group --rebuild  # after editing behavior_rules.json or assets.json
```

## Files (phase 3c)

- `correlation.py` — deterministic correlation engine. Hard gates (shared target, time ≤ 60 min, non-operational behaviour, attacker-side link, active incident) then a 0–100 score: entity 40 / temporal 20 / behaviour 30 / Wazuh MITRE 10. ≥ 60 joins, 40–59 is recorded as a *possible link* (never merged automatically). Groups that cannot seed and do not join stay `no_incident`; operational events next to a compromise are attached as `context`. Deterministic severity (highest stage, +1 at Wazuh level ≥ 12) and confidence. Incidents become `dormant` after 60 min without activity (data time).
- `config/behavior_rules.json` — `progressions` table (known attack transitions) used by the behaviour score.
- `tests/test_correlation.py` — the brief's scenarios: brute force, Gobuster, SQLi, multi-stage, same Kali IP against two targets / same target hours apart, benign activity, plus gate, idempotency and lifecycle tests.

```bash
python3 soc_agent_v6.py --db data/replay.db correlate            # after group
python3 soc_agent_v6.py --db data/replay.db incident              # list
python3 soc_agent_v6.py --db data/replay.db incident INC-20261107-0001   # timeline + reasons
python3 soc_agent_v6.py --db data/replay.db correlate --reset    # replay with other thresholds
```

Full offline pipeline: `import-jsonl` (or `ingest`) → `group` → `correlate` → `incident`.

## Files (phase 4)

- `report_builder.py` — deterministic *dossier* (timeline E1..En, observed values with alert/rule provenance, correlation reasons, Wazuh MITRE mapping, ≤ 3 BM25 candidates for the dominant event), compact prompt view, playbook recommendations, analyst report (brief section 6) and its text rendering. Every report item carries a provenance tag: `observed`, `computed`, `correlation`, `playbook`, `ai_hypothesis`, `wazuh_mitre_mapping`, `mitre_candidate`.
- `incident_analysis.py` — one Ollama call per incident **version** (cache key: incident `content_hash`), only for incidents at stage ≥ 2 by default. The model explains; it does not choose members, severity or evidence. It cites event refs (`E3`), and the code resolves them to the stored alert values.
- `soc_guardrails.py` — new `validate_incident_analysis`: items without valid event refs are removed, MITRE IDs outside the Wazuh mapping/BM25 candidates are removed (all stay unconfirmed), unknown IPs in model text are masked as `[unverified:…]`, AI severity is advisory (a disagreement requires review). The V5 alert-level checks are unchanged.
- `tests/test_analysis.py` — mocked LLM: validation, caching, re-analysis on change, error/retry, prompt content.

```bash
export OLLAMA_URL='http://192.168.114.1:11434/api/chat'    # Ollama on the Windows host
python3 soc_agent_v6.py --db data/replay.db analyze                       # default model qwen2.5:7b
python3 soc_agent_v6.py --db data/replay.db analyze --model llama3.2:3b INC-20261107-0001 --force
python3 soc_agent_v6.py --db data/replay.db report INC-20261107-0001      # text report
python3 soc_agent_v6.py --db data/replay.db report INC-20261107-0001 --json
python3 soc_agent_v6.py --db data/replay.db report INC-20261107-0001 --pdf INC-20261107-0001.pdf
```

The AI call default timeout is 1200 s (`--ollama-timeout`), since large incidents on a CPU-only Ollama host can
take several minutes. The dashboard "Export incident report" offers PDF / text / JSON (PDF needs `fpdf2`, in
`requirements.txt`). The incident-level prompt pins stage names to a fixed set and asks the model to place each
event under its own stage and to cite only the events that support each statement.

Model choice (measured on the replayed V5 incidents, Ollama on the Windows host): `qwen2.5:7b` ≈ 205–215 s per
incident, 0 validation issues, factually careful. `llama3.2:3b` ≈ 145 s but one timeout, it called an FTP *connection*
a "successful login", and it echoed every BM25 candidate. Default: `qwen2.5:7b`. Since that run, the validator also flags
AI text that claims success/compromise when no access-gained event exists, and decodes HTML entities.

## Dashboard (phase 5)

```bash
pip install -r dashboard/requirements.txt
streamlit run dashboard/app.py -- --db data/replay.db      # from the pfa-soc-v6 directory
```

Run it from the `pfa-soc-v6` directory so `.streamlit/config.toml` (dark analyst theme, Inter / JetBrains Mono
fonts with Segoe UI / Consolas fallbacks for offline networks) is applied.

Pages: **SOC Overview** (KPIs, incidents needing attention, noise-reduction funnel, alert activity) ·
**Incident Center** (filterable list, click a row to investigate) · **Incident Investigation** (summary always
visible, attack-stage strip, timeline chart, analysis split by provenance, evidence resolved from the original alerts,
action checklist, entities and related incidents, analyst decision with audit trail, technical details behind
expanders, "Run AI analysis" button) · **Alert Explorer** · **MITRE ATT&CK** · **Evidence & Validation** (AI validation and
every correlation decision, including rejected merges) · **History & Reports** (exports, closed incidents, analyst
actions, pipeline runs). The sidebar "Update incidents" button runs grouping + correlation; ingestion stays in the CLI.
All alert and AI text is HTML-escaped before rendering.

`report` always shows the report for the incident's *current* content: the AI version if it is up to date, otherwise the deterministic report marked `outdated` / `error` / `not_analyzed`.

Known limitations (to measure in phase 6): no cross-host (lateral movement) chaining yet; a login without a source IP (e.g. PAM session) cannot raise an incident to "access gained"; tool fingerprints are user-agent based and spoofable (weak evidence, +5 only); thresholds and the 60-min timeout are initial values to calibrate on the lab scenarios.

## Evaluation (phase 6)

Measures how well correlation reconstructs incidents against a hand-written ground truth.

- `eval/ground_truth.jsonl` — one scenario per line: attacker IP, targets, UTC time window, and whether an incident is expected. Template pre-filled with the brief's six scenarios; set the real timestamps (`date -u` on the attacker around each run) and the target agent names.
- `eval/evaluate.py` — read-only scorer: pairwise correlation precision/recall/F1 over event groups, false merges, benign false positives, per-scenario outcome, plus duplicate-processing rate, pipeline timing, LLM inference time and validation totals.
- `eval/scenarios.md` — the workflow and the scenario list.
- `tests/test_evaluate.py`.

```bash
# after running the lab scenarios and: ingest -> group -> correlate (-> analyze)
python3 eval/evaluate.py --db data/soc_v6.db --ground-truth eval/ground_truth.jsonl --json eval/results.json
```

The key checks the brief insists on: **false merges = 0** (a shared attacker IP must not merge attacks on different targets) and **benign false positives = 0** (benign activity must not form an incident). Tune with `correlate --join-threshold` / `--timeout-minutes` and `config/behavior_rules.json` on a replay database.

## Install on the Ubuntu VM

```bash
# copy the folder next to V5, e.g. ~/pfa-soc-v6, then:
cd ~/pfa-soc-v6
python3 -m venv .venv && source .venv/bin/activate   # or reuse the V5 environment
pip install -r requirements.txt
```

## 1. Run the tests

```bash
cd ~/pfa-soc-v6
python3 -m unittest discover -s tests -v
```

Expected: all tests pass (Python ≥ 3.10).

## 2. Offline replay (no Indexer needed)

Import the V5 result files — duplicates between and inside them are removed by `alert_id`:

```bash
python3 soc_agent_v6.py --db data/replay.db import-jsonl \
    ../pfa-soc-v5/analyses_v5_live_tests.jsonl \
    ../pfa-soc-v5/analyses_v5_replay.jsonl \
    ../pfa-soc-v5/analyses_v5.jsonl
python3 soc_agent_v6.py --db data/replay.db status
```

V5 files only contain one representative alert per group. For a faithful replay of an attack,
import the raw Wazuh alert log instead (every alert, with Wazuh `id` and `rule.groups`):

```bash
sudo cp /var/ossec/logs/alerts/alerts.json /tmp/alerts_lab.json && sudo chown $USER /tmp/alerts_lab.json
python3 soc_agent_v6.py --db data/replay.db import-jsonl /tmp/alerts_lab.json --min-level 3
```

## 3. Live ingestion from the Wazuh Indexer

```bash
export WAZUH_INDEXER_URL='https://127.0.0.1:9200'
export WAZUH_INDEXER_USER='admin'
# optional: export WAZUH_INDEXER_PASSWORD='...'  (otherwise prompted, never stored)

python3 soc_agent_v6.py ingest --hours 24          # first run: last 24 h
python3 soc_agent_v6.py ingest                     # next runs: from checkpoint (minus 2 min overlap)
python3 soc_agent_v6.py status
```

Acceptance check for 3a: run `ingest` twice in a row — the second run must report
`"new_alerts": 0` (or only alerts that arrived in between) and `"duplicates_skipped"` > 0.

Useful options: `--min-level` (default 3, needed for login successes), `--max-alerts`
(default 20000 per run — the remainder is fetched by the next run and reported as
`not_fetched_this_run`, never dropped), `--ignore-checkpoint`, `--include-syscheck`,
`--exclude-rules 23501,23502`.

Logs: `data/logs/soc_v6.log`. Every run is also recorded in the `pipeline_runs` table.

## MITRE ATT&CK data

`mitre_techniques.jsonl` is derived from the MITRE ATT&CK® Enterprise STIX bundle
(<https://github.com/mitre/cti>) with `mitre_ingest.py`.
© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
Regenerate it with `python3 mitre_ingest.py --download --source enterprise-attack.json --output mitre_techniques.jsonl`.

## Design notes

- **Alert identity**: `wz:<manager>:<wazuh id>`; fallback `ix:<index _id>`; for V5 records (which lost both) `h:<content hash>`. The same alert imported live and from a V5 file gets different IDs — keep replay and live data in separate DB files (`--db`).
- **Pagination**: sorted by `timestamp`, `id` with `search_after`; the window end is fixed at run start so paging is consistent; new alerts are picked up by the next run.
- **Store location**: keep the `.db` on the VM's local disk. SQLite WAL files should not sit in a OneDrive-synced folder while the agent is running.
