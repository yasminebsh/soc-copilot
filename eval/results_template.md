# SOC Copilot V6 — Phase 6 Evaluation Results

> Write-up template for the PFE report. Fill every `<…>` from an actual run of
> `eval/evaluate.py`. Delete these quote blocks before submission. The repo is in
> English; translate to French if your report is in French.

- **Date of evaluation:** `<YYYY-MM-DD>`
- **Evaluator:** `<name>`
- **Commit evaluated:** `<git rev-parse --short HEAD>`
- **LLM model:** `<qwen2.5:7b | llama3.2:3b>`

## 1. Test environment

| Component | Value |
|---|---|
| Hypervisor | VMware Workstation on Windows 11 |
| Wazuh manager / indexer | `<version>` on Ubuntu `<ver>` (`wazuh-manager`) |
| Suricata | `<version>`, listening on `<WAN / OPT2>` |
| Firewall / router | OPNsense `<version>` (WAN 192.168.114.138, OPT2 192.168.30.x) |
| Attacker | Kali, `192.168.114.139` (static) |
| Victims | metasploitable3 `192.168.30.51`; DVWA `<ip / agent name>` |
| Ollama host | Windows host, `192.168.114.1:11434` |

> Routing note: all Kali ↔ victim traffic passes through OPNsense, so Suricata and
> the OPNsense logs that feed Wazuh observe the attacks. (The host VMnet3 adapter was
> disabled to remove the `192.168.30.1` address conflict.)

## 2. Methodology

- **Ground truth** (`eval/ground_truth.jsonl`): each scenario records the attacker IP,
  target host(s) and the UTC time window (`date -u` on Kali before/after each run),
  plus whether an incident is expected.
- **Pipeline under test:** `ingest → group → correlate → analyze`, run after all
  scenarios were executed.
- **Scorer** (`eval/evaluate.py`): assigns each event group to a scenario (time overlap
  + attacker IP / target), then compares the system's incident clustering to the
  ground truth.
- **Metrics:**
  - *Correlation precision / recall / F1*: pairwise over event groups — do groups of the
    same scenario land in one incident, and groups of different scenarios in different
    incidents.
  - *False merges*: two different attack scenarios combined into one incident (target: 0).
  - *Benign false positives*: benign activity that became an incident member (target: 0).
  - *Operational*: duplicate-processing rate, pipeline timing, LLM inference time,
    evidence/AI validation totals.
- **Correlation settings:** join threshold `<60>`, incident timeout `<60>` min,
  context window `<15>` min, behaviour mapping `config/behavior_rules.json`,
  asset map `config/assets.json`.

## 3. Scenarios executed

| ID | Scenario | Target | Tooling | Expected |
|----|----------|--------|---------|----------|
| S1 | SSH brute force | metasploitable3 | `<hydra/…>` | 1 incident, stage ≥ 2 |
| S2 | Web directory enumeration | metasploitable3 | `<gobuster/dirb>` | 1 incident, stage 1 |
| S3 | SQL injection | DVWA | `<sqlmap/manual>` | 1 incident, stage ≥ 2 |
| S4 | Multi-stage (recon→brute force→login→sudo) | metasploitable3 | `<…>` | 1 incident, stage 4 |
| S5a/S5b | Two attacks, same Kali IP, two targets | two hosts | `<…>` | 2 incidents, not merged |
| S6 | Benign (updates, admin sudo, logins) | metasploitable3 | n/a | no incident |

## 4. Overall results

> From the top of the `evaluate.py` output.

| Metric | Value | Target |
|---|---|---|
| Event groups (matched / total) | `<m>` / `<n>` | — |
| Correlation precision | `<0.xx>` | high |
| Correlation recall | `<0.xx>` | high |
| F1 | `<0.xx>` | high |
| **False merges** | `<0>` | **0** |
| **Benign false positives** | `<0>` | **0** |

Pairwise counts: TP `<>`, FP `<>`, FN `<>`, TN `<>`.

## 5. Per-scenario analysis

> From the PER-SCENARIO OUTCOME table. Add a sentence on what happened in each.

| Scenario | Groups | System incidents | Outcome | Comment |
|---|---|---|---|---|
| S1 | `<>` | `<>` | `<ok/split/missed>` | `<…>` |
| S2 | `<>` | `<>` | `<>` | `<…>` |
| S3 | `<>` | `<>` | `<>` | `<…>` |
| S4 | `<>` | `<>` | `<>` | `<single incident spanning stages 1–4?>` |
| S5a | `<>` | `<>` | `<>` | `<kept separate from S5b?>` |
| S5b | `<>` | `<>` | `<>` | `<…>` |
| S6 | `<>` | `<>` | `<>` | `<no incident created?>` |

**Multi-stage reconstruction (S4):** `<describe the single incident: stages reached,
severity, number of correlated groups, example correlation reasons from
`soc_agent_v6.py incident <ID>`>`.

**False-positive resistance (S5, S6):** `<confirm S5a and S5b produced separate
incidents despite the shared attacker IP, and S6 produced none — the two checks the
brief requires>`.

## 6. Operational metrics

| Metric | Value |
|---|---|
| Alerts stored | `<>` |
| Event groups / incidents | `<>` / `<>` |
| Duplicate-processing rate | `<0.xxx>` |
| LLM analyses / incidents analysed | `<>` / `<>` (`<x>` per incident) |
| LLM inference time (min/median/max) | `<>` / `<>` / `<>` ms |
| Pipeline time (ingest/group/correlate) | `<>` / `<>` / `<>` ms |
| AI validation (kept / rejected / warnings) | `<>` / `<>` / `<>` |

> Compare to V5: V5 made ~1 LLM call per alert group (≈47 s each); V6 makes ~1 per
> incident and caches by content, so related alerts no longer trigger repeated analysis.

## 7. Evidence and reliability

- **Evidence provenance:** every report item is labelled Observed / Computed /
  Correlation / Playbook / AI / Wazuh-mapping / Candidate. Quote one incident report
  (`soc_agent_v6.py report <ID>`) as an example.
- **AI validation:** `<how many AI claims were kept vs rejected; any hallucinated IPs
  masked; MITRE candidates kept only when cited by events>`.
- **Model comparison (optional):** `<qwen2.5:7b vs llama3.2:3b — time, validation,
  accuracy>`.

## 8. Limitations

- No cross-host (lateral-movement) chaining yet.
- A login with no source IP (e.g. a PAM session) cannot raise an incident to
  "access gained".
- Tool fingerprints come from user-agent strings and are spoofable (weak evidence).
- Thresholds and the 60-minute timeout are initial values; `<note any tuning done>`.
- Wazuh agents register with IP `any`, so network-sensor targets rely on the static
  `config/assets.json` map.
- `<any missed correlations or splits observed, and the likely cause>`.

## 9. Conclusion

`<2–4 sentences: did V6 correlate multi-stage attacks into single incidents, resist the
shared-IP and benign false positives, and reduce redundant LLM analysis compared with
V5. State the measured precision/recall and the main remaining limitation.>`

---

### How to regenerate the numbers

```bash
python3 soc_agent_v6.py ingest
python3 soc_agent_v6.py group
python3 soc_agent_v6.py correlate
python3 soc_agent_v6.py analyze
python3 eval/evaluate.py --db data/soc_v6.db --ground-truth eval/ground_truth.jsonl --json eval/results.json
```

`eval/results.json` holds the full machine-readable result (not committed; see
`.gitignore`).
