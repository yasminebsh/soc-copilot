# Phase 6 - controlled evaluation

Goal: measure how well V6 correlation reconstructs incidents from real lab attacks,
against a hand-written ground truth. All attacks run **Kali -> targets through OPNsense**,
so Suricata and the Wazuh agents both record them.

## Workflow for each scenario

1. On Kali, note the start time: `date -u`
2. Run the scenario (see the list below) with your usual lab tooling.
3. On Kali, note the end time: `date -u`
4. Record the scenario in `ground_truth.jsonl`: `attacker_ip` (Kali), `targets` (exact
   Wazuh agent names, see `config/assets.json`), `start`/`end` (the two UTC times),
   `expect_incident`, `expected_incidents`, `expected_min_stage`.
5. After all scenarios, ingest and correlate on the Wazuh VM:
   ```bash
   python3 soc_agent_v6.py ingest
   python3 soc_agent_v6.py group
   python3 soc_agent_v6.py correlate
   python3 soc_agent_v6.py analyze          # optional: AI reports + validation stats
   ```
6. Score:
   ```bash
   python3 eval/evaluate.py --db data/soc_v6.db --ground-truth eval/ground_truth.jsonl --json eval/results.json
   ```

Keep each scenario inside its own time window, with a quiet gap (> a few minutes)
between scenarios, so windows do not overlap. Give the two same-IP scenarios
(S5a/S5b) **different targets** or a gap larger than the incident timeout (60 min)
so they are genuinely separate incidents.

## Scenarios (brief section 9)

| ID | Scenario | Target | Expected |
|----|----------|--------|----------|
| S1 | SSH brute force | metasploitable3 | 1 incident, stage >= 2 (credential access) |
| S2 | Web directory enumeration (Gobuster/dirb) | metasploitable3 | 1 incident, stage 1 (recon) |
| S3 | SQL injection (manual + sqlmap) | DVWA | 1 incident, stage >= 2 |
| S4 | Multi-stage: recon -> brute force -> login -> sudo/exec | metasploitable3 | 1 incident, stage 4 |
| S5a + S5b | Two separate attacks from the **same Kali IP** on two targets | two hosts | 2 incidents, **not merged** |
| S6 | Benign: package updates, admin sudo, normal logins | metasploitable3 | **no incident** |

S4 is the key scenario: it should become a single incident spanning all four stages.
S5 and S6 are the false-positive checks the brief insists on: a shared IP must not
merge unrelated attacks, and benign activity must not raise an incident.

## What `evaluate.py` reports

- **Pairwise precision / recall / F1** over event groups: did groups of the same
  scenario land in one incident, and groups of different scenarios in different ones.
- **False merges**: two different attack scenarios sharing one incident (should be 0).
- **Benign false positives**: benign activity that produced an incident (should be 0).
- **Per-scenario outcome**: ok / split / missed / false_positive_incident.
- **Operational**: duplicate processing rate, pipeline timing, LLM inference time,
  evidence/AI validation totals.

How groups map to scenarios: a group is assigned to the scenario it best matches -
time overlap is required, then `attacker_ip` and/or `targets` must match, and the most
specific match wins. Groups that match no scenario are reported as `unmatched` and
excluded from the quality metrics.

## Tuning

If correlation is too eager or too strict, adjust and re-run `correlate --reset` on a
replay database (never on the live store once analysts have acted):

- `--join-threshold` (default 60): raise to merge less, lower to merge more.
- `--timeout-minutes` (default 60): the window in which groups can join an incident.
- `config/behavior_rules.json`: behaviour classes, attack stages and `progressions`.
- `config/assets.json`: IP -> host names, so network detections share a target with
  the host's own agent alerts.
