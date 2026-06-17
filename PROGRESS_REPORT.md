# Evil Twin Detector Progress Report

Date: 2026-06-17

## Project Scope

This project is a practical Evil Twin detection assistant for an ath9k-based
WIDS setup. It uses modified ath9k/mac80211 telemetry, exported through Netlink,
to analyze low-level 802.11 beacon and probe-response behavior from user space.

The main claim is zero-day first-contact detection: the detector can identify
suspicious duplicate AP identity behavior without trusting a previous legitimate
baseline stream. It should be presented as a stream-level confidence engine, not
as a cryptographic proof of AP identity and not as direct physical-node
attribution.

## Current Implementation Status

The current system implements the core pipeline promised in the proposal:

- Modified ath9k telemetry extraction from beacon/probe-response frames.
- Netlink bridge from kernel space to user space.
- Python live detector with target-BSSID filtering.
- Baseline-assisted mode and zero-day first-contact mode.
- Fixed-duration capture windows through `CAPTURE_SECONDS`.
- CSV, log, and metadata evidence output.
- Stream splitting under one claimed BSSID.
- No-baseline rogue candidate ranking for zero-day runs.
- Optional active probe challenge through `ACTIVE_CHALLENGE=1`.
- Commodity attacker selection through `EVIL_TOOL=hostapd|airbase`.
- Replacement/takeover scenario through `TAKEOVER=1`.
- Analyzer, evaluator, offline simulator, and presentation report generator.

The detector currently uses these evidence features:

- Sequence-number anomalies:
  - `SEQ_REPLAY_OR_REVERSAL`
  - `SEQ_LARGE_JUMP`
- RSSI instability:
  - `RSSI_SWING`
- Information Element consistency:
  - `IE_LEN_CHANGE`
  - `IE_HASH_CHANGE`
- TSF/RX timing behavior:
  - `TSF_RX_JITTER`
  - `TSF_JITTER_VARIANCE`
  - `CLOCK_FIT_RESIDUAL`
  - `CLOCK_SKEW_SHIFT`
- Stream-attribution support:
  - `NEW_BEACON_STREAM`
  - `LIKELY_ROGUE_STREAM`
  - `ZERO_DAY_ROGUE_CANDIDATE`
- Active challenge support:
  - `ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY`
  - `ACTIVE_RESPONSE_MATCH_STREAM`

## Live Evaluation Results

### Active Zero-Day Hostapd Runs

The strongest repeated evidence currently comes from three 180-second live
active zero-day hostapd attack/control pairs on NITOS.

Setup:

- Good AP: `node072`
- Evil AP: `node073` or earlier reserved evil node for r1
- Detector: `node088`
- Active challenger: `node069`
- Mode: `ZERO_DAY=1 ACTIVE_CHALLENGE=1 CAPTURE_SECONDS=180`

Aggregate result:

| Metric | Result |
| --- | --- |
| Attacks detected | 3/3 |
| Detection rate | 100.0% |
| Clean controls | 3/3 |
| False-positive rate | 0.0% |
| Median detection delay | 0.457s |
| Mean attack alert rate | 66.3% |
| Mean control alert rate | 0.1% |
| Mean attack max rolling | 87.3 |
| Active attacks supported | 33.3% |
| Active controls with events | 0 |

Interpretation:

- Every attack run produced a zero-day rogue candidate stream.
- Every control run stayed at one candidate stream with no rogue candidate.
- Active challenge strongly supported the suspicious stream in r2.
- Active challenge was neutral in r1/r3, but passive stream evidence still
  detected the attack. It should remain supporting evidence, not the core claim.

### Airbase-ng Commodity Attack Run

An airbase-ng Evil Twin scenario was added with `EVIL_TOOL=airbase`.

Attack result:

| Metric | Result |
| --- | --- |
| Verdict | `PASS_ZERO_DAY_DETECTION` |
| Monitor alerts | 6667 / 6736 (99.0%) |
| Candidate streams | 2 |
| Top candidate | `s0 score=85.0` |
| Detection delay | 0.444s |
| Max rolling | 100 |
| Main evidence | `IE_LEN_CHANGE`, `ZERO_DAY_ROGUE_CANDIDATE`, `SEQ_REPLAY_OR_REVERSAL` |

Control result:

| Metric | Result |
| --- | --- |
| Verdict | `CHECK_ZERO_DAY_CONTROL` |
| Monitor alerts | 40 / 4380 (0.9%) |
| Candidate streams | 1 |
| Top candidate | `s0 score=0.0` |
| Rogue candidate | none |
| Active response match | `s0 135/135` |

Interpretation:

- airbase-ng produced very strong attack evidence, showing the detector is not
  tied only to a hostapd attacker.
- The matching good-only active control was slightly noisier than hostapd
  controls, but it did not produce a rogue candidate. Report this honestly as
  low-level active-challenge noise rather than a confirmed false rogue stream.

### Takeover / Replacement Run

A replacement scenario was added with `TAKEOVER=1`. This is not zero-day
first-contact. It is a baseline/replacement scenario:

1. The detector observes the good AP for a short live baseline.
2. The legitimate AP is stopped.
3. The evil AP starts with the same claimed BSSID.
4. The detector checks whether the new single AP behavior matches the recent
   baseline.

Result:

| Metric | Result |
| --- | --- |
| Verdict | `PASS_ATTACK` |
| Baseline alerts | 0 / 341 (0.0%) |
| Monitor alerts | 2368 / 2500 (94.7%) |
| Main evidence | `LIKELY_ROGUE_STREAM` |
| Max rolling | 78 |
| Detection delay | 13.358s |

Interpretation:

- The detector stayed quiet while the real AP was present.
- After the good AP was stopped and the spoofed AP took over, the detector
  reported a likely rogue stream against the recent baseline.
- This extends the demonstration to a realistic attacker replacement case, but
  it should be clearly separated from the no-baseline zero-day claim.

## What These Results Prove

The live NITOS evidence supports three useful claims:

1. **Zero-day duplicate identity detection.** When good and evil APs are already
   present before observation, the detector can split the claimed BSSID into
   candidate streams and rank a suspicious stream without trusting a baseline.

2. **Low false-positive behavior in controls.** Good-only zero-day controls stay
   at one stream with no rogue candidate. Minor active-challenge noise can
   appear, but it does not become a zero-day rogue candidate in the repeated
   hostapd controls.

3. **Commodity attack coverage.** The detector works against hostapd spoofing
   and has first evidence against airbase-ng. The airbase-ng control should be
   repeated if time allows because it was noisier than the hostapd controls.

## What Is Not Fully Solved

The detector can say:

```text
This claimed BSSID is suspicious, and stream sN is the strongest rogue candidate.
```

It cannot directly say:

```text
node073 is the physical attacker in a real deployment.
```

That limitation is expected because the detector observes over-the-air telemetry,
not lab node identities. In NITOS we know the node mapping from the experiment
metadata, but the detector itself performs stream-level attribution.

The airbase-ng evaluation currently has one attack/control pair. It is good
evidence, but repeated airbase-ng controls would make the commodity-tool claim
stronger.

There is no production daemon/dashboard yet. The current implementation is a
research prototype with scripts, CSV/log evidence, analyzers, evaluator, and a
Markdown report generator.

## Current Evidence Files

Committed evidence:

- `evidence/active_180_r1/`

Additional live evidence on `nitlab3`:

- `~/active_180_r1_r2_r3_results.md`
- `~/evil_twin_live_evidence_report.md`
- `~/airbase_180_r1_results.md`
- `~/takeover_hostapd_150_r1_results.md`
- `~/airbase_attack_180_r1_node072_node088*`
- `~/airbase_control_180_r1_node072_node088*`
- `~/takeover_hostapd_150_r1_node072_node088*`

## Recommended Next Steps

1. Repeat the airbase-ng control once if node time allows.
   - Goal: verify that the 0.9% low-level control noise is stable and does not
     create rogue candidates.

2. Save the new live evidence under `evidence/` if repository size is acceptable.
   - At minimum, commit Markdown summaries and SHA256 checksums.
   - Commit raw CSV/log files only when they are needed for reproducibility and
     size remains manageable.

3. Use the zero-day hostapd 3-pair aggregate as the main final-report evidence.
   - It is the cleanest repeated result: 100% detection and 0% false positives.

4. Present airbase-ng and takeover as strengthening extensions.
   - airbase-ng: commodity attacker diversity.
   - takeover: baseline/replacement scenario when the real AP is knocked down.

5. Keep active challenge as secondary evidence.
   - It can support attribution when it matches the suspicious stream.
   - It can be neutral without invalidating the passive detector.

## Report Direction

The final report should present the project as a practical WIDS confidence
engine, not as a perfect AP identity oracle. The strongest supported claim is:

```text
The system detects duplicate AP identity behavior in a zero-day first-contact
setting by using ath9k-exported low-level telemetry to split and rank candidate
over-the-air streams under the same claimed BSSID.
```

The careful limitation statement is:

```text
The detector ranks suspicious RF streams. Direct physical AP attribution requires
external deployment context, such as sensor position, controlled testbed roles,
or additional localization evidence.
```
