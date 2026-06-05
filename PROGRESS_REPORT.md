# Evil Twin Detector Progress Report

Date: 2026-06-05

## Project Scope

This project is currently a practical Evil Twin detection assistant for an ath9k-based WIDS setup. It focuses on passive monitoring of beacon frames through a modified ath9k driver and a Python user-space detector.

The goal is not to make a binary cryptographic proof of identity. The goal is to produce a confidence-based warning that a claimed AP identity is being transmitted by more than one physical source, especially in the zero-day first-contact scenario where no long historical baseline exists.

## Current Implementation Status

The current system implements the core pipeline promised in the proposal:

- Modified ath9k telemetry extraction from beacon frames.
- Netlink bridge from kernel space to user space.
- Python live detector with target-BSSID filtering.
- Baseline and monitor phases.
- CSV evidence logging.
- Multi-feature heuristic scoring.
- Experiment metadata logging.
- Attack/control result summarization.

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

## Current Evaluation Results

The current evidence set contains two attack runs and one good-only control run.

| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| attack_clean | attack | node080 | node088 | 0 / 195 (0.0%) | 20893 / 24575 (85.0%) | 84 | 10.319 | RSSI_SWING:20883, SEQ_LARGE_JUMP:10823, SEQ_REPLAY_OR_REVERSAL:10068 | PASS_ATTACK |
| attack_node072 | attack | node072 | node088 | 2 / 195 (1.0%) | 8039 / 8136 (98.8%) | 79 | 42.270 | SEQ_LARGE_JUMP:4138, SEQ_REPLAY_OR_REVERSAL:3901, RSSI_SWING:10 | PASS_ATTACK |
| control_node072 | control | node072 | node088 | 0 / 195 (0.0%) | 14 / 33187 (0.0%) | 3 | n/a | RSSI_SWING:14 | PASS_CONTROL |

## What These Results Prove

The current prototype can detect Evil Twin behavior in the NITOS setup when two APs broadcast using the same SSID/BSSID. The strongest evidence is sequence-number interleaving:

- In attack runs, the monitor phase shows thousands of sequence jumps/reversals.
- In the good-only control, there is no critical sequence evidence.
- The control run only shows minor RSSI-only noise, and the rolling score stays very low.

This supports the core claim that a passive WIDS assistant can detect commodity Evil Twin behavior without relying on a long historical baseline.

## What Is Not Fully Solved Yet

The detector can currently say:

```text
This claimed BSSID is suspicious.
```

It cannot yet reliably say:

```text
node086 is the Evil AP.
```

That limitation is expected because the detector observes over-the-air beacon telemetry, not NITOS node identities. The new stream-tracking work is intended to bridge part of this gap by identifying:

```text
stream 0 = baseline-like
stream 1 = likely rogue
```

This is attribution to an over-the-air stream, not direct physical node naming.

## Current Limitations

- RSSI-only noise can appear in good-only runs, but it does not raise the final confidence score significantly.
- Clock-skew features are logged and available, but current detection is dominated by sequence interleaving.
- Evaluation has only a small number of runs. More repetitions are needed for stronger statistical claims.
- The current Evil AP test uses hostapd spoofing. Testing another commodity attack tool would strengthen the evaluation.

## Next Technical Steps

1. Validate the new stream-attribution logic.
   - Pull the updated detector.
   - Run one attack test.
   - Confirm `NEW_BEACON_STREAM` and `LIKELY_ROGUE_STREAM` appear in monitor phase.
   - Confirm the CSV includes `stream_id`, `stream_role`, and `stream_rssi_avg`.

2. Repeat the good-only control after stream tracking.
   - Confirm no `LIKELY_ROGUE_STREAM` appears.
   - Confirm rolling confidence remains low.

3. Tune stream thresholds if needed.
   - `--stream-new-cost`
   - `--stream-min-packets`
   - `--stream-seq-window`

4. Strengthen clock-skew reporting.
   - Decide whether clock skew is a main detection feature or supporting evidence.
   - Compare baseline and monitor `clock_skew_ppm` across repeated runs.

5. Build final evaluation set.
   - At least 3 attack repetitions.
   - At least 2 good-only controls.
   - Optional: test another Evil AP method, such as airbase-ng, if available.

## Report Direction

The final report should present the project as a practical confidence engine, not as a perfect AP identity oracle. The strongest claim supported so far is:

```text
The system reliably detects that a claimed AP identity is being transmitted by multiple sources in controlled NITOS Evil Twin experiments, while remaining quiet in good-only control conditions.
```

The next claim to validate is:

```text
The system can separate the suspicious BSSID into baseline-like and likely-rogue beacon streams.
```
