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

The current evidence set contains three attack runs and two good-only control runs. These are useful controlled experiments, but they are baseline-assisted evaluations. They prove that the pipeline detects same-BSSID interleaving and can separate streams when a clean observation window is available.

They do not yet fully prove the main zero-day first-contact scenario where Good and Evil are already active before detector observation.

| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| attack_clean | attack | node080 | node088 | 0 / 195 (0.0%) | 20893 / 24575 (85.0%) | 84 | 10.319 | RSSI_SWING:20883, SEQ_LARGE_JUMP:10823, SEQ_REPLAY_OR_REVERSAL:10068 | PASS_ATTACK |
| attack_node072 | attack | node072 | node088 | 2 / 195 (1.0%) | 8039 / 8136 (98.8%) | 79 | 42.270 | SEQ_LARGE_JUMP:4138, SEQ_REPLAY_OR_REVERSAL:3901, RSSI_SWING:10 | PASS_ATTACK |
| control_node072 | control | node072 | node088 | 0 / 195 (0.0%) | 14 / 33187 (0.0%) | 3 | n/a | RSSI_SWING:14 | PASS_CONTROL |
| attack_stream | attack | node072 | node088 | 0 / 195 (0.0%) | 6412 / 6506 (98.6%) | 95 | 10.194 | SEQ_REPLAY_OR_REVERSAL:3206, SEQ_LARGE_JUMP:3205, LIKELY_ROGUE_STREAM:3203 | PASS_ATTACK |
| control_stream | control | node072 | node088 | 0 / 195 (0.0%) | 0 / 1320 (0.0%) | 0 | n/a | none | PASS_CONTROL |

## What These Results Prove

The current prototype can detect Evil Twin behavior in the NITOS setup when two APs broadcast using the same SSID/BSSID. The strongest evidence is sequence-number interleaving:

- In attack runs, the monitor phase shows thousands of sequence jumps/reversals.
- In the good-only control, there is no critical sequence evidence.
- The control run only shows minor RSSI-only noise, and the rolling score stays very low.
- With stream tracking enabled, the attack run identifies a `LIKELY_ROGUE_STREAM` while the matching control run stays entirely `baseline_like`.

This supports the narrower claim that a passive WIDS assistant can detect commodity Evil Twin behavior and can separate same-BSSID beacon traffic into streams in controlled NITOS experiments.

The original project goal is stricter: no trusted baseline and simultaneous first contact. That now needs to be evaluated with `ZERO_DAY=1`.

## What Is Not Fully Solved Yet

The detector can currently say:

```text
This claimed BSSID is suspicious.
```

It cannot yet reliably say:

```text
node086 is the Evil AP.
```

That limitation is expected because the detector observes over-the-air beacon telemetry, not NITOS node identities. In baseline-assisted mode, stream tracking bridges part of this gap by identifying:

```text
stream 0 = baseline-like
stream 1 = likely rogue
```

This is attribution to an over-the-air stream, not direct physical node naming. In the latest baseline-assisted attack stream run, the detector reported `LIKELY_ROGUE_STREAM:3203`; in the matching good-only stream control, no rogue stream appeared.

For the zero-day setting, this wording must change: no stream is allowed to be treated as known-good just because it was seen first. The detector should instead report multiple candidate streams and assign probabilistic suspicion based on sequence, IE, RSSI, and clock behavior.

## Current Limitations

- RSSI-only noise can appear in good-only runs, but it does not raise the final confidence score significantly.
- Clock-skew features are logged and available, but current detection is dominated by sequence interleaving.
- Evaluation still has a small number of runs. More repetitions are needed for stronger statistical claims.
- The current Evil AP test uses hostapd spoofing. Testing another commodity attack tool would strengthen the evaluation.
- An optional active probe challenge has been added as an attribution-strengthening extension. It should be reported separately from the passive WIDS result.

## Next Technical Steps

1. Pull and run the updated zero-day detector.
   - Use `ZERO_DAY=1 GOOD=node072 EVIL=node086 USER1=node088 USER2= ./master.sh`.
   - Confirm Good and Evil are both active before detector observation starts.
   - Confirm stream roles are candidate labels, not trusted baseline labels.
   - Confirm analyzer output includes `zero_day_candidates` and, when evidence is strong enough, `ZERO_DAY_ROGUE_CANDIDATE`.

2. Validate no-baseline candidate ranking.
   - The detector now exports per-stream `stream_clock_rms_us`, `stream_clock_skew_ppm`, `stream_rogue_rank`, `stream_rogue_score`, and `stream_rogue_reasons`.
   - The ranking uses sequence conflicts, beacon fingerprint fields, transmitter address, RSSI profile, and no-baseline clock behavior.
   - Avoid claiming a single definite Evil AP unless repeated runs make the same candidate pattern appear.

3. Repeat zero-day attack/control runs.
   - At least 3 zero-day attack repetitions.
   - At least 2 zero-day good-only controls.

4. Tune stream thresholds if needed.
   - `--stream-new-cost`
   - `--stream-min-packets`
   - `--stream-seq-window`
   - `--stream-candidate-score`
   - `--stream-fingerprint-weight`
   - `--stream-clock-skew-delta-ppm`

5. Validate clock-skew reporting.
   - Check whether `clock_skew_outlier` appears in attack runs.
   - Confirm it does not appear in good-only zero-day controls.
   - Treat clock skew as supporting evidence unless repeated runs show stable separation.

6. Build final evaluation set.
   - At least 3 zero-day attack repetitions.
   - At least 2 zero-day good-only controls.
   - Optional: test another Evil AP method, such as airbase-ng, if available.

7. Evaluate optional active challenge.
   - Use `ACTIVE_CHALLENGE=1 ZERO_DAY=1 GOOD=node072 EVIL=node086 USER1=node088 USER2=node080 ./master.sh`.
   - Confirm `frame_types` includes `probe_resp`.
   - Compare attack and `RUN_EVIL=0` active-challenge controls.
   - Present this as optional validation, not as the core passive detector.

## Report Direction

The final report should present the project as a practical confidence engine, not as a perfect AP identity oracle. The strongest claim supported so far is:

```text
The system reliably detects that a claimed AP identity is being transmitted by multiple sources in controlled NITOS Evil Twin experiments, while remaining quiet in good-only control conditions.
```

The baseline-assisted stream-attribution claim has first evidence:

```text
The system can separate the suspicious BSSID into baseline-like and likely-rogue beacon streams.
```

The true zero-day claim now has the required implementation path: no trusted baseline, candidate stream separation, and probabilistic rogue candidate ranking. It still needs repeated `ZERO_DAY=1` attack/control runs before presenting it as the final result.
