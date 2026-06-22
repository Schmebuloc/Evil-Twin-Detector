# Evil Twin Detector Live Evidence Report

## Executive Summary

- Detected attacks: 1/1 (100.0%)
- Clean controls: 1/1; false-positive rate 0.0%
- Median zero-day detection delay: 0.409 seconds
- Mean attack alert rate: 50.3%; mean control alert rate: 0.0%
- All attack runs produced a ranked zero-day rogue candidate stream.
- All control runs stayed at one candidate stream with no rogue candidate.

## Experiment Setup

- Good AP node(s): node084
- Evil AP node(s): node069
- Detector node(s): node073
- Target BSSID(s): 7c:c3:a1:a8:0b:60
- Zero-day first-contact mode: yes
- Active probe challenge: not used

## Evaluation Table

| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Candidate streams | Top candidate | Active response | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| presentation_attack | zero_day_attack | node084 | node073 | 0 / 0 (0.0%) | 590 / 1172 (50.3%) | 2 | s1 score=57.0 clock_rms=27.778us clock_skew=-12.540ppm reasons=sequence_conflicts:582, fingerprint_changes:507 | none | 88 | 0.409 | SEQ_REPLAY_OR_REVERSAL:586, ZERO_DAY_ROGUE_CANDIDATE:582, RSSI_SWING:8 | PASS_ZERO_DAY_DETECTION |
| presentation_control | zero_day_control | node084 | node073 | 0 / 0 (0.0%) | 0 / 584 (0.0%) | 1 | s0 score=0.0 clock_rms=60.421us clock_skew=-11.812ppm reasons=none | none | 0 | n/a | none | PASS_ZERO_DAY_CONTROL |

## Aggregate Metrics

| Scope | Attacks detected | Detection rate | Clean controls | False-positive rate | Median detect delay | Mean attack alert rate | Mean control alert rate | Mean attack max rolling | Active attacks supported | Active controls with events |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All runs | 1/1 | 100.0% | 1/1 | 0.0% | 0.409 | 50.3% | 0.0% | 88.0 | n/a | 0 |
| Zero-day | 1/1 | 100.0% | 1/1 | 0.0% | 0.409 | 50.3% | 0.0% | 88.0 | n/a | 0 |

## Why Detection Worked

The modified ath9k driver exports beacon/probe-response telemetry such as BSSID, sequence number, TSF, RSSI, receive timestamp, transmitter address, frame type, and beacon fingerprint fields. The user-space detector uses this low-level telemetry to separate candidate streams under one claimed BSSID. In attack runs, repeated sequence jumps/reversals and fingerprint changes show that the same AP identity is being emitted by inconsistent sources. In control runs, the stream remains stable and no rogue candidate is ranked.

## Active Challenge Interpretation

The active challenge is treated as supporting evidence, not the core detection mechanism. A run can pass through passive stream evidence even if active responses are neutral. When probe responses consistently match the suspicious candidate stream, active evidence strengthens the attribution.

## Per-Run Details

### presentation_attack

- Type: zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 590 / 1172 (50.3%)
- Candidate streams: 2
- Top candidate: s1 score=57.0 clock_rms=27.778us clock_skew=-12.540ppm reasons=sequence_conflicts:582, fingerprint_changes:507
- Active response: none
- Active interpretation: not used
- Detection delay: 0.409 seconds
- Top monitor events: SEQ_REPLAY_OR_REVERSAL:586, ZERO_DAY_ROGUE_CANDIDATE:582, RSSI_SWING:8

### presentation_control

- Type: zero_day_control
- Verdict: PASS_ZERO_DAY_CONTROL
- Monitor alerts: 0 / 584 (0.0%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=60.421us clock_skew=-11.812ppm reasons=none
- Active response: none
- Active interpretation: not used
- Detection delay: n/a seconds
- Top monitor events: none

## Limitations

- The detector ranks over-the-air streams; it does not directly name the physical attacker node in a real deployment.
- Active challenge evidence can be neutral, depending on which AP responds to probes and whether responses match a ranked stream.
- Simulation output is useful for regression testing only; live NITOS CSV/log/meta files are the RF evidence.

## Conclusion

The live evidence supports the main project claim: the detector can identify duplicate AP identity behavior in a zero-day first-contact setting without trusting a pre-existing legitimate baseline. The detector should be presented as a stream-level WIDS confidence engine: it detects that a claimed BSSID is being transmitted by inconsistent over-the-air streams, ranks the suspicious candidate stream, and uses active probing as supporting evidence when it matches that candidate. It does not claim magical physical-node attribution from RF observations alone.

