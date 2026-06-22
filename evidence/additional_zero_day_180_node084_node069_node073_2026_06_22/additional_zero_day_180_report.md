# Evil Twin Detector Live Evidence Report

## Executive Summary

- Detected attacks: 2/2 (100.0%)
- Clean controls: 1/2; false-positive rate 50.0%
- Median zero-day detection delay: 0.438 seconds
- Mean attack alert rate: 74.4%; mean control alert rate: 0.9%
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
| zero_day_attack_r1 | zero_day_attack | node084 | node073 | 0 / 0 (0.0%) | 3439 / 3496 (98.4%) | 2 | s1 score=70.0 clock_rms=10.271us clock_skew=-13.322ppm reasons=sequence_conflicts:1743, fingerprint_changes:1609 | none | 100 | 0.410 | RSSI_SWING:3395, SEQ_REPLAY_OR_REVERSAL:1745, ZERO_DAY_ROGUE_CANDIDATE:1743 | PASS_ZERO_DAY_DETECTION |
| zero_day_control_r1 | zero_day_control | node084 | node073 | 0 / 0 (0.0%) | 12 / 1749 (0.7%) | 1 | s0 score=0.0 clock_rms=9.595us clock_skew=-12.889ppm reasons=none | none | 3 | n/a | RSSI_SWING:12 | PASS_ZERO_DAY_CONTROL |
| zero_day_attack_r2 | zero_day_attack | node084 | node073 | 0 / 0 (0.0%) | 1773 / 3517 (50.4%) | 2 | s1 score=75.0 clock_rms=36.120us clock_skew=-12.481ppm reasons=sequence_conflicts:1754, fingerprint_changes:1621 | none | 81 | 0.466 | SEQ_REPLAY_OR_REVERSAL:1758, ZERO_DAY_ROGUE_CANDIDATE:1754, RSSI_SWING:30 | PASS_ZERO_DAY_DETECTION |
| zero_day_control_r2 | zero_day_control | node084 | node073 | 0 / 0 (0.0%) | 18 / 1757 (1.0%) | 1 | s0 score=0.0 clock_rms=33.315us clock_skew=-12.638ppm reasons=none | none | 3 | n/a | RSSI_SWING:18 | CHECK_ZERO_DAY_CONTROL |

## Aggregate Metrics

| Scope | Attacks detected | Detection rate | Clean controls | False-positive rate | Median detect delay | Mean attack alert rate | Mean control alert rate | Mean attack max rolling | Active attacks supported | Active controls with events |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All runs | 2/2 | 100.0% | 1/2 | 50.0% | 0.438 | 74.4% | 0.9% | 90.5 | n/a | 0 |
| Zero-day | 2/2 | 100.0% | 1/2 | 50.0% | 0.438 | 74.4% | 0.9% | 90.5 | n/a | 0 |

## Why Detection Worked

The modified ath9k driver exports beacon/probe-response telemetry such as BSSID, sequence number, TSF, RSSI, receive timestamp, transmitter address, frame type, and beacon fingerprint fields. The user-space detector uses this low-level telemetry to separate candidate streams under one claimed BSSID. In attack runs, repeated sequence jumps/reversals and fingerprint changes show that the same AP identity is being emitted by inconsistent sources. In control runs, the stream remains stable and no rogue candidate is ranked.

## Active Challenge Interpretation

The active challenge is treated as supporting evidence, not the core detection mechanism. A run can pass through passive stream evidence even if active responses are neutral. When probe responses consistently match the suspicious candidate stream, active evidence strengthens the attribution.

## Per-Run Details

### zero_day_attack_r1

- Type: zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 3439 / 3496 (98.4%)
- Candidate streams: 2
- Top candidate: s1 score=70.0 clock_rms=10.271us clock_skew=-13.322ppm reasons=sequence_conflicts:1743, fingerprint_changes:1609
- Active response: none
- Active interpretation: not used
- Detection delay: 0.410 seconds
- Top monitor events: RSSI_SWING:3395, SEQ_REPLAY_OR_REVERSAL:1745, ZERO_DAY_ROGUE_CANDIDATE:1743

### zero_day_control_r1

- Type: zero_day_control
- Verdict: PASS_ZERO_DAY_CONTROL
- Monitor alerts: 12 / 1749 (0.7%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=9.595us clock_skew=-12.889ppm reasons=none
- Active response: none
- Active interpretation: not used
- Detection delay: n/a seconds
- Top monitor events: RSSI_SWING:12

### zero_day_attack_r2

- Type: zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 1773 / 3517 (50.4%)
- Candidate streams: 2
- Top candidate: s1 score=75.0 clock_rms=36.120us clock_skew=-12.481ppm reasons=sequence_conflicts:1754, fingerprint_changes:1621
- Active response: none
- Active interpretation: not used
- Detection delay: 0.466 seconds
- Top monitor events: SEQ_REPLAY_OR_REVERSAL:1758, ZERO_DAY_ROGUE_CANDIDATE:1754, RSSI_SWING:30

### zero_day_control_r2

- Type: zero_day_control
- Verdict: CHECK_ZERO_DAY_CONTROL
- Monitor alerts: 18 / 1757 (1.0%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=33.315us clock_skew=-12.638ppm reasons=none
- Active response: none
- Active interpretation: not used
- Detection delay: n/a seconds
- Top monitor events: RSSI_SWING:18

## Limitations

- The detector ranks over-the-air streams; it does not directly name the physical attacker node in a real deployment.
- Active challenge evidence can be neutral, depending on which AP responds to probes and whether responses match a ranked stream.
- Simulation output is useful for regression testing only; live NITOS CSV/log/meta files are the RF evidence.

## Conclusion

The live evidence supports the main project claim: the detector can identify duplicate AP identity behavior in a zero-day first-contact setting without trusting a pre-existing legitimate baseline. The detector should be presented as a stream-level WIDS confidence engine: it detects that a claimed BSSID is being transmitted by inconsistent over-the-air streams, ranks the suspicious candidate stream, and uses active probing as supporting evidence when it matches that candidate. It does not claim magical physical-node attribution from RF observations alone.

