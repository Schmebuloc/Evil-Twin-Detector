# Evil Twin Detector Live Evidence Report

## Executive Summary

- Detected attacks: 5/5 (100.0%)
- Clean controls: 4/5; false-positive rate 20.0%
- Median zero-day detection delay: 0.457 seconds
- Mean attack alert rate: 79.3%; mean control alert rate: 0.3%
- All attack runs produced a ranked zero-day rogue candidate stream.
- All control runs stayed at one candidate stream with no rogue candidate.
- Active challenge supported the suspicious stream in: active_attack_r2.
- Active challenge was neutral in: active_attack_r1, active_attack_r3, airbase_attack_r1, airbase_attack_r2; passive stream evidence still detected the attack.

## Experiment Setup

- Good AP node(s): node072
- Evil AP node(s): node073, node086
- Detector node(s): node088
- Target BSSID(s): 7c:c3:a1:a8:1b:71
- Zero-day first-contact mode: yes
- Active probe challenge: enabled

## Evaluation Table

| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Candidate streams | Top candidate | Active response | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| active_attack_r1 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 1750 / 3536 (49.5%) | 2 | s1 score=60.0 clock_rms=15.582us clock_skew=-4.270ppm reasons=sequence_conflicts:1746, fingerprint_changes:1545 | matched=s0 34/34 (100.0%) support_events=0 | 74 | 0.457 | SEQ_REPLAY_OR_REVERSAL:1750, ZERO_DAY_ROGUE_CANDIDATE:1746, NEW_BEACON_STREAM:1 | PASS_ZERO_DAY_DETECTION |
| active_attack_r2 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 11238 / 11256 (99.8%) | 3 | s1 score=60.0 clock_rms=31.630us clock_skew=-5.226ppm reasons=sequence_conflicts:5509, fingerprint_changes:5413 | matched=s1 240/249 (96.4%) support_events=235 | 100 | 0.509 | SEQ_LARGE_JUMP:5652, ZERO_DAY_ROGUE_CANDIDATE:5605, SEQ_REPLAY_OR_REVERSAL:5331 | PASS_ZERO_DAY_DETECTION |
| active_attack_r3 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 5301 / 10719 (49.5%) | 2 | s1 score=60.0 clock_rms=34.703us clock_skew=-4.845ppm reasons=sequence_conflicts:5265, fingerprint_changes:5031 | matched=s0 95/183 (51.9%) support_events=0 | 88 | 0.409 | ZERO_DAY_ROGUE_CANDIDATE:5265, SEQ_REPLAY_OR_REVERSAL:5134, SEQ_LARGE_JUMP:132 | PASS_ZERO_DAY_DETECTION |
| active_control_r1 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 4 / 1772 (0.2%) | 1 | s0 score=0.0 clock_rms=9.474us clock_skew=-4.180ppm reasons=none | matched=s0 18/18 (100.0%) support_events=0 | 3 | n/a | RSSI_SWING:4 | PASS_ZERO_DAY_CONTROL |
| active_control_r2 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 2 / 5466 (0.0%) | 1 | s0 score=0.0 clock_rms=31.155us clock_skew=-4.994ppm reasons=none | matched=s0 166/166 (100.0%) support_events=0 | 3 | n/a | RSSI_SWING:2 | PASS_ZERO_DAY_CONTROL |
| active_control_r3 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 8 / 5390 (0.1%) | 1 | s0 score=0.0 clock_rms=34.665us clock_skew=-4.892ppm reasons=none | matched=s0 118/118 (100.0%) support_events=0 | 3 | n/a | RSSI_SWING:8 | PASS_ZERO_DAY_CONTROL |
| airbase_attack_r1 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 6667 / 6736 (99.0%) | 2 | s0 score=85.0 clock_rms=23.575us clock_skew=-4.603ppm reasons=fingerprint_minority:2856, fingerprint_changes:2643 | matched=s1 89/795 (11.2%) support_events=0 | 100 | 0.444 | IE_LEN_CHANGE:5863, ZERO_DAY_ROGUE_CANDIDATE:2943, SEQ_REPLAY_OR_REVERSAL:2932 | PASS_ZERO_DAY_DETECTION |
| airbase_attack_r2 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 9880 / 9992 (98.9%) | 2 | s1 score=85.0 clock_rms=28.030us clock_skew=-4.670ppm reasons=fingerprint_minority:4443, fingerprint_changes:4421 | matched=s0 128/1000 (12.8%) support_events=0 | 100 | 0.489 | IE_LEN_CHANGE:8852, ZERO_DAY_ROGUE_CANDIDATE:4472, SEQ_REPLAY_OR_REVERSAL:4265 | PASS_ZERO_DAY_DETECTION |
| airbase_control_r1 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 40 / 4380 (0.9%) | 1 | s0 score=0.0 clock_rms=29.755us clock_skew=-4.712ppm reasons=none | matched=s0 135/135 (100.0%) support_events=0 | 27 | n/a | ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY:36, RSSI_SWING:4 | CHECK_ZERO_DAY_CONTROL |
| airbase_control_r2 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 0 / 4670 (0.0%) | 1 | s0 score=0.0 clock_rms=42.316us clock_skew=-4.364ppm reasons=none | matched=s0 114/114 (100.0%) support_events=0 | 0 | n/a | none | PASS_ZERO_DAY_CONTROL |
| passive_attack_r1 | zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 1760 / 3517 (50.0%) | 2 | s1 score=60.0 clock_rms=44.254us clock_skew=-4.610ppm reasons=sequence_conflicts:1755, fingerprint_changes:1697 | none | 88 | 0.410 | SEQ_REPLAY_OR_REVERSAL:1759, ZERO_DAY_ROGUE_CANDIDATE:1755, RSSI_SWING:2 | PASS_ZERO_DAY_DETECTION |
| passive_control_r1 | zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 0 / 1758 (0.0%) | 1 | s0 score=0.0 clock_rms=23.432us clock_skew=-3.923ppm reasons=none | none | 0 | n/a | none | PASS_ZERO_DAY_CONTROL |

## Aggregate Metrics

| Scope | Attacks detected | Detection rate | Clean controls | False-positive rate | Median detect delay | Mean attack alert rate | Mean control alert rate | Mean attack max rolling | Active attacks supported | Active controls with events |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All runs | 6/6 | 100.0% | 5/6 | 16.7% | 0.450 | 74.4% | 0.2% | 91.7 | 20.0% | 0 |
| Zero-day | 6/6 | 100.0% | 5/6 | 16.7% | 0.450 | 74.4% | 0.2% | 91.7 | 20.0% | 0 |
| Active zero-day | 5/5 | 100.0% | 4/5 | 20.0% | 0.457 | 79.3% | 0.3% | 92.4 | 20.0% | 0 |

## Why Detection Worked

The modified ath9k driver exports beacon/probe-response telemetry such as BSSID, sequence number, TSF, RSSI, receive timestamp, transmitter address, frame type, and beacon fingerprint fields. The user-space detector uses this low-level telemetry to separate candidate streams under one claimed BSSID. In attack runs, repeated sequence jumps/reversals and fingerprint changes show that the same AP identity is being emitted by inconsistent sources. In control runs, the stream remains stable and no rogue candidate is ranked.

## Active Challenge Interpretation

The active challenge is treated as supporting evidence, not the core detection mechanism. A run can pass through passive stream evidence even if active responses are neutral. When probe responses consistently match the suspicious candidate stream, active evidence strengthens the attribution.

## Per-Run Details

### active_attack_r1

- Type: active_zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 1750 / 3536 (49.5%)
- Candidate streams: 2
- Top candidate: s1 score=60.0 clock_rms=15.582us clock_skew=-4.270ppm reasons=sequence_conflicts:1746, fingerprint_changes:1545
- Active response: matched=s0 34/34 (100.0%) support_events=0
- Active interpretation: neutral
- Detection delay: 0.457 seconds
- Top monitor events: SEQ_REPLAY_OR_REVERSAL:1750, ZERO_DAY_ROGUE_CANDIDATE:1746, NEW_BEACON_STREAM:1

### active_attack_r2

- Type: active_zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 11238 / 11256 (99.8%)
- Candidate streams: 3
- Top candidate: s1 score=60.0 clock_rms=31.630us clock_skew=-5.226ppm reasons=sequence_conflicts:5509, fingerprint_changes:5413
- Active response: matched=s1 240/249 (96.4%) support_events=235
- Active interpretation: supported suspicious stream
- Detection delay: 0.509 seconds
- Top monitor events: SEQ_LARGE_JUMP:5652, ZERO_DAY_ROGUE_CANDIDATE:5605, SEQ_REPLAY_OR_REVERSAL:5331

### active_attack_r3

- Type: active_zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 5301 / 10719 (49.5%)
- Candidate streams: 2
- Top candidate: s1 score=60.0 clock_rms=34.703us clock_skew=-4.845ppm reasons=sequence_conflicts:5265, fingerprint_changes:5031
- Active response: matched=s0 95/183 (51.9%) support_events=0
- Active interpretation: neutral
- Detection delay: 0.409 seconds
- Top monitor events: ZERO_DAY_ROGUE_CANDIDATE:5265, SEQ_REPLAY_OR_REVERSAL:5134, SEQ_LARGE_JUMP:132

### active_control_r1

- Type: active_zero_day_control
- Verdict: PASS_ZERO_DAY_CONTROL
- Monitor alerts: 4 / 1772 (0.2%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=9.474us clock_skew=-4.180ppm reasons=none
- Active response: matched=s0 18/18 (100.0%) support_events=0
- Active interpretation: neutral
- Detection delay: n/a seconds
- Top monitor events: RSSI_SWING:4

### active_control_r2

- Type: active_zero_day_control
- Verdict: PASS_ZERO_DAY_CONTROL
- Monitor alerts: 2 / 5466 (0.0%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=31.155us clock_skew=-4.994ppm reasons=none
- Active response: matched=s0 166/166 (100.0%) support_events=0
- Active interpretation: neutral
- Detection delay: n/a seconds
- Top monitor events: RSSI_SWING:2

### active_control_r3

- Type: active_zero_day_control
- Verdict: PASS_ZERO_DAY_CONTROL
- Monitor alerts: 8 / 5390 (0.1%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=34.665us clock_skew=-4.892ppm reasons=none
- Active response: matched=s0 118/118 (100.0%) support_events=0
- Active interpretation: neutral
- Detection delay: n/a seconds
- Top monitor events: RSSI_SWING:8

### airbase_attack_r1

- Type: active_zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 6667 / 6736 (99.0%)
- Candidate streams: 2
- Top candidate: s0 score=85.0 clock_rms=23.575us clock_skew=-4.603ppm reasons=fingerprint_minority:2856, fingerprint_changes:2643
- Active response: matched=s1 89/795 (11.2%) support_events=0
- Active interpretation: neutral
- Detection delay: 0.444 seconds
- Top monitor events: IE_LEN_CHANGE:5863, ZERO_DAY_ROGUE_CANDIDATE:2943, SEQ_REPLAY_OR_REVERSAL:2932

### airbase_attack_r2

- Type: active_zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 9880 / 9992 (98.9%)
- Candidate streams: 2
- Top candidate: s1 score=85.0 clock_rms=28.030us clock_skew=-4.670ppm reasons=fingerprint_minority:4443, fingerprint_changes:4421
- Active response: matched=s0 128/1000 (12.8%) support_events=0
- Active interpretation: neutral
- Detection delay: 0.489 seconds
- Top monitor events: IE_LEN_CHANGE:8852, ZERO_DAY_ROGUE_CANDIDATE:4472, SEQ_REPLAY_OR_REVERSAL:4265

### airbase_control_r1

- Type: active_zero_day_control
- Verdict: CHECK_ZERO_DAY_CONTROL
- Monitor alerts: 40 / 4380 (0.9%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=29.755us clock_skew=-4.712ppm reasons=none
- Active response: matched=s0 135/135 (100.0%) support_events=0
- Active interpretation: neutral
- Detection delay: n/a seconds
- Top monitor events: ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY:36, RSSI_SWING:4

### airbase_control_r2

- Type: active_zero_day_control
- Verdict: PASS_ZERO_DAY_CONTROL
- Monitor alerts: 0 / 4670 (0.0%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=42.316us clock_skew=-4.364ppm reasons=none
- Active response: matched=s0 114/114 (100.0%) support_events=0
- Active interpretation: neutral
- Detection delay: n/a seconds
- Top monitor events: none

### passive_attack_r1

- Type: zero_day_attack
- Verdict: PASS_ZERO_DAY_DETECTION
- Monitor alerts: 1760 / 3517 (50.0%)
- Candidate streams: 2
- Top candidate: s1 score=60.0 clock_rms=44.254us clock_skew=-4.610ppm reasons=sequence_conflicts:1755, fingerprint_changes:1697
- Active response: none
- Active interpretation: not used
- Detection delay: 0.410 seconds
- Top monitor events: SEQ_REPLAY_OR_REVERSAL:1759, ZERO_DAY_ROGUE_CANDIDATE:1755, RSSI_SWING:2

### passive_control_r1

- Type: zero_day_control
- Verdict: PASS_ZERO_DAY_CONTROL
- Monitor alerts: 0 / 1758 (0.0%)
- Candidate streams: 1
- Top candidate: s0 score=0.0 clock_rms=23.432us clock_skew=-3.923ppm reasons=none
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
