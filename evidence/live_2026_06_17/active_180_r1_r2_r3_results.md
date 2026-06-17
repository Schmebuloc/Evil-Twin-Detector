| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Candidate streams | Top candidate | Active response | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| active_attack_180_r1 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 1750 / 3536 (49.5%) | 2 | s1 score=60.0 clock_rms=15.582us clock_skew=-4.270ppm reasons=sequence_conflicts:1746, fingerprint_changes:1545 | matched=s0 34/34 (100.0%) support_events=0 | 74 | 0.457 | SEQ_REPLAY_OR_REVERSAL:1750, ZERO_DAY_ROGUE_CANDIDATE:1746, NEW_BEACON_STREAM:1 | PASS_ZERO_DAY_DETECTION |
| active_control_180_r1 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 4 / 1772 (0.2%) | 1 | s0 score=0.0 clock_rms=9.474us clock_skew=-4.180ppm reasons=none | matched=s0 18/18 (100.0%) support_events=0 | 3 | n/a | RSSI_SWING:4 | PASS_ZERO_DAY_CONTROL |
| active_attack_180_r2 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 11238 / 11256 (99.8%) | 3 | s1 score=60.0 clock_rms=31.630us clock_skew=-5.226ppm reasons=sequence_conflicts:5509, fingerprint_changes:5413 | matched=s1 240/249 (96.4%) support_events=235 | 100 | 0.509 | SEQ_LARGE_JUMP:5652, ZERO_DAY_ROGUE_CANDIDATE:5605, SEQ_REPLAY_OR_REVERSAL:5331 | PASS_ZERO_DAY_DETECTION |
| active_control_180_r2 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 2 / 5466 (0.0%) | 1 | s0 score=0.0 clock_rms=31.155us clock_skew=-4.994ppm reasons=none | matched=s0 166/166 (100.0%) support_events=0 | 3 | n/a | RSSI_SWING:2 | PASS_ZERO_DAY_CONTROL |
| active_attack_180_r3 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 5301 / 10719 (49.5%) | 2 | s1 score=60.0 clock_rms=34.703us clock_skew=-4.845ppm reasons=sequence_conflicts:5265, fingerprint_changes:5031 | matched=s0 95/183 (51.9%) support_events=0 | 88 | 0.409 | ZERO_DAY_ROGUE_CANDIDATE:5265, SEQ_REPLAY_OR_REVERSAL:5134, SEQ_LARGE_JUMP:132 | PASS_ZERO_DAY_DETECTION |
| active_control_180_r3 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 8 / 5390 (0.1%) | 1 | s0 score=0.0 clock_rms=34.665us clock_skew=-4.892ppm reasons=none | matched=s0 118/118 (100.0%) support_events=0 | 3 | n/a | RSSI_SWING:8 | PASS_ZERO_DAY_CONTROL |

## Aggregate Metrics

| Scope | Attacks detected | Detection rate | Clean controls | False-positive rate | Median detect delay | Mean attack alert rate | Mean control alert rate | Mean attack max rolling | Active attacks supported | Active controls with events |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All runs | 3/3 | 100.0% | 3/3 | 0.0% | 0.457 | 66.3% | 0.1% | 87.3 | 33.3% | 0 |
| Zero-day | 3/3 | 100.0% | 3/3 | 0.0% | 0.457 | 66.3% | 0.1% | 87.3 | 33.3% | 0 |
| Active zero-day | 3/3 | 100.0% | 3/3 | 0.0% | 0.457 | 66.3% | 0.1% | 87.3 | 33.3% | 0 |
