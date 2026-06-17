| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Candidate streams | Top candidate | Active response | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| active_attack_180_r1 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 1750 / 3536 (49.5%) | 2 | s1 score=60.0 clock_rms=15.582us clock_skew=-4.270ppm reasons=sequence_conflicts:1746, fingerprint_changes:1545 | matched=s0 34/34 (100.0%) support_events=0 | 74 | 0.457 | SEQ_REPLAY_OR_REVERSAL:1750, ZERO_DAY_ROGUE_CANDIDATE:1746, NEW_BEACON_STREAM:1 | PASS_ZERO_DAY_DETECTION |
| active_control_180_r1 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 4 / 1772 (0.2%) | 1 | s0 score=0.0 clock_rms=9.474us clock_skew=-4.180ppm reasons=none | matched=s0 18/18 (100.0%) support_events=0 | 3 | n/a | RSSI_SWING:4 | PASS_ZERO_DAY_CONTROL |

## Aggregate Metrics

| Scope | Attacks detected | Detection rate | Clean controls | False-positive rate | Median detect delay | Mean attack alert rate | Mean control alert rate | Mean attack max rolling | Active attacks supported | Active controls with events |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All runs | 1/1 | 100.0% | 1/1 | 0.0% | 0.457 | 49.5% | 0.2% | 74.0 | 0.0% | 0 |
| Zero-day | 1/1 | 100.0% | 1/1 | 0.0% | 0.457 | 49.5% | 0.2% | 74.0 | 0.0% | 0 |
| Active zero-day | 1/1 | 100.0% | 1/1 | 0.0% | 0.457 | 49.5% | 0.2% | 74.0 | 0.0% | 0 |
