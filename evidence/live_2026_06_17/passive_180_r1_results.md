| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Candidate streams | Top candidate | Active response | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| passive_attack_180_r1_node072_node088 | zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 1760 / 3517 (50.0%) | 2 | s1 score=60.0 clock_rms=44.254us clock_skew=-4.610ppm reasons=sequence_conflicts:1755, fingerprint_changes:1697 | none | 88 | 0.410 | SEQ_REPLAY_OR_REVERSAL:1759, ZERO_DAY_ROGUE_CANDIDATE:1755, RSSI_SWING:2 | PASS_ZERO_DAY_DETECTION |
| passive_control_180_r1_node072_node088 | zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 0 / 1758 (0.0%) | 1 | s0 score=0.0 clock_rms=23.432us clock_skew=-3.923ppm reasons=none | none | 0 | n/a | none | PASS_ZERO_DAY_CONTROL |

## Aggregate Metrics

| Scope | Attacks detected | Detection rate | Clean controls | False-positive rate | Median detect delay | Mean attack alert rate | Mean control alert rate | Mean attack max rolling | Active attacks supported | Active controls with events |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All runs | 1/1 | 100.0% | 1/1 | 0.0% | 0.410 | 50.0% | 0.0% | 88.0 | n/a | 0 |
| Zero-day | 1/1 | 100.0% | 1/1 | 0.0% | 0.410 | 50.0% | 0.0% | 88.0 | n/a | 0 |
