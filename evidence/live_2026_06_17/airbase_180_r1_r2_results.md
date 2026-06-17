| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Candidate streams | Top candidate | Active response | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| airbase_attack_180_r1_node072_node088 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 6667 / 6736 (99.0%) | 2 | s0 score=85.0 clock_rms=23.575us clock_skew=-4.603ppm reasons=fingerprint_minority:2856, fingerprint_changes:2643 | matched=s1 89/795 (11.2%) support_events=0 | 100 | 0.444 | IE_LEN_CHANGE:5863, ZERO_DAY_ROGUE_CANDIDATE:2943, SEQ_REPLAY_OR_REVERSAL:2932 | PASS_ZERO_DAY_DETECTION |
| airbase_attack_180_r2_node072_node088 | active_zero_day_attack | node072 | node088 | 0 / 0 (0.0%) | 9880 / 9992 (98.9%) | 2 | s1 score=85.0 clock_rms=28.030us clock_skew=-4.670ppm reasons=fingerprint_minority:4443, fingerprint_changes:4421 | matched=s0 128/1000 (12.8%) support_events=0 | 100 | 0.489 | IE_LEN_CHANGE:8852, ZERO_DAY_ROGUE_CANDIDATE:4472, SEQ_REPLAY_OR_REVERSAL:4265 | PASS_ZERO_DAY_DETECTION |
| airbase_control_180_r1_node072_node088 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 40 / 4380 (0.9%) | 1 | s0 score=0.0 clock_rms=29.755us clock_skew=-4.712ppm reasons=none | matched=s0 135/135 (100.0%) support_events=0 | 27 | n/a | ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY:36, RSSI_SWING:4 | CHECK_ZERO_DAY_CONTROL |
| airbase_control_180_r2_node072_node088 | active_zero_day_control | node072 | node088 | 0 / 0 (0.0%) | 0 / 4670 (0.0%) | 1 | s0 score=0.0 clock_rms=42.316us clock_skew=-4.364ppm reasons=none | matched=s0 114/114 (100.0%) support_events=0 | 0 | n/a | none | PASS_ZERO_DAY_CONTROL |

## Aggregate Metrics

| Scope | Attacks detected | Detection rate | Clean controls | False-positive rate | Median detect delay | Mean attack alert rate | Mean control alert rate | Mean attack max rolling | Active attacks supported | Active controls with events |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All runs | 2/2 | 100.0% | 1/2 | 50.0% | 0.467 | 98.9% | 0.5% | 100.0 | 0.0% | 0 |
| Zero-day | 2/2 | 100.0% | 1/2 | 50.0% | 0.467 | 98.9% | 0.5% | 100.0 | 0.0% | 0 |
| Active zero-day | 2/2 | 100.0% | 1/2 | 50.0% | 0.467 | 98.9% | 0.5% | 100.0 | 0.0% | 0 |
