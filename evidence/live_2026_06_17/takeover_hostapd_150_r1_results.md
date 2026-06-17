| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Candidate streams | Top candidate | Active response | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| takeover_hostapd_150_r1_node072_node088 | active_attack | node072 | node088 | 0 / 341 (0.0%) | 2368 / 2500 (94.7%) | 1 | s1 score=0.0 clock_rms=34.604us clock_skew=-4.894ppm reasons=none | matched=s1 56/60 (93.3%) support_events=0 | 78 | 13.358 | LIKELY_ROGUE_STREAM:2367, TSF_JUMP:1, SEQ_REPLAY_OR_REVERSAL:1 | PASS_ATTACK |

## Aggregate Metrics

| Scope | Attacks detected | Detection rate | Clean controls | False-positive rate | Median detect delay | Mean attack alert rate | Mean control alert rate | Mean attack max rolling | Active attacks supported | Active controls with events |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| All runs | 1/1 | 100.0% | 0/0 | n/a | 13.358 | 94.7% | n/a | 78.0 | 0.0% | 0 |
