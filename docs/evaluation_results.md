# NITOS evaluation table (June 2026)

> **Historical document (June 2026, NITOS).** Written before the R2lab evaluation. Its claim that the zero-day
> ranking identifies the rogue access point did not hold up: a replay showed the ranking follows the sequence
> counters. The attack *alarm* still works. For current results, see the [main README](../README.md).

| Run | Type | Good | Detector | Baseline alerts | Monitor alerts | Max rolling | Detect delay | Top monitor events | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| attack_clean | attack | node080 | node088 | 0 / 195 (0.0%) | 20893 / 24575 (85.0%) | 84 | 10.319 | RSSI_SWING:20883, SEQ_LARGE_JUMP:10823, SEQ_REPLAY_OR_REVERSAL:10068 | PASS_ATTACK |
| attack_node072 | attack | node072 | node088 | 2 / 195 (1.0%) | 8039 / 8136 (98.8%) | 79 | 42.270 | SEQ_LARGE_JUMP:4138, SEQ_REPLAY_OR_REVERSAL:3901, RSSI_SWING:10 | PASS_ATTACK |
| control_node072 | control | node072 | node088 | 0 / 195 (0.0%) | 14 / 33187 (0.0%) | 3 | n/a | RSSI_SWING:14 | PASS_CONTROL |
| attack_stream | attack | node072 | node088 | 0 / 195 (0.0%) | 6412 / 6506 (98.6%) | 95 | 10.194 | SEQ_REPLAY_OR_REVERSAL:3206, SEQ_LARGE_JUMP:3205, LIKELY_ROGUE_STREAM:3203 | PASS_ATTACK |
| control_stream | control | node072 | node088 | 0 / 195 (0.0%) | 0 / 1320 (0.0%) | 0 | n/a | none | PASS_CONTROL |
