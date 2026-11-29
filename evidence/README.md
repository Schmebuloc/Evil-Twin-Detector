# Evidence

| Folder | What it is |
| --- | --- |
| [`r2lab_2026_11_29`](r2lab_2026_11_29/README.md) | **Current results.** R2lab testbed, 28-29 November 2026: 71 attack runs and 11 good-AP-only runs with ground truth, scored by `suspect.py` |
| `active_180_r1` | June 2026, NITOS: one 180 s attack and control pair, used to show that the older ranking follows the sequence counters (`replay_counter_order.py`) |
| `live_2026_06_17` | June 2026, NITOS: early `hostapd` and `airbase-ng` runs with the older detector |
| `additional_zero_day_180_*`, `final_live_demo_*`, `presentation_demo_*` | June 2026, NITOS: reports from the course presentation, produced by the older detector |

The June recordings come from the older detector, whose rogue ranking is unreliable. They show that the alarm
works; they are not evidence for naming the Evil Twin.
