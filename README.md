# Evil Twin Detector

Practical Evil Twin detection assistant for an ath9k-based NITOS testbed experiment.

The project monitors beacon telemetry exported from a modified `ath9k` driver through Netlink and detects suspicious behavior when a legitimate AP and evil AP broadcast under the same SSID/BSSID.

## Results (November 2026, R2lab)

Zero-day: no baseline, two access points sharing one SSID and BSSID, seen for the first time.

| | Result |
| --- | --- |
| Attack noticed | 71 of 71 attack runs; no false alarm in 11 good-AP-only runs (about an hour) |
| `airbase-ng` Evil Twin named correctly | 40 of 40 (31 of 31 on runs not examined before the rules were fixed) |
| Identical `hostapd` Evil Twin | cannot be told apart: no suspect named in 31 of 31 |
| Real AP accused by `suspect.py` | never |

The live detector prints this as a `[suspect]` line with its reason, or says it cannot tell. Method, data, limits and
commands to reproduce: [evidence/r2lab_2026_11_29](evidence/r2lab_2026_11_29/README.md).

## Known Limitations

Found in November 2026 by replaying the June recordings and reading the code. The first two concern the older
detector output; use the `[suspect]` line to name an access point.

- **The detector shows that two transmitters share one identity. It does not reliably show which one is the
  rogue.** Each beacon's sequence number is compared with the previous beacon from either radio, so the
  `ZERO_DAY=1` ranking depends on the sequence counters. In the June attack recording, changing only the counters
  made it rank the other radio first (the one taken to be the legitimate AP); with a large counter gap both
  radios tied on score. Reproduce:

  ```bash
  python3 replay_counter_order.py evidence/active_180_r1/active_attack_180_r1_node072_node088.csv
  ```

- **`TSF` is the detector's receive timestamp, not the timestamp inside the beacon.** `recv.c` exports
  `rx_status->mactime`. The timing and clock features (`TSF_JUMP`, `TSF_RX_JITTER`, `TSF_JITTER_VARIANCE`,
  `CLOCK_FIT_RESIDUAL`, `CLOCK_SKEW_SHIFT`, `clock_skew_outlier` and the `clock_*` fields) therefore describe
  reception timing at the detector. They are not access point clock fingerprints.
- **The IE hash differed on every beacon** in the June `active_180_r1` attack and control recordings, so a hash
  change on its own did not distinguish the radios there. The driver included the frame checksum in the parsed
  bytes; it now leaves it out. On R2lab each radio's beacons then took only a couple of forms.

## Probing and Transmitter Profiles

With `ACTIVE_CHALLENGE=1` a fourth node (`USER2`) probes for the network name, for any network and for a made-up
name. For campaigns set `PROBER=<node>`. The driver also records probe requests, the transmitter's own beacon
timestamp, the receive rate code and the retry flag. `python3 probe_profile.py detector.csv <bssid>` tells
transmitters apart by their clocks and reports uptime, timing noise, signal strength and how often and how
quickly each answered. It only describes the transmitters; `suspect.py` makes the decision.

## Node Roles

Current four-node reservation layout:

| Role | Node |
| --- | --- |
| Good AP | `node072` |
| Evil AP | `node073` |
| Detector | `node088` |
| Client / traffic node | `node069` |

Override these with environment variables when running `master.sh`.

## Files

- `master.sh`: deploys the project to all nodes and starts the experiment.
- `active_probe_challenge.sh`: optional active validation helper that sends ordinary SSID scan probes from the client node.
- `setup_good_ap.sh`: starts the legitimate AP.
- `setup_evil_ap.sh`: starts the evil AP with optional spoofed BSSID argument.
- `setup_evil_airbase.sh`: starts an airbase-ng Evil Twin AP for commodity-tool evaluation.
- `setup_users.sh`: compiles/loads the modified ath9k driver and configures monitor or station mode.
- `init.c`, `recv.c`: modified ath9k source files.
- `Live_Detector.py`: main detector with target filtering, grouped alerts, rolling summaries, and CSV evidence.
- `Live_Detector_v2.py`: compatibility wrapper that runs `Live_Detector.py`.
- `analyze_detector_csv.py`: summarizes detection delay, event counts, baseline alerts, and clock/RSSI evidence from `detector.csv`.
- `evaluate_runs.py`: combines multiple saved experiment CSV/meta files into one report-ready evaluation table.
- `report_detector_results.py`: builds a presentation-ready Markdown report on top of evaluator output.
- `simulate_detector_runs.py`: generates deterministic offline attack/control CSVs and evaluates them when live testbed nodes are unavailable.
- `campaign.sh`: runs many zero-day attack and control runs in block-randomized order; resumable. `DRY_RUN=1 ./campaign.sh` shows the plan.
- `label_runs.py`: scores a campaign against ground truth (`python3 label_runs.py campaigns/campaign_a`).
- `replay_counter_order.py`: replays a recorded CSV through the detector with altered sequence counters.
- `probe_profile.py`: per-transmitter profile of one run (clocks, timing, probe answers).
- `suspect.py`: zero-day rule (offline and in the live detector) naming a suspect from behaviour (missed beacon interval, repeated probe
  responses without the retry flag), otherwise "can't tell". Rules chosen on early testbed runs; tried against `hostapd` and `airbase-ng` only. `campaign.sh` options `TOOLS` and `AIRBASE_ARGS` select attacker variants.
- `prep_wilab1.sh`: one-time node preparation for the w-iLab.1 testbed.
- `RUNBOOK.md`: troubleshooting and manual run commands.
- `DEMO.md`: manual live demo script with commands, expected output, and presentation notes.

## Run From NITOS

Connect to the NITOS server first:

```bash
ssh -o PubkeyAcceptedKeyTypes=+ssh-rsa Chrysomallis@nitlab3.inf.uth.gr
```

Clone or update the project on `nitlab3`:

```bash
git clone https://github.com/Schmebuloc/Evil-Twin-Detector.git
cd Evil-Twin-Detector
```

If already cloned:

```bash
cd Evil-Twin-Detector
git pull
```

Run the full deployment:

```bash
chmod +x *.sh
GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

Run with only three nodes by leaving `USER2` empty. This is enough for beacon-based detection because the detector does not require a client to see AP beacons:

```bash
GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

Run the actual zero-day first-contact experiment, where Good and Evil are both active before detector observation:

```bash
ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

In zero-day mode, the detector does not trust a baseline stream. It separates the claimed BSSID into candidate streams, scores each stream with no-baseline evidence, and reports the top rogue candidate. It should not be interpreted as knowing the physical NITOS node identity directly, and the top candidate is not a reliable identification of the rogue AP (see [Known Limitations](#known-limitations)). A passing verdict means the attack was noticed.

To measure identification, set `LABEL_TAIL_SECONDS` on a timed attack run (`campaign.sh` uses 15). After the capture, `master.sh` stops the Evil AP while the detector keeps recording, and writes `evil_stopped_at` to the metadata. The stream that disappears was the Evil AP. Score runs with `label_runs.py`, which ignores alerts raised after the stop. This labelling was used for the R2lab results above.

The scripts default to the interface name `wlan0`. Set `WIFI_IFACE` if the ath9k card has another name on every node.

For a successful zero-day attack run, the analyzer should report only `MONITOR` rows, multiple `candidate_stream` IDs, `ZERO_DAY_ROGUE_CANDIDATE` evidence, a ranked `zero_day_candidates` line, per-stream `clock_rms` / `clock_skew` values, and a `PASS_ZERO_DAY_DETECTION` verdict after repeated evaluation.

Optional active validation extension:

```bash
ACTIVE_CHALLENGE=1 ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

This keeps node088 passive, but uses node069 to send ordinary active scan probes for the experiment SSID. The detector includes `PROBE_RESP` telemetry only in this mode. Probe Responses are excluded from beacon-stream splitting, but they can add conservative active-response evidence if multiple stable response fingerprints appear or if responses consistently match one candidate beacon stream.

For repeated report experiments, use a fixed capture window so attack and
control runs are directly comparable:

```bash
CAPTURE_SECONDS=180 ACTIVE_CHALLENGE=1 ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

When `CAPTURE_SECONDS` is nonzero, `master.sh` stops the detector cleanly after
that many seconds and leaves a complete CSV/log pair ready for analysis. The
default remains `0`, which preserves the original continuously running
behavior.

Run a commodity airbase-ng Evil Twin instead of the default hostapd Evil Twin:

```bash
CAPTURE_SECONDS=180 ACTIVE_CHALLENGE=1 CHALLENGE_ROUNDS=60 CHALLENGE_INTERVAL=0.5 ZERO_DAY=1 EVIL_TOOL=airbase GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

`EVIL_TOOL=hostapd` remains the default. airbase-ng runs are useful as
commodity-tool evidence, but should be paired with `RUN_EVIL=0` controls because
active probe responses can add low-level fingerprint-diversity noise:

```bash
CAPTURE_SECONDS=180 ACTIVE_CHALLENGE=1 CHALLENGE_ROUNDS=60 CHALLENGE_INTERVAL=0.5 ZERO_DAY=1 RUN_EVIL=0 EVIL_TOOL=airbase GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

Run a takeover/replacement scenario where the detector first observes a clean
Good AP baseline, then the Good AP is stopped and only the spoofed Evil AP
remains:

```bash
CAPTURE_SECONDS=150 BASELINE_SECONDS=35 TAKEOVER=1 ACTIVE_CHALLENGE=1 CHALLENGE_ROUNDS=60 CHALLENGE_INTERVAL=0.5 EVIL_TOOL=hostapd GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

This is not the zero-day first-contact claim. It is a baseline/replacement
scenario for the case where the attacker knocks down the legitimate AP and then
takes over the same SSID/BSSID.

If the NITOS nodes are unavailable, run the offline simulator to regression-test
the analyzer/evaluator path without touching any wireless hardware:

```bash
python3 simulate_detector_runs.py --out simulation_runs
```

This creates simulated zero-day attack/control CSV files and writes
`simulation_runs/simulation_results.md`. Simulation output is useful for code
validation and report support, but it must be labeled as simulation and should
not be presented as live RF evidence.

Run a good-only false-positive control by skipping the Evil AP:

```bash
RUN_EVIL=0 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

Keep `EVIL=node073` in the control command if that node was used in a previous attack run. The script will not start the Evil AP, but it will clean stale `hostapd` on that node before the control run begins.

`master.sh` validates active node roles before deployment. If the same node is accidentally assigned twice, it exits before changing any node state.

At the beginning of each run, `master.sh` also clears stale `hostapd`, `wpa_supplicant`, and old detector processes on the active nodes. This prevents an old Evil AP from contaminating either the baseline-assisted evaluation phase or a zero-day control.

`master.sh` automatically reads the Good AP hardware BSSID, starts the detector with that BSSID as the target filter, and writes:

```text
/root/Evil-Twin-Detector/detector.log
/root/Evil-Twin-Detector/detector.csv
/root/Evil-Twin-Detector/experiment_meta.txt
```

The CSV mode defaults to `all` through `master.sh`, so the evidence file includes quiet packets as well as alert packets. In baseline-assisted mode this proves whether the baseline phase was clean; in `ZERO_DAY=1` mode it preserves the full first-contact stream ranking.

By default, `master.sh` runs a short baseline-assisted evaluation phase:

1. arm the detector
2. start the legitimate AP
3. monitor the legitimate AP alone for `20` seconds
4. start the evil AP with the same BSSID

Tune or skip the baseline-assisted phase:

```bash
BASELINE_SECONDS=30 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
BASELINE_SECONDS=0 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

If you only want alert rows during a long experiment:

```bash
DETECTOR_CSV_MODE=alerts GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

Watch the result:

```bash
ssh root@node088 "tail -f /root/Evil-Twin-Detector/detector.log"
```

View CSV evidence:

```bash
ssh root@node088 "tail -20 /root/Evil-Twin-Detector/detector.csv"
```

Analyze the CSV evidence:

```bash
GOOD_BSSID=$(ssh root@node088 "awk -F= '/^good_bssid=/{print \$2}' /root/Evil-Twin-Detector/experiment_meta.txt")
ssh root@node088 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py detector.csv --target-bssid $GOOD_BSSID"
```

When `experiment_meta.txt` is beside `detector.csv`, the analyzer automatically detects whether the run was an attack run or a `RUN_EVIL=0` good-only control.

For baseline-assisted report evidence, `BASELINE` should have rows with zero or very few alerts. For the main zero-day claim, use `ZERO_DAY=1`; that run should contain only `MONITOR` rows because no stream is trusted before observation.

Save evidence from the detector node back to `nitlab3`:

```bash
scp root@node088:/root/Evil-Twin-Detector/detector.log ~/zero_day_node072_detector.log
scp root@node088:/root/Evil-Twin-Detector/detector.csv ~/zero_day_node072_detector.csv
scp root@node088:/root/Evil-Twin-Detector/experiment_meta.txt ~/zero_day_node072_detector_meta.txt
```

After saving multiple runs, generate a report table:

```bash
python3 evaluate_runs.py \
  attack_clean=~/attack_clean_baseline_node088.csv \
  attack_node072=~/attack_node072_good_node088_detector.csv \
  control_node072=~/control_good_only_node072_detector.csv \
  --markdown ~/evil_twin_results.md
```

The generated report also includes aggregate detection rate, false-positive
rate, median detection delay, mean alert rates, mean maximum rolling score, and
active-response support. These aggregate values are the preferred source for
the final evaluation conclusions after repeated attack/control runs.

Build a presentation-ready Markdown report from saved CSVs:

```bash
cd ~/Evil-Twin-Detector
python3 report_detector_results.py \
  ~/active_attack_180_r1_node072_node088.csv \
  ~/active_attack_180_r2_node072_node088.csv \
  ~/active_attack_180_r3_node072_node088.csv \
  ~/active_control_180_r1_node072_node088.csv \
  ~/active_control_180_r2_node072_node088.csv \
  ~/active_control_180_r3_node072_node088.csv \
  --markdown ~/evil_twin_live_evidence_report.md
```

## Manual Run Order

If you prefer separate terminals:

Detector node:

```bash
cd /root/Evil-Twin-Detector
python3 -u Live_Detector.py --target-bssid 7c:c3:a1:a8:0b:60 --csv detector.csv --csv-mode all
```

Good AP node:

```bash
cd /root/Evil-Twin-Detector
./setup_good_ap.sh
cat /sys/class/net/wlan0/address
```

Evil AP node:

```bash
cd /root/Evil-Twin-Detector
./setup_evil_ap.sh 7c:c3:a1:a8:0b:60
```

Client node:

```bash
cd /root/Evil-Twin-Detector
./setup_users.sh 192.168.1.3 station
iw dev wlan0 link
```

Skip the client node when running a three-node experiment.

## Live Detector Output

The improved detector groups repeated alerts, so the log should be much quieter than the first prototype. Useful examples:

```text
[MEDIUM] 7c:c3:a1:a8:0b:60 score= 45 event=SEQ_REPLAY_OR_REVERSAL repeats=120 dseq=-24 dtsf=24880 len=91->91
[verdict] EVIL_TWIN_DETECTED bssid=7c:c3:a1:a8:0b:60 monitor_alerts=120 rolling_score=75 top_events=SEQ_REPLAY_OR_REVERSAL:120 top_features=SEQ_REPLAY_OR_REVERSAL:120 top_candidate=s1/rank=1/score=42/reasons=sequence_conflicts
[summary]
  7c:c3:a1:a8:0b:60 phase=MONITOR packets=3318 alerts=1646 baseline_alerts=0 monitor_alerts=1646 rolling_score=75 severity=HIGH top_events=SEQ_REPLAY_OR_REVERSAL:1646 top_features=SEQ_REPLAY_OR_REVERSAL:1646 streams=s0:candidate_stream/pkts=1650/base=0/rssi=38.1/rank=2/zscore=12;s1:candidate_stream/pkts=1648/base=0/rssi=37.9/rank=1/zscore=42
```

Expected useful evidence:

```text
SEQ_LARGE_JUMP
SEQ_REPLAY_OR_REVERSAL
TSF_JUMP
IE_LEN_CHANGE
IE_HASH_CHANGE
RSSI_SWING
TSF_RX_JITTER
TSF_JITTER_VARIANCE
CLOCK_FIT_RESIDUAL
CLOCK_SKEW_SHIFT
NEW_BEACON_STREAM
LIKELY_ROGUE_STREAM
ZERO_DAY_ROGUE_CANDIDATE
```

Repeated sequence jumps/reversals for the same BSSID indicate that two different radios are interleaving beacon streams under the same claimed AP identity. When the upgraded driver telemetry is present, transmitter address, beacon capability bits, beacon interval, IE counts, vendor IE counts, RSN/HT flags and RSSI swings can add evidence. The timing, clock and IE-hash outputs are also recorded, but see [Known Limitations](#known-limitations) before relying on them.

The rolling score is now a fused confidence score. It combines recent packet scores, alert density, critical sequence evidence, and feature diversity, instead of simply summing repeated alerts.

The detector also tracks beacon streams inside a claimed BSSID. In baseline-assisted evaluation mode, a stream seen during baseline is labeled `baseline_like`, and a new monitor-phase stream can become `likely_rogue`. In `ZERO_DAY=1` mode, streams are labeled as first-contact candidates instead, because no stream is trusted as legitimate. The fields `stream_clock_rms_us`, `stream_clock_skew_ppm`, `stream_rogue_rank`, `stream_rogue_score`, and `stream_rogue_reasons` record the heuristic no-baseline ranking. It is not a probability, and it does not establish which stream is legitimate.
