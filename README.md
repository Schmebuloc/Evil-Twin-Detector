# Evil Twin Detector

Practical Evil Twin detection assistant for an ath9k-based NITOS testbed experiment.

The project monitors beacon telemetry exported from a modified `ath9k` driver through Netlink and detects suspicious behavior when a legitimate AP and evil AP broadcast under the same SSID/BSSID.

## Node Roles

Default experiment layout:

| Role | Node |
| --- | --- |
| Good AP | `node084` |
| Evil AP | `node086` |
| Detector | `node079` |
| Client / traffic node | `node080` |

Override these with environment variables when running `master.sh`.

## Files

- `master.sh`: deploys the project to all nodes and starts the experiment.
- `setup_good_ap.sh`: starts the legitimate AP.
- `setup_evil_ap.sh`: starts the evil AP with optional spoofed BSSID argument.
- `setup_users.sh`: compiles/loads the modified ath9k driver and configures monitor or station mode.
- `init.c`, `recv.c`: modified ath9k source files.
- `Live_Detector.py`: main detector with target filtering, grouped alerts, rolling summaries, and CSV evidence.
- `Live_Detector_v2.py`: compatibility wrapper that runs `Live_Detector.py`.
- `analyze_detector_csv.py`: summarizes detection delay, event counts, baseline alerts, and clock/RSSI evidence from `detector.csv`.
- `evaluate_runs.py`: combines multiple saved experiment CSV/meta files into one report-ready evaluation table.
- `RUNBOOK.md`: troubleshooting and manual run commands.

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
GOOD=node084 EVIL=node086 USER1=node079 USER2=node080 ./master.sh
```

Run with only three nodes by leaving `USER2` empty. This is enough for beacon-based detection because the detector does not require a client to see AP beacons:

```bash
GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

Run the actual zero-day first-contact experiment, where Good and Evil are both active before detector observation:

```bash
ZERO_DAY=1 GOOD=node072 EVIL=node086 USER1=node088 USER2= ./master.sh
```

In zero-day mode, the detector does not trust a baseline stream. It separates the claimed BSSID into candidate streams and reports evidence for multiple sources. It should not be interpreted as knowing the physical NITOS node identity directly.

For a successful zero-day attack run, the analyzer should report only `MONITOR` rows, multiple `candidate_stream` IDs, and a `PASS_ZERO_DAY_DETECTION` verdict. The next step after detection is candidate ranking, not baseline-based good/evil labeling.

Run a good-only false-positive control by skipping the Evil AP:

```bash
RUN_EVIL=0 GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

Keep `EVIL=node086` in the control command if that node was used in a previous attack run. The script will not start the Evil AP, but it will clean stale `hostapd` on that node before the control run begins.

`master.sh` validates active node roles before deployment. If the same node is accidentally assigned twice, it exits before changing any node state.

At the beginning of each run, `master.sh` also clears stale `hostapd`, `wpa_supplicant`, and old detector processes on the active nodes. This prevents an old Evil AP from contaminating the baseline phase.

`master.sh` automatically reads the Good AP hardware BSSID, starts the detector with that BSSID as the target filter, and writes:

```text
/root/Evil-Twin-Detector/detector.log
/root/Evil-Twin-Detector/detector.csv
/root/Evil-Twin-Detector/experiment_meta.txt
```

The CSV mode defaults to `all` through `master.sh`, so the evidence file includes both quiet baseline packets and monitor-phase alerts. This is better for the report because the analyzer can prove that the baseline phase was clean.

By default, `master.sh` now runs a short baseline phase:

1. arm the detector
2. start the legitimate AP
3. monitor the legitimate AP alone for `20` seconds
4. start the evil AP with the same BSSID

Tune or skip the baseline:

```bash
BASELINE_SECONDS=30 GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
BASELINE_SECONDS=0 GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

If you only want alert rows during a long experiment:

```bash
DETECTOR_CSV_MODE=alerts GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

Watch the result:

```bash
ssh root@node079 "tail -f /root/Evil-Twin-Detector/detector.log"
```

View CSV evidence:

```bash
ssh root@node079 "tail -20 /root/Evil-Twin-Detector/detector.csv"
```

Analyze the CSV evidence:

```bash
ssh root@node079 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py detector.csv --target-bssid 7c:c3:a1:a8:0b:60"
```

When `experiment_meta.txt` is beside `detector.csv`, the analyzer automatically detects whether the run was an attack run or a `RUN_EVIL=0` good-only control.

For report-grade evidence, `BASELINE` should have rows with zero or very few alerts. If baseline alerts are high, rerun after cleanup because the baseline was probably contaminated by a previous AP process.

Save evidence from the detector node back to `nitlab3`:

```bash
scp root@node079:/root/Evil-Twin-Detector/detector.log ~/detector_node079.log
scp root@node079:/root/Evil-Twin-Detector/detector.csv ~/detector_node079.csv
scp root@node079:/root/Evil-Twin-Detector/experiment_meta.txt ~/detector_node079_meta.txt
```

After saving multiple runs, generate a report table:

```bash
python3 evaluate_runs.py \
  attack_clean=~/attack_clean_baseline_node088.csv \
  attack_node072=~/attack_node072_good_node088_detector.csv \
  control_node072=~/control_good_only_node072_detector.csv \
  --markdown ~/evil_twin_results.md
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
[verdict] EVIL_TWIN_DETECTED bssid=7c:c3:a1:a8:0b:60 monitor_alerts=120 rolling_score=75 top_events=SEQ_REPLAY_OR_REVERSAL:120 top_features=SEQ_REPLAY_OR_REVERSAL:120
[summary]
  7c:c3:a1:a8:0b:60 phase=MONITOR packets=3318 alerts=1646 baseline_alerts=0 monitor_alerts=1646 rolling_score=75 severity=HIGH top_events=SEQ_REPLAY_OR_REVERSAL:1646 top_features=SEQ_REPLAY_OR_REVERSAL:1646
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
```

Repeated sequence jumps/reversals for the same BSSID indicate that two different radios are interleaving beacon streams under the same claimed AP identity. When the upgraded driver telemetry is present, RSSI swings, TSF/RX-time jitter, clock-fit residuals, clock-skew shifts, and IE hash changes add extra confidence.

The rolling score is now a fused confidence score. It combines recent packet scores, alert density, critical sequence evidence, and feature diversity, instead of simply summing repeated alerts.

The detector also tracks beacon streams inside a claimed BSSID. In baseline-assisted evaluation mode, a stream seen during baseline is labeled `baseline_like`, and a new monitor-phase stream can become `likely_rogue`. In `ZERO_DAY=1` mode, streams are labeled as first-contact candidates instead, because no stream is trusted as legitimate.
