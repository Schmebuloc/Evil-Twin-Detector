# Evil Twin Detector Runbook

This directory is intended to be deployed as `Evil-Twin-Detector` on the NITOS gateway and testbed nodes.

## Node Roles

Default roles:

- Good AP: `node084`
- Evil AP: `node086`
- Detector: `node079`
- Client / traffic node: `node080` optional

Override them if your reservation uses different nodes:

```bash
GOOD=node084 EVIL=node086 USER1=node079 USER2=node080 ./master.sh
```

Three-node run, with no client:

```bash
GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

Good-only false-positive control, with no evil AP:

```bash
RUN_EVIL=0 GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

Keep `EVIL=node086` in the control command if that node was used in a previous attack run. `RUN_EVIL=0` prevents the Evil AP from starting, but `master.sh` still uses the Evil node name to clean any stale `hostapd`.

## What The Current Version Fixes

- `master.sh` deploys the whole folder and excludes `.git`, logs, CSV files, Python cache, and local kernel-source folders.
- `master.sh` clears stale `hostapd`, `wpa_supplicant`, and old detector processes on active nodes before starting a fresh run.
- `master.sh` starts the detector with the Good AP BSSID as the target filter.
- `master.sh` starts the legitimate AP first, waits through a baseline phase, then starts the evil AP.
- `master.sh` writes both `detector.log` and `detector.csv` on the detector node.
- `master.sh` uses `DETECTOR_CSV_MODE=all` by default, so the CSV contains baseline packets as well as monitor-phase alerts.
- `master.sh` can skip the traffic/client node when `USER2=` is set.
- `master.sh` can skip the evil AP when `RUN_EVIL=0` is set for good-only false-positive control runs.
- `master.sh` validates active node roles before deployment so the same node is not assigned twice.
- `master.sh` writes `experiment_meta.txt` with node roles, BSSID, baseline, and detector settings.
- `setup_users.sh` handles the case where `ath9k` is already loaded from a previous run.
- `setup_good_ap.sh` and `setup_evil_ap.sh` install `hostapd` when it is missing and stop on real failures.
- `init.c` uses Netlink protocol `31` and has the malformed comment fixed.
- `recv.c` sends `BSSID`, `SEQ`, `TSF`, `LEN`, `RSSI`, `NOISE`, `RXNS`, and `IEHASH`, matching the Python parser.
- `Live_Detector.py` groups repeated alerts, prints rolling summaries, writes CSV evidence, and reports clock-fit slope/skew metrics.
- `analyze_detector_csv.py` summarizes detection delay, baseline false positives, event counts, RSSI, and clock evidence from `detector.csv`.
- `evaluate_runs.py` combines saved attack/control CSVs into one report-ready evaluation table.

## Connect To NITOS

From Kali:

```bash
ssh -o PubkeyAcceptedKeyTypes=+ssh-rsa Chrysomallis@nitlab3.inf.uth.gr
```

Then:

```bash
cd ~/Evil-Twin-Detector
chmod +x *.sh
```

## Run The Full Experiment

```bash
GOOD=node084 EVIL=node086 USER1=node079 USER2=node080 ./master.sh
```

For a three-node reservation:

```bash
GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

For the actual zero-day first-contact scenario, start Good and Evil before detector observation and skip trusted baseline labeling:

```bash
ZERO_DAY=1 GOOD=node072 EVIL=node086 USER1=node088 USER2= ./master.sh
```

In this mode, `detector.csv` should show candidate streams under the same BSSID. The detector can report that multiple streams exist and score their evidence, but it must not claim one stream is legitimate solely because it appeared first.

Expected analyzer interpretation for a successful zero-day attack run:

```text
phases: MONITOR:xxxx
stream_roles: candidate_stream:...
stream_ids: 0:candidate_stream:..., 1:candidate_stream:...
PASS_ZERO_DAY_DETECTION
```

For a good-only false-positive control:

```bash
RUN_EVIL=0 GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

Optional detector tuning:

```bash
BASELINE_SECONDS=30 SUMMARY_INTERVAL=15 ALERT_COOLDOWN=5 GOOD=node084 EVIL=node086 USER1=node079 USER2=node080 ./master.sh
```

For long runs where the CSV becomes too large, write only alert rows:

```bash
DETECTOR_CSV_MODE=alerts GOOD=node080 EVIL=node086 USER1=node088 USER2= ./master.sh
```

At the end you want:

```text
[+] DEPLOYMENT SUCCESSFUL. THE LAB IS LIVE.
```

If a node is accidentally assigned twice, `master.sh` stops before deployment:

```text
[-] Node node080 is assigned to more than one active role.
```

## Watch Results

Live log:

```bash
ssh root@node079 "tail -f /root/Evil-Twin-Detector/detector.log"
```

CSV evidence:

```bash
ssh root@node079 "tail -20 /root/Evil-Twin-Detector/detector.csv"
```

With the default CSV mode, the analyzer should show both phases:

```text
phases: BASELINE:xxx, MONITOR:yyyy
BASELINE: rows=xxx alerts=0
MONITOR: rows=yyyy alerts=many
```

If `BASELINE` already has many alerts, the run is contaminated or the thresholds are too sensitive. Most often this means an old Evil AP was still running before the baseline phase. Stop stale APs or rerun with the updated `master.sh` cleanup.

Analyze the CSV evidence on the detector node:

```bash
ssh root@node079 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py detector.csv --target-bssid 7c:c3:a1:a8:0b:60"
```

The analyzer automatically reads `experiment_meta.txt` beside `detector.csv`. For `RUN_EVIL=0`, it interprets the result as a good-only false-positive control instead of attack evidence.

Save evidence to the NITOS gateway:

```bash
scp root@node079:/root/Evil-Twin-Detector/detector.log ~/detector_node079.log
scp root@node079:/root/Evil-Twin-Detector/detector.csv ~/detector_node079.csv
scp root@node079:/root/Evil-Twin-Detector/experiment_meta.txt ~/detector_node079_meta.txt
```

Analyze saved evidence from the NITOS gateway:

```bash
cd ~/Evil-Twin-Detector
python3 analyze_detector_csv.py ~/detector_node079.csv --target-bssid 7c:c3:a1:a8:0b:60
```

## Build Evaluation Table

After saving attack and control evidence files, combine them:

```bash
cd ~/Evil-Twin-Detector
python3 evaluate_runs.py \
  attack_clean=~/attack_clean_baseline_node088.csv \
  attack_node072=~/attack_node072_good_node088_detector.csv \
  control_node072=~/control_good_only_node072_detector.csv \
  --markdown ~/evil_twin_results.md
```

Expected verdicts:

```text
PASS_ATTACK
PASS_CONTROL
PASS_ZERO_DAY_DETECTION
```

If a run shows `BASELINE_NOISY`, do not use it as primary report evidence unless you explain the contamination or threshold issue.

Expected target-BSSID evidence:

```text
[*] Live Detector starting
[*] Target BSSID filter: 7c:c3:a1:a8:0b:60
[phase] BASELINE started; observing legitimate AP for 20.0s
[new] 7c:c3:a1:a8:0b:60 baseline_len=91
[phase] MONITOR started; attack evidence is now counted
[MEDIUM] 7c:c3:a1:a8:0b:60 score= 45 event=SEQ_REPLAY_OR_REVERSAL repeats=120 dseq=-24 dtsf=24880 len=91->91
[verdict] EVIL_TWIN_DETECTED bssid=7c:c3:a1:a8:0b:60 monitor_alerts=120 rolling_score=75 top_events=SEQ_REPLAY_OR_REVERSAL:120 top_features=SEQ_REPLAY_OR_REVERSAL:120
[summary]
  7c:c3:a1:a8:0b:60 phase=MONITOR packets=3318 alerts=1646 baseline_alerts=0 monitor_alerts=1646 rolling_score=75 severity=HIGH top_events=SEQ_REPLAY_OR_REVERSAL:1646 top_features=SEQ_REPLAY_OR_REVERSAL:1646
```

For the report, the strongest result is:

- the target BSSID has many packets
- the target BSSID has many alerts
- high `rolling_score`
- `severity=HIGH`
- `top_events` or `top_features` includes `SEQ_REPLAY_OR_REVERSAL` or `SEQ_LARGE_JUMP`
- baseline alerts are low or zero before the evil AP starts

## Interpret Events

- `SEQ_REPLAY_OR_REVERSAL`: sequence numbers went backwards. This is strong evidence when two APs use the same BSSID.
- `SEQ_LARGE_JUMP`: sequence numbers jumped unusually far forward.
- `TSF_JUMP`: beacon timestamps jumped too far.
- `IE_LEN_CHANGE`: beacon frame length changed compared with the previous beacon from that BSSID.
- `IE_HASH_CHANGE`: Information Elements changed even if the beacon length did not.
- `RSSI_SWING`: signal strength changed sharply between consecutive beacons from the same BSSID.
- `TSF_RX_JITTER` / `TSF_JITTER_VARIANCE`: TSF progression does not match detector receive-time progression.
- `CLOCK_FIT_RESIDUAL`: linear TSF-vs-receive-time fit has high residual error.
- `CLOCK_SKEW_SHIFT`: fitted TSF-vs-receive-time slope moved away from the baseline clock skew.
- `NEW_BEACON_STREAM`: a second beacon sequence/TSF/RSSI track appeared for the same claimed BSSID.
- `LIKELY_ROGUE_STREAM`: a monitor-phase stream not seen during baseline has enough packets to be treated as the likely rogue source.

Repeated sequence reversals for the same BSSID are the clearest evil-twin signal in this experiment.

The rolling score is a fused confidence score. It combines recent packet scores, alert density, critical sequence evidence, and feature diversity so a single noisy feature is less likely to dominate the final verdict.

For attribution, use the stream fields in `detector.csv`: `stream_id`, `stream_role`, `stream_packets`, `stream_baseline_packets`, `stream_rssi_avg`, and `stream_match_cost`. In baseline-assisted mode, stream roles can be `baseline_like` or `likely_rogue`. In zero-day mode, roles are candidate labels because no stream is trusted ahead of time.

## Run Detector Manually

Stop any existing detector:

```bash
ssh root@node079 "pkill -f Live_Detector.py || true"
```

Start the detector for the experiment target:

```bash
ssh root@node079 "cd /root/Evil-Twin-Detector && nohup python3 -u Live_Detector.py --target-bssid 7c:c3:a1:a8:0b:60 --csv detector.csv --csv-mode all > detector.log 2>&1 < /dev/null &"
```

Watch it:

```bash
ssh root@node079 "tail -f /root/Evil-Twin-Detector/detector.log"
```

## Manual Node Checks

Detector node:

```bash
ssh root@node079 "pgrep -af Live_Detector.py; iw dev; tail -20 /root/Evil-Twin-Detector/detector.log"
```

Good AP:

```bash
ssh root@node084 "pgrep -af hostapd; iw dev; cat /sys/class/net/wlan0/address"
```

Evil AP:

```bash
ssh root@node086 "pgrep -af hostapd; iw dev; cat /root/Evil-Twin-Detector/hostapd_evil.conf"
```

Client:

```bash
ssh root@node080 "iw dev; iw dev wlan0 link; ip a"
```

## Troubleshooting

If node names do not resolve, run from `nitlab3`, not from Kali directly.

If Git clone fails because of certificates on `nitlab3`:

```bash
GIT_SSL_NO_VERIFY=true git clone --depth 1 https://github.com/Schmebuloc/Evil-Twin-Detector.git
```

If compilation fails:

```bash
ssh root@node079 "uname -r"
ssh root@node079 "ls /lib/modules/\$(uname -r)/build"
ssh root@node079 "ls /usr/src/linux-source-5.4.0.tar.bz2"
```

If the detector log is empty:

```bash
ssh root@node079 "iw dev wlan0 info"
ssh root@node079 "dmesg | grep WIDS"
ssh root@node079 "tail -120 /root/Evil-Twin-Detector/detector.log"
```

If `ath9k.ko: File exists` appears again:

```bash
ssh root@node079 "pkill -f Live_Detector.py || true; killall wpa_supplicant hostapd 2>/dev/null || true; ifconfig wlan0 down 2>/dev/null || true; modprobe -r ath9k 2>/dev/null || rmmod ath9k 2>/dev/null || true; lsmod | grep ath9k || true"
```
