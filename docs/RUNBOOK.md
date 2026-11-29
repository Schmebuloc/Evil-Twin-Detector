# Evil Twin Detector Runbook

> **Historical document (June 2026, NITOS).** Written before the R2lab evaluation. Its claim that the zero-day
> ranking identifies the rogue access point did not hold up: a replay showed the ranking follows the sequence
> counters. The attack *alarm* still works. For current results, see the [main README](../README.md).

This directory is intended to be deployed as `Evil-Twin-Detector` on the NITOS gateway and testbed nodes.

## Node Roles

Current reservation roles:

- Good AP: `node072`
- Evil AP: `node073`
- Detector: `node088`
- Client / traffic node: `node069` optional

Override them if your reservation uses different nodes:

```bash
GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

Three-node run, with no client:

```bash
GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

Good-only false-positive control, with no evil AP:

```bash
RUN_EVIL=0 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

Keep `EVIL=node073` in the control command if that node was used in a previous attack run. `RUN_EVIL=0` prevents the Evil AP from starting, but `master.sh` still uses the Evil node name to clean any stale AP process.

## What The Current Version Fixes

- `master.sh` deploys the whole folder and excludes `.git`, logs, CSV files, Python cache, and local kernel-source folders.
- `master.sh` clears stale `hostapd`, `wpa_supplicant`, and old detector processes on active nodes before starting a fresh run.
- `master.sh` starts the detector with the Good AP BSSID as the target filter.
- `master.sh` starts the legitimate AP first, waits through a baseline phase, then starts the evil AP.
- `master.sh` writes both `detector.log` and `detector.csv` on the detector node.
- `master.sh` uses `DETECTOR_CSV_MODE=all` by default, so the CSV contains baseline packets as well as monitor-phase alerts.
- `master.sh` can skip the traffic/client node when `USER2=` is set.
- `master.sh` can skip the evil AP when `RUN_EVIL=0` is set for good-only false-positive control runs.
- `master.sh` can start the Evil AP with hostapd or airbase-ng through `EVIL_TOOL=hostapd|airbase`.
- `master.sh` can run a takeover/replacement scenario through `TAKEOVER=1`.
- `master.sh` validates active node roles before deployment so the same node is not assigned twice.
- `master.sh` writes `experiment_meta.txt` with node roles, BSSID, baseline, and detector settings.
- `setup_users.sh` handles the case where `ath9k` is already loaded from a previous run.
- `setup_good_ap.sh` and `setup_evil_ap.sh` install `hostapd` when it is missing and stop on real failures.
- `setup_evil_airbase.sh` installs/runs `airbase-ng` for commodity-tool evaluation.
- `init.c` uses Netlink protocol `31` and has the malformed comment fixed.
- `recv.c` sends `BSSID`, `SEQ`, `TSF`, `LEN`, `RSSI`, `NOISE`, `RXNS`, and `IEHASH`, matching the Python parser.
- `Live_Detector.py` groups repeated alerts, prints rolling summaries, writes CSV evidence, and reports clock-fit slope/skew metrics.
- `analyze_detector_csv.py` summarizes detection delay, baseline false positives, event counts, RSSI, and clock evidence from `detector.csv`.
- `evaluate_runs.py` combines saved attack/control CSVs into one report-ready evaluation table.
- `report_detector_results.py` generates a presentation-ready Markdown report from saved CSV/meta evidence.
- `simulate_detector_runs.py` creates deterministic offline attack/control CSVs and evaluates them when the live nodes are unavailable.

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
GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

For a three-node reservation:

```bash
GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

For the actual zero-day first-contact scenario, start Good and Evil before detector observation and skip trusted baseline labeling:

```bash
ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

In this mode, `detector.csv` should show candidate streams under the same BSSID. The detector can report that multiple streams exist, rank their no-baseline rogue probability, and print a top candidate. It must not claim one stream is legitimate solely because it appeared first.

Optional active challenge, using node069 as the challenger:

```bash
ACTIVE_CHALLENGE=1 ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

This starts the normal zero-day setup, then runs repeated `iw scan ssid Iliadis` probes from node069. Node088 remains the passive detector, but includes `PROBE_RESP` frames in the CSV for this run. Probe Responses are excluded from beacon-stream splitting and sequence scoring, but they can contribute separate active-response diversity or response-to-stream matching evidence after conservative thresholds.

For the final repeated evaluation, use a fixed three-minute detector window:

```bash
CAPTURE_SECONDS=180 ACTIVE_CHALLENGE=1 ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

The timer starts when `Live_Detector.py` starts. After 180 seconds,
`master.sh` sends a clean interrupt so the detector writes its final summary
and stops. The success line becomes:

```text
[+] ZERO-DAY CAPTURE COMPLETE. EVIDENCE IS READY.
```

Use the same `CAPTURE_SECONDS` value for every attack and control included in
one evaluation table.

## Airbase-ng Commodity Attack

Use this when you want to test a different commodity Evil Twin implementation
instead of the default hostapd attacker:

```bash
cd ~/Evil-Twin-Detector
CAPTURE_SECONDS=180 ACTIVE_CHALLENGE=1 CHALLENGE_ROUNDS=60 CHALLENGE_INTERVAL=0.5 ZERO_DAY=1 EVIL_TOOL=airbase EXPERIMENT_LABEL=airbase_zero_day_active GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 DETECTOR_LOG=airbase_attack_180_r1_node072_node088.log DETECTOR_CSV=airbase_attack_180_r1_node072_node088.csv DETECTOR_META=airbase_attack_180_r1_node072_node088_meta.txt CHALLENGE_LOG=airbase_attack_180_r1_node072_node088_active_challenge.log ./master.sh
```

Matching good-only control:

```bash
cd ~/Evil-Twin-Detector
CAPTURE_SECONDS=180 ACTIVE_CHALLENGE=1 CHALLENGE_ROUNDS=60 CHALLENGE_INTERVAL=0.5 ZERO_DAY=1 RUN_EVIL=0 EVIL_TOOL=airbase EXPERIMENT_LABEL=airbase_zero_day_active_control GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 DETECTOR_LOG=airbase_control_180_r1_node072_node088.log DETECTOR_CSV=airbase_control_180_r1_node072_node088.csv DETECTOR_META=airbase_control_180_r1_node072_node088_meta.txt CHALLENGE_LOG=airbase_control_180_r1_node072_node088_active_challenge.log ./master.sh
```

Analyze:

```bash
cd ~/Evil-Twin-Detector
python3 analyze_detector_csv.py ~/airbase_attack_180_r1_node072_node088.csv --target-bssid 7c:c3:a1:a8:1b:71 --expect-zero-day
python3 analyze_detector_csv.py ~/airbase_control_180_r1_node072_node088.csv --target-bssid 7c:c3:a1:a8:1b:71 --expect-control
python3 evaluate_runs.py ~/airbase_attack_180_r1_node072_node088.csv ~/airbase_control_180_r1_node072_node088.csv --target-bssid 7c:c3:a1:a8:1b:71 --markdown ~/airbase_180_r1_results.md
```

Interpret `CHECK_ZERO_DAY_CONTROL` carefully: if the control has one stream,
`score=0.0`, no rogue candidate, and only low active-response diversity alerts,
then it is low-level active challenge noise rather than confirmed rogue
detection.

## Takeover / Replacement Scenario

Use this when the attacker knocks down the legitimate AP and only the spoofed AP
remains. This is baseline/replacement detection, not zero-day first contact.

```bash
cd ~/Evil-Twin-Detector
CAPTURE_SECONDS=150 BASELINE_SECONDS=35 TAKEOVER=1 ACTIVE_CHALLENGE=1 CHALLENGE_ROUNDS=60 CHALLENGE_INTERVAL=0.5 EVIL_TOOL=hostapd EXPERIMENT_LABEL=takeover_hostapd_active GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 DETECTOR_LOG=takeover_hostapd_150_r1_node072_node088.log DETECTOR_CSV=takeover_hostapd_150_r1_node072_node088.csv DETECTOR_META=takeover_hostapd_150_r1_node072_node088_meta.txt CHALLENGE_LOG=takeover_hostapd_150_r1_node072_node088_active_challenge.log ./master.sh
```

Analyze:

```bash
cd ~/Evil-Twin-Detector
python3 analyze_detector_csv.py ~/takeover_hostapd_150_r1_node072_node088.csv --target-bssid 7c:c3:a1:a8:1b:71
python3 evaluate_runs.py ~/takeover_hostapd_150_r1_node072_node088.csv --target-bssid 7c:c3:a1:a8:1b:71 --markdown ~/takeover_hostapd_150_r1_results.md
```

Expected result:

```text
BASELINE: alerts near 0
MONITOR: many LIKELY_ROGUE_STREAM alerts
PASS_ATTACK
```

## Offline Simulation When Nodes Are Busy

Simulation cannot replace the live RF/NITOS evidence, but it is useful for
regression testing the analyzer/evaluator path and for checking edge cases while
reservations are unavailable.

Run:

```bash
cd ~/Evil-Twin-Detector
python3 simulate_detector_runs.py --out simulation_runs
```

Expected result:

```text
sim_attack_passive: PASS_ZERO_DAY_DETECTION
sim_attack_active_support: PASS_ZERO_DAY_DETECTION
sim_control_clean: PASS_ZERO_DAY_CONTROL
```

The script writes:

```text
simulation_runs/simulation_results.md
```

Label these results as simulated/offline in the report. Use the real saved
NITOS CSV/log/meta files for live experiment claims.

Expected analyzer interpretation for a successful zero-day attack run:

```text
phases: MONITOR:xxxx
stream_roles: candidate_stream:...
stream_ids: 0:candidate_stream:..., 1:candidate_stream:...
zero_day_candidates: s1 score=... top_rows=... clock_rms=...us clock_skew=...ppm reasons=...
frame_types: beacon:..., probe_resp:...
active_response_match: top_stream=s1 matches=.../... share=... support_events=...
PASS_ZERO_DAY_DETECTION
```

For a good-only false-positive control:

```bash
RUN_EVIL=0 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

Optional detector tuning:

```bash
BASELINE_SECONDS=30 SUMMARY_INTERVAL=15 ALERT_COOLDOWN=5 GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

For long runs where the CSV becomes too large, write only alert rows:

```bash
DETECTOR_CSV_MODE=alerts ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

At the end you want:

```text
[+] DEPLOYMENT SUCCESSFUL. THE LAB IS LIVE.
```

If a node is accidentally assigned twice, `master.sh` stops before deployment:

```text
[-] Node node069 is assigned to more than one active role.
```

## Watch Results

Live log:

```bash
ssh root@node088 "tail -f /root/Evil-Twin-Detector/detector.log"
```

CSV evidence:

```bash
ssh root@node088 "tail -20 /root/Evil-Twin-Detector/detector.csv"
```

With the default baseline-assisted CSV mode, the analyzer should show both phases:

```text
phases: BASELINE:xxx, MONITOR:yyyy
BASELINE: rows=xxx alerts=0
MONITOR: rows=yyyy alerts=many
```

For the main zero-day run, the analyzer should show only `MONITOR` rows and `zero_day=1`. If `BASELINE` appears in a zero-day run, the wrong mode was used.

If a baseline-assisted run has many `BASELINE` alerts, the run is contaminated or the thresholds are too sensitive. Most often this means an old Evil AP was still running before the baseline phase. Stop stale APs or rerun with the updated `master.sh` cleanup.

Analyze the CSV evidence on the detector node:

```bash
GOOD_BSSID=$(ssh root@node088 "awk -F= '/^good_bssid=/{print \$2}' /root/Evil-Twin-Detector/experiment_meta.txt")
ssh root@node088 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py detector.csv --target-bssid $GOOD_BSSID"
```

The analyzer automatically reads `experiment_meta.txt` beside `detector.csv`. For `RUN_EVIL=0`, it interprets the result as a good-only false-positive control instead of attack evidence.

Save evidence to the NITOS gateway:

```bash
scp root@node088:/root/Evil-Twin-Detector/detector.log ~/zero_day_node072_detector.log
scp root@node088:/root/Evil-Twin-Detector/detector.csv ~/zero_day_node072_detector.csv
scp root@node088:/root/Evil-Twin-Detector/experiment_meta.txt ~/zero_day_node072_detector_meta.txt
```

Analyze saved evidence from the NITOS gateway:

```bash
cd ~/Evil-Twin-Detector
python3 analyze_detector_csv.py ~/zero_day_node072_detector.csv --meta ~/zero_day_node072_detector_meta.txt --expect-zero-day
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

The evaluator now prints a second `Aggregate metrics` table. After repeated
runs, use that table for the report's detection rate, false-positive rate,
median detection delay, mean attack/control alert rates, and active-response
support rate. Do not draw final percentage conclusions from only one
attack/control pair.

If a run shows `BASELINE_NOISY`, do not use it as primary report evidence unless you explain the contamination or threshold issue.

Expected target-BSSID evidence:

```text
[*] Live Detector starting
[*] Target BSSID filter: 7c:c3:a1:a8:0b:60
[new] 7c:c3:a1:a8:0b:60 baseline_len=91
[HIGH  ] 7c:c3:a1:a8:0b:60 score= 75 event=SEQ_REPLAY_OR_REVERSAL+ZERO_DAY_ROGUE_CANDIDATE repeats=120 dseq=-24 dtsf=24880 len=91->91
[verdict] EVIL_TWIN_DETECTED bssid=7c:c3:a1:a8:0b:60 monitor_alerts=120 rolling_score=75 top_events=SEQ_REPLAY_OR_REVERSAL+ZERO_DAY_ROGUE_CANDIDATE:120 top_features=SEQ_REPLAY_OR_REVERSAL:120,ZERO_DAY_ROGUE_CANDIDATE:120 top_candidate=s1/rank=1/score=42/reasons=sequence_conflicts
[summary]
  7c:c3:a1:a8:0b:60 phase=MONITOR packets=3318 alerts=1646 baseline_alerts=0 monitor_alerts=1646 rolling_score=75 severity=HIGH top_events=SEQ_REPLAY_OR_REVERSAL+ZERO_DAY_ROGUE_CANDIDATE:1646 top_features=SEQ_REPLAY_OR_REVERSAL:1646,ZERO_DAY_ROGUE_CANDIDATE:1646 streams=s0:candidate_stream/pkts=1650/base=0/rssi=38.1/rank=2/zscore=12;s1:candidate_stream/pkts=1648/base=0/rssi=37.9/rank=1/zscore=42
```

For the zero-day report, the strongest result is:

- the target BSSID has many packets
- the target BSSID separates into at least two candidate streams
- `ZERO_DAY_ROGUE_CANDIDATE` appears after the candidate score crosses threshold
- `zero_day_candidates` shows a top stream with reasons such as sequence conflicts, fingerprint minority, TA mismatch, RSSI spread, clock residual, or clock skew outlier
- high `rolling_score`
- `severity=HIGH`
- `top_events` or `top_features` includes `SEQ_REPLAY_OR_REVERSAL` or `SEQ_LARGE_JUMP`
- the matching `RUN_EVIL=0` zero-day control has zero or very few alerts and no rogue candidate

## Interpret Events

- `SEQ_REPLAY_OR_REVERSAL`: sequence numbers went backwards. This is strong evidence when two APs use the same BSSID.
- `SEQ_LARGE_JUMP`: sequence numbers jumped unusually far forward.
- `TSF_JUMP`: beacon timestamps jumped too far.
- `IE_LEN_CHANGE`: beacon frame length changed compared with the previous beacon from that BSSID.
- `IE_HASH_CHANGE`: Information Elements changed even if the beacon length did not.
- `RSSI_SWING`: signal strength changed sharply between consecutive beacons from the same BSSID.
- `TSF_RX_JITTER` / `TSF_JITTER_VARIANCE`: TSF progression does not match detector receive-time progression.
- `CLOCK_FIT_RESIDUAL`: linear TSF-vs-receive-time fit has high residual error.
- `CLOCK_SKEW_SHIFT`: fitted TSF-vs-receive-time slope moved away from the baseline clock skew in baseline-assisted mode.
- `clock_skew_outlier`: in zero-day mode, one candidate stream's fitted TSF-vs-receive-time slope differs from the other candidate streams.
- `NEW_BEACON_STREAM`: a second beacon sequence/TSF/RSSI track appeared for the same claimed BSSID.
- `LIKELY_ROGUE_STREAM`: a monitor-phase stream not seen during baseline has enough packets to be treated as the likely rogue source.
- `ZERO_DAY_ROGUE_CANDIDATE`: in no-baseline mode, the top-ranked candidate stream crossed the suspicion threshold.

Repeated sequence reversals for the same BSSID are the clearest evil-twin signal in this experiment.

The rolling score is a fused confidence score. It combines recent packet scores, alert density, critical sequence evidence, and feature diversity so a single noisy feature is less likely to dominate the final verdict.

For attribution, use the stream fields in `detector.csv`: `stream_id`, `stream_role`, `stream_packets`, `stream_baseline_packets`, `stream_rssi_avg`, `stream_match_cost`, `stream_fingerprint`, `stream_sequence_conflicts`, `stream_clock_rms_us`, `stream_clock_skew_ppm`, `stream_rogue_rank`, `stream_rogue_score`, and `stream_rogue_reasons`. In baseline-assisted mode, stream roles can be `baseline_like` or `likely_rogue`. In zero-day mode, roles are candidate labels because no stream is trusted ahead of time.

## Next Zero-Day Clock Test

After pulling this version, run one attack and one control:

```bash
ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
RUN_EVIL=0 ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2= ./master.sh
```

For each run, analyze:

```bash
GOOD_BSSID=$(ssh root@node088 "awk -F= '/^good_bssid=/{print \$2}' /root/Evil-Twin-Detector/experiment_meta.txt")
ssh root@node088 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py detector.csv --target-bssid $GOOD_BSSID"
```

In the attack run, check whether `zero_day_candidates` includes `clock_rms`, `clock_skew`, or `clock_skew_outlier` evidence. In the control run, check that there is no `ZERO_DAY_ROGUE_CANDIDATE`.

## Optional Active Probe Challenge Test

Run:

```bash
ACTIVE_CHALLENGE=1 ZERO_DAY=1 GOOD=node072 EVIL=node073 USER1=node088 USER2=node069 ./master.sh
```

Then analyze:

```bash
GOOD_BSSID=$(ssh root@node088 "awk -F= '/^good_bssid=/{print \$2}' /root/Evil-Twin-Detector/experiment_meta.txt")
ssh root@node088 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py detector.csv --target-bssid $GOOD_BSSID"
```

Expected extra evidence:

- `frame_types` includes `probe_resp`
- `active_challenge` shows response count and fingerprint/TA diversity
- `active_response_match` shows whether Probe Responses consistently match one candidate stream
- `ACTIVE_RESPONSE_MATCH_STREAM` appears only if Probe Responses consistently support a stream
- `zero_day_candidates` still ranks a candidate stream
- active challenge control, `RUN_EVIL=0 ACTIVE_CHALLENGE=1 ZERO_DAY=1 ...`, should not produce `ZERO_DAY_ROGUE_CANDIDATE`

If `frame_types` shows only `beacon`, node069 did not generate usable probe responses or the detector did not hear them.

If the active challenge control produces rogue candidates, do not use active challenge as primary evidence. Keep the passive zero-day attack/control pair as the main result and treat active challenge as future work.

## Run Detector Manually

Stop any existing detector:

```bash
ssh root@node088 "pkill -f Live_Detector.py || true"
```

Start the detector for the experiment target:

```bash
ssh root@node088 "cd /root/Evil-Twin-Detector && nohup python3 -u Live_Detector.py --target-bssid 7c:c3:a1:a8:0b:60 --csv detector.csv --csv-mode all --zero-day > detector.log 2>&1 < /dev/null &"
```

Watch it:

```bash
ssh root@node088 "tail -f /root/Evil-Twin-Detector/detector.log"
```

## Manual Node Checks

Detector node:

```bash
ssh root@node088 "pgrep -af Live_Detector.py; iw dev; tail -20 /root/Evil-Twin-Detector/detector.log"
```

Good AP:

```bash
ssh root@node072 "pgrep -af hostapd; iw dev; cat /sys/class/net/wlan0/address"
```

Evil AP:

```bash
ssh root@node073 "pgrep -af hostapd; iw dev; cat /root/Evil-Twin-Detector/hostapd_evil.conf"
```

Client:

```bash
ssh root@node069 "iw dev; iw dev wlan0 link; ip a"
```

## Troubleshooting

If node names do not resolve, run from `nitlab3`, not from Kali directly.

If Git clone fails because of certificates on `nitlab3`:

```bash
GIT_SSL_NO_VERIFY=true git clone --depth 1 https://github.com/Schmebuloc/Evil-Twin-Detector.git
```

If compilation fails:

```bash
ssh root@node088 "uname -r"
ssh root@node088 "ls /lib/modules/\$(uname -r)/build"
ssh root@node088 "ls /usr/src/linux-source-5.4.0.tar.bz2"
```

On newer NITOS images, the active wireless stack may come from Linux wireless
backports under `/lib/modules/$(uname -r)/updates/` instead of the stock kernel
tree. `setup_users.sh` now detects `/root/backports-5.4.56-1` and builds the
patched `ath9k` modules against that tree. To verify that path manually:

```bash
ssh root@node089 "modinfo ath9k | grep filename"
ssh root@node089 "ls /root/backports-5.4.56-1/drivers/net/wireless/ath/ath9k"
ssh root@node089 "cd /root/Evil-Twin-Detector && ./setup_users.sh 192.168.1.2 monitor"
ssh root@node089 "dmesg | grep -E 'WIDS|Netlink' | tail -20"
```

If the detector log is empty:

```bash
ssh root@node088 "iw dev wlan0 info"
ssh root@node088 "dmesg | grep WIDS"
ssh root@node088 "tail -120 /root/Evil-Twin-Detector/detector.log"
```

If `ath9k.ko: File exists` appears again:

```bash
ssh root@node088 "pkill -f Live_Detector.py || true; killall wpa_supplicant hostapd 2>/dev/null || true; ifconfig wlan0 down 2>/dev/null || true; modprobe -r ath9k 2>/dev/null || rmmod ath9k 2>/dev/null || true; lsmod | grep ath9k || true"
```
