# Live Zero-Day Demo Guide

> **Historical document (June 2026, NITOS).** Written before the R2lab evaluation. Its claim that the zero-day
> ranking identifies the rogue access point did not hold up: a replay showed the ranking follows the sequence
> counters. The attack *alarm* still works. For current results, see the [main README](../README.md).

This guide is the presentation-ready live demonstration for the Evil Twin
Detector. It uses a paired control and attack run so the result does not rely
on a single noisy terminal observation.

The demo proves three points:

1. The detector receives live ath9k telemetry through Netlink, not a
   pre-recorded CSV.
2. A Good-AP-only control remains one stream with no rogue candidate.
3. A simultaneous first-contact Evil Twin produces duplicate-stream evidence
   and a ranked zero-day rogue candidate.

## Scenario

| Role | Node |
| --- | --- |
| Good AP | `node084` |
| Evil AP | `node069` |
| Detector | `node073` |
| SSID | `Iliadis` |
| Channel | `6` |

The core claim is zero-day first-contact detection: the detector has no trusted
historical baseline when the Good and Evil AP begin transmitting.

Do not use `node075` as the Evil AP for this topology. It was not audible at
`node073`. Do not use `node088`, which refused SSH, or `node063`, which had no
usable wireless interface.

## What Happens During A Run

`master.sh` performs the experiment setup automatically:

1. Clears stale hostapd and detector processes.
2. Copies the project files to the experiment nodes.
3. Builds and loads the modified ath9k backports module on `node073`.
4. Places `node073` in monitor mode on channel 6.
5. Starts the Good AP and, for the attack, the Evil AP.
6. Starts `Live_Detector.py` in zero-day mode for a fixed capture window.
7. Produces `detector.csv`, `detector.log`, and `experiment_meta.txt` on the
   detector node.

The modified ath9k receive path exports Beacon and optional Probe Response
telemetry, including BSSID, sequence number, TSF, receive timestamp, RSSI,
frame type, transmitter address, and beacon fingerprint fields. The Python
detector receives this telemetry through Netlink, groups it into candidate RF
streams, and writes evidence to CSV.

## Before The Presentation

On `nitlab3`:

```bash
cd ~/Evil-Twin-Detector
git status --short --branch
git log --oneline -3
chmod +x *.sh
```

If GitHub authentication is available and the repository needs updating:

```bash
cd ~/Evil-Twin-Detector
GIT_SSL_NO_VERIFY=true git pull --ff-only origin main
```

Create a unique evidence directory for this presentation run:

```bash
cd ~/Evil-Twin-Detector

export EVIDENCE="$HOME/final_live_demo_$(date +%Y%m%d_%H%M%S)_node084_node069_node073"
printf '%s\n' "$EVIDENCE" > ~/.evil_twin_demo_evidence
mkdir -p "$EVIDENCE"

echo "Evidence directory: $EVIDENCE"
```

## Terminal Layout

Use two terminals connected to `nitlab3`.

- Terminal A runs `master.sh`, saves evidence, and produces reports.
- Terminal B shows the detector log while the experiment is running.

In Terminal B, run this once and leave it open for both runs:

```bash
ssh root@node073 "sudo tail -n 0 -F /root/Evil-Twin-Detector/detector.log"
```

`-n 0` avoids displaying stale lines, while `-F` follows the log if it is
recreated. Pressing `Ctrl+C` in Terminal B stops only the log view, not the
detector.

## 1. Clean Control

In Terminal A, run a Good-AP-only capture:

```bash
cd ~/Evil-Twin-Detector

CAPTURE_SECONDS=60 RUN_EVIL=0 ZERO_DAY=1 \
GOOD=node084 EVIL=node069 USER1=node073 USER2= \
./master.sh
```

Presentation script:

```text
We begin with the control. The detector is fully active and receives live
ath9k telemetry, but only the Good AP is transmitting. A correct detector
should keep this BSSID as one stable candidate stream and should not rank a
zero-day rogue candidate.
```

In Terminal B, show the `[summary]` lines. A few `RSSI_SWING` observations can
occur in normal RF conditions, but they are low-level evidence only. The
important control result is one stream, score zero, and no
`ZERO_DAY_ROGUE_CANDIDATE`.

Save and analyze the control immediately before the next run overwrites the
detector files:

```bash
cd ~/Evil-Twin-Detector
EVIDENCE="$(cat ~/.evil_twin_demo_evidence)"

GOOD_BSSID=$(ssh root@node073 "awk -F= '/^good_bssid=/{print \$2}' /root/Evil-Twin-Detector/experiment_meta.txt")

ssh root@node073 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py detector.csv --target-bssid $GOOD_BSSID"

scp root@node073:/root/Evil-Twin-Detector/detector.csv "$EVIDENCE/control.csv"
scp root@node073:/root/Evil-Twin-Detector/detector.log "$EVIDENCE/control.log"
scp root@node073:/root/Evil-Twin-Detector/experiment_meta.txt "$EVIDENCE/control_meta.txt"
```

## 2. Simultaneous Zero-Day Evil Twin Attack

Keep Terminal B open. In Terminal A, run the attack:

```bash
cd ~/Evil-Twin-Detector

CAPTURE_SECONDS=60 ZERO_DAY=1 \
GOOD=node084 EVIL=node069 USER1=node073 USER2= \
./master.sh
```

The Good and Evil AP are started before the detector observation begins. This
is the first-contact condition: the detector does not have a trusted baseline
for either observed stream.

Presentation script:

```text
Only one experimental condition changed: the Evil AP is now transmitting in
parallel with the Good AP. The detector does not know the physical attacker
node. It looks for inconsistent over-the-air streams under one claimed AP
identity.
```

In Terminal B, point out lines similar to:

```text
[HIGH  ] ... event=SEQ_REPLAY_OR_REVERSAL+ZERO_DAY_ROGUE_CANDIDATE ...
[summary]
  ... streams=s0:candidate_stream/...;s1:candidate_stream/...
```

Explain that `s0` and `s1` are internal stream identifiers, not physical node
names. The evidence is the combination of persistent sequence conflicts,
beacon fingerprint changes, timing behavior, and optional RSSI variation.

Save and analyze the attack:

```bash
cd ~/Evil-Twin-Detector
EVIDENCE="$(cat ~/.evil_twin_demo_evidence)"

GOOD_BSSID=$(ssh root@node073 "awk -F= '/^good_bssid=/{print \$2}' /root/Evil-Twin-Detector/experiment_meta.txt")

ssh root@node073 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py detector.csv --target-bssid $GOOD_BSSID"

scp root@node073:/root/Evil-Twin-Detector/detector.csv "$EVIDENCE/attack.csv"
scp root@node073:/root/Evil-Twin-Detector/detector.log "$EVIDENCE/attack.log"
scp root@node073:/root/Evil-Twin-Detector/experiment_meta.txt "$EVIDENCE/attack_meta.txt"
```

## 3. Evaluate The Paired Runs

Run the per-file analyzers:

```bash
cd ~/Evil-Twin-Detector
EVIDENCE="$(cat ~/.evil_twin_demo_evidence)"
GOOD_BSSID=$(awk -F= '/^good_bssid=/{print $2}' "$EVIDENCE/attack_meta.txt")

python3 analyze_detector_csv.py "$EVIDENCE/control.csv" --target-bssid "$GOOD_BSSID" --expect-control
python3 analyze_detector_csv.py "$EVIDENCE/attack.csv" --target-bssid "$GOOD_BSSID" --expect-zero-day
```

Create the aggregate table and presentation report:

```bash
cd ~/Evil-Twin-Detector
EVIDENCE="$(cat ~/.evil_twin_demo_evidence)"

python3 evaluate_runs.py \
  presentation_attack="$EVIDENCE/attack.csv" \
  presentation_control="$EVIDENCE/control.csv" \
  --meta "$EVIDENCE/attack.csv=$EVIDENCE/attack_meta.txt" \
  --meta "$EVIDENCE/control.csv=$EVIDENCE/control_meta.txt" \
  --markdown "$EVIDENCE/results.md"

python3 report_detector_results.py \
  presentation_attack="$EVIDENCE/attack.csv" \
  presentation_control="$EVIDENCE/control.csv" \
  --meta "$EVIDENCE/attack.csv=$EVIDENCE/attack_meta.txt" \
  --meta "$EVIDENCE/control.csv=$EVIDENCE/control_meta.txt" \
  --markdown "$EVIDENCE/presentation_report.md"

less "$EVIDENCE/presentation_report.md"
```

Expected comparison:

```text
Control: one candidate stream, score 0, no rogue candidate.
Attack: two candidate streams, sequence/fingerprint evidence, and
ZERO_DAY_ROGUE_CANDIDATE or PASS_ZERO_DAY_DETECTION.
```

## 4. Publish Only The Final Report

Keep the raw CSV, log, and metadata files in the local evidence directory.
Commit only the compact Markdown report to the repository:

```bash
cd ~/Evil-Twin-Detector
EVIDENCE="$(cat ~/.evil_twin_demo_evidence)"
DEMO_NAME="$(basename "$EVIDENCE")"
DEST="evidence/$DEMO_NAME"

mkdir -p "$DEST"
cp "$EVIDENCE/presentation_report.md" "$DEST/presentation_report.md"

git add "$DEST/presentation_report.md"
git diff --cached --name-only
git commit -m "Add final presentation demo report"
GIT_SSL_NO_VERIFY=true git -c credential.helper=cache push origin main
```

GitHub will ask for a username and a Personal Access Token when no cached
credential is available. Do not use a normal GitHub password and do not put a
token in the repository or in a command history.

## How To Explain The Live Alerts

An example event is:

```text
[HIGH  ] <bssid> score=75 event=SEQ_REPLAY_OR_REVERSAL+ZERO_DAY_ROGUE_CANDIDATE repeats=30 dseq=-26 dtsf=56011 len=91->91
```

- `HIGH` is the severity of this observation, not the final experiment verdict.
- `score` is a heuristic evidence score, not a calibrated attack probability.
- `repeats` groups repeated events to avoid terminal flooding.
- `dseq` is the sequence-number delta; a negative value indicates reversal.
- `dtsf` is the TSF delta in microseconds.

Key events:

- `SEQ_REPLAY_OR_REVERSAL`: sequence ordering is inconsistent.
- `SEQ_LARGE_JUMP`: unusually large sequence jump.
- `IE_HASH_CHANGE` or `IE_LEN_CHANGE`: beacon fingerprint inconsistency.
- `RSSI_SWING`: supporting RF variation only; it can occur in controls.
- `NEW_BEACON_STREAM`: a new stream hypothesis was opened.
- `ZERO_DAY_ROGUE_CANDIDATE`: the top ranked stream exceeded the zero-day
  candidate threshold.

The summary includes `rolling_score`, top events, and all current streams. A
final verdict requires persistent evidence, not a single RSSI or timing alert.

## Presentation Claims And Limits

Use this wording:

```text
The detector identifies suspicious duplicate AP behavior and ranks the
strongest rogue candidate RF stream without requiring a historical trusted
baseline.
```

Do not claim direct physical attacker attribution. `s0` and `s1` identify
observed streams, not physical devices. In a real deployment, mapping a stream
to a device would require trusted inventory, extra sensors, or additional
identity evidence.

The active probe challenge is optional supporting evidence. The core project
result is passive zero-day stream-level detection.
