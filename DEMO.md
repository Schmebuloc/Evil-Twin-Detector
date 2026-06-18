# Manual Live Demo Guide

This file is a step-by-step live demonstration script for the Evil Twin
Detector. It is intentionally separate from the automated evaluation scripts:
the goal is to show the tool being assembled manually, one layer at a time.

The demo should show three things clearly:

1. The detector depends on the modified `ath9k` driver, not on pre-recorded CSVs.
2. A clean Good-AP-only control stays quiet.
3. A zero-day Evil Twin with the same SSID/BSSID produces duplicate stream
   evidence and a ranked rogue candidate.

## Demo Roles

Use the currently reserved NITOS nodes:

| Role | Node |
| --- | --- |
| Good AP | `node069` |
| Evil AP | `node086` |
| Detector | `node089` |
| SSID | `Iliadis` |
| Channel | `6` |

If the reservation changes, update only these node names in the commands.

## 0. Connect And Update

Run from your local machine:

```bash
ssh -i ~/.ssh/id_rsa efiliadis@nitlab3.inf.uth.gr
```

Then on `nitlab3`:

```bash
cd ~/Evil-Twin-Detector
git pull --ff-only origin main
chmod +x *.sh
```

Presentation note:

```text
We run from the NITOS gateway and control the wireless nodes over SSH.
The repository contains both automated evaluation scripts and manual demo
commands. For the demo, we set up every role explicitly.
```

## 1. Clean Previous State

```bash
ssh root@node069 "killall hostapd wpa_supplicant 2>/dev/null || true; ifconfig wlan0 down 2>/dev/null || true"
ssh root@node086 "killall hostapd wpa_supplicant 2>/dev/null || true; ifconfig wlan0 down 2>/dev/null || true"
ssh root@node089 "pkill -f Live_Detector.py 2>/dev/null || true; ifconfig wlan0 down 2>/dev/null || true"
```

## 2. Arm The Detector Node

Copy the driver patch files and detector code:

```bash
ssh root@node089 "mkdir -p /root/Evil-Twin-Detector"
scp setup_users.sh init.c recv.c Live_Detector.py analyze_detector_csv.py root@node089:/root/Evil-Twin-Detector/
```

Compile/load the modified `ath9k` driver and put the interface in monitor mode:

```bash
ssh root@node089 "chmod +x /root/Evil-Twin-Detector/setup_users.sh && cd /root/Evil-Twin-Detector && ./setup_users.sh 192.168.1.2 monitor"
```

Check that the detector node is ready:

```bash
ssh root@node089 "iw dev wlan0 info"
ssh root@node089 "dmesg | grep -E 'WIDS|Netlink' | tail -20"
```

Expected signs:

```text
type monitor
channel 6
WIDS: Netlink Bridge Online
```

Presentation note:

```text
This is the important ath9k part. We are not sniffing only in user space.
The modified driver extracts beacon telemetry in kernel space and sends it
to the Python detector through Netlink.
```

## 3. Start The Good AP

```bash
ssh root@node069 "mkdir -p /root/Evil-Twin-Detector"
scp setup_good_ap.sh root@node069:/root/Evil-Twin-Detector/
ssh root@node069 "chmod +x /root/Evil-Twin-Detector/setup_good_ap.sh && cd /root/Evil-Twin-Detector && ./setup_good_ap.sh"
```

Save the legitimate AP BSSID:

```bash
GOOD_BSSID=$(ssh root@node069 "cat /sys/class/net/wlan0/address")
echo "$GOOD_BSSID"
```

## 4. Control Demo: Good AP Only

Run a short no-baseline control capture:

```bash
ssh root@node089 "cd /root/Evil-Twin-Detector && rm -f demo_control_30.csv demo_control_30.log && timeout 30 python3 -u Live_Detector.py --zero-day --target-bssid '$GOOD_BSSID' --csv demo_control_30.csv --csv-mode all --summary-interval 10 --alert-cooldown 3 > demo_control_30.log 2>&1"
```

Inspect the detector log:

```bash
ssh root@node089 "cd /root/Evil-Twin-Detector && tail -80 demo_control_30.log"
```

Analyze the CSV:

```bash
ssh root@node089 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py demo_control_30.csv --expect-control"
```

Expected interpretation:

```text
Good-only control:
- one stable beacon stream
- zero or near-zero alerts
- no zero-day rogue candidate
```

Presentation note:

```text
This proves the detector is not simply alarming because it sees beacons.
In the clean case, the same BSSID behaves as one consistent stream.
```

## 5. Start The Evil Twin AP

Keep the Good AP running. Start a second AP that spoofs the same BSSID:

```bash
ssh root@node086 "mkdir -p /root/Evil-Twin-Detector"
scp setup_evil_ap.sh root@node086:/root/Evil-Twin-Detector/
ssh root@node086 "chmod +x /root/Evil-Twin-Detector/setup_evil_ap.sh && cd /root/Evil-Twin-Detector && ./setup_evil_ap.sh '$GOOD_BSSID'"
```

Presentation note:

```text
Now the attacker uses the same SSID and BSSID as the legitimate AP.
The detector is not given a trusted baseline. This is the zero-day
first-contact scenario: both AP identities are already present when we observe.
```

## 6. Attack Demo: Duplicate AP Identity

Run a second 30-second capture:

```bash
ssh root@node089 "cd /root/Evil-Twin-Detector && rm -f demo_attack_30.csv demo_attack_30.log && timeout 30 python3 -u Live_Detector.py --zero-day --target-bssid '$GOOD_BSSID' --csv demo_attack_30.csv --csv-mode all --summary-interval 10 --alert-cooldown 3 > demo_attack_30.log 2>&1"
```

Inspect the live-style detector log:

```bash
ssh root@node089 "cd /root/Evil-Twin-Detector && tail -120 demo_attack_30.log"
```

Analyze the CSV:

```bash
ssh root@node089 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py demo_attack_30.csv --expect-zero-day"
```

Expected interpretation:

```text
Attack:
- high alert rate
- two candidate streams for the same BSSID
- ZERO_DAY_ROGUE_CANDIDATE evidence
- sequence_conflicts and fingerprint_changes
- ranked top rogue candidate stream, usually s0 or s1
```

Example result from the live demo regression:

```text
rows: 585
alerts: 585
alert_rate: 100.0%
top rogue candidate: s0
reasons: sequence_conflicts, fingerprint_changes
detection_delay_s: first_alert=0.000
```

Presentation note:

```text
The detector does not claim to know the physical node identity directly.
It says: this claimed BSSID has inconsistent over-the-air behavior, and this
candidate stream is the strongest rogue candidate. In the lab metadata, we know
which NITOS node generated that stream.
```

## 7. Show The Control-vs-Attack Contrast

Run both analyzers again back-to-back:

```bash
ssh root@node089 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py demo_control_30.csv --expect-control"
ssh root@node089 "cd /root/Evil-Twin-Detector && python3 analyze_detector_csv.py demo_attack_30.csv --expect-zero-day"
```

Summary to say out loud:

```text
Control: one AP, one stable stream, no rogue candidate.
Attack: same BSSID from two APs, stream split, sequence conflicts,
fingerprint changes, and a ranked zero-day rogue candidate.
```

## 8. Cleanup

```bash
ssh root@node069 "killall hostapd 2>/dev/null || true; ifconfig wlan0 down 2>/dev/null || true"
ssh root@node086 "killall hostapd 2>/dev/null || true; ifconfig wlan0 down 2>/dev/null || true"
ssh root@node089 "pkill -f Live_Detector.py 2>/dev/null || true; ifconfig wlan0 down 2>/dev/null || true"
```

## Key Talking Points

- The project modifies `ath9k` receive-path code to expose low-level beacon
  telemetry.
- Kernel-to-user communication uses Netlink.
- The detector works passively; active challenge is optional secondary evidence.
- In zero-day mode, the detector does not assume a trusted baseline.
- It splits duplicate claimed BSSID behavior into candidate streams.
- Evidence comes from sequence behavior, beacon fingerprint consistency, timing,
  and clock metrics.
- The output is best described as a practical WIDS assistant or confidence
  engine, not a perfect physical AP attribution system.

## What To Avoid Claiming

Avoid saying:

```text
The tool always knows exactly which physical AP is evil.
```

Say instead:

```text
The tool detects suspicious duplicate AP behavior and ranks the strongest rogue
candidate stream. In the controlled NITOS experiment, the node mapping tells us
which physical AP produced that stream.
```
