# Evil Twin Detector Runbook

## What Changed

This bundle is intended to be run as a complete directory named `Evil-Twin-Detector`.

Key fixes:

- `master.sh` can run from any location and deploys this whole folder.
- `init.c` no longer has the malformed comment that would break kernel compilation.
- `init.c` and `Live_Detector.py` both use Netlink protocol `31`.
- `recv.c` sends `BSSID`, `SEQ`, `TSF`, and `LEN`, matching what `Live_Detector.py` parses.
- The detector node is configured in passive monitor mode on channel `6`.
- The evil AP can spoof the real good AP BSSID dynamically.
- `deploy_from_windows.ps1` is included for Windows PowerShell/OpenSSH environments.

## Node Roles

Default roles in both deployment scripts:

- Good AP: `node084`
- Evil AP: `node086`
- Detector: `node079`
- Traffic generator: `node080`

Override them if your reservation uses different nodes.

## Run From Linux, WSL, Git Bash, Or Testbed Gateway

Run this from the parent directory that contains `Evil-Twin-Detector`, or from inside the folder. The script now handles both.

```bash
cd /path/to/Evil-Twin-Detector
chmod +x *.sh
./master.sh
```

Override nodes:

```bash
GOOD=node084 EVIL=node086 USER1=node079 USER2=node080 ./master.sh
```

## Run From Windows PowerShell

Run this from the bundle folder:

```powershell
cd C:\path\to\Evil-Twin-Detector
.\deploy_from_windows.ps1
```

Override nodes:

```powershell
.\deploy_from_windows.ps1 -Good node084 -Evil node086 -Detector node079 -Traffic node080
```

## View Results

The detector is started in the background on the detector node.

```bash
ssh root@node079 "tail -f /root/Evil-Twin-Detector/detector.log"
```

You should see lines like:

```text
[*] Ενεργοποίηση Live Παρακολούθησης μέσω Netlink Bridge...
[+] Νέο AP καταγράφηκε: aa:bb:cc:dd:ee:ff | Baseline Size: 123 bytes
[!!!] ΠΡΟΕΙΔΟΠΟΙΗΣΗ (SEQ): ...
[!!!] ΚΡΙΣΙΜΟ (TSF JUMP): ...
```

Also check kernel messages on the detector:

```bash
ssh root@node079 "dmesg | tail -80"
```

Look for:

```text
WIDS: Booting Evil Twin Interceptor
WIDS: Netlink Bridge Online
```

## Run Live Detector v2

`Live_Detector.py` is the original working detector. Keep it as the fallback.
`Live_Detector_v2.py` adds target filtering, CSV logging, rolling summaries, and a simple rogue probability score.

Stop the old detector on the detector node:

```bash
ssh root@node079 "pkill -f Live_Detector.py || true"
```

Start v2 for the experiment target BSSID:

```bash
ssh root@node079 "cd /root/Evil-Twin-Detector && nohup python3 -u Live_Detector_v2.py --target-bssid 7c:c3:a1:a8:0b:60 --csv detector_v2.csv > detector_v2.log 2>&1 < /dev/null &"
```

Watch the cleaner live output:

```bash
ssh root@node079 "tail -f /root/Evil-Twin-Detector/detector_v2.log"
```

View CSV evidence:

```bash
ssh root@node079 "tail -20 /root/Evil-Twin-Detector/detector_v2.csv"
```

## If It Fails

Common checks:

```bash
ssh root@node079 "ls -l /root/Evil-Twin-Detector"
ssh root@node079 "lsmod | grep ath9k"
ssh root@node079 "ip link show wlan0"
ssh root@node079 "iw dev wlan0 info"
ssh root@node079 "tail -120 /root/Evil-Twin-Detector/detector.log"
ssh root@node079 "dmesg | tail -120"
```

If `master.sh` fails before SSH:

- Make sure you are running it in a shell that can resolve `node084`, `node086`, `node079`, and `node080`.
- If `node084` does not resolve, run from the testbed gateway or VPN shell.

If compilation fails:

- Check whether the node kernel is actually `5.4.x`:

```bash
ssh root@node079 "uname -r"
```

- Check whether the headers and source exist:

```bash
ssh root@node079 "ls /lib/modules/\$(uname -r)/build"
ssh root@node079 "ls /usr/src/linux-source-5.4.0.tar.bz2"
```

If detector log is empty:

- Confirm the detector node is in monitor mode on channel `6`:

```bash
ssh root@node079 "iw dev wlan0 info"
```

- Confirm the custom driver loaded:

```bash
ssh root@node079 "dmesg | grep WIDS"
```

- Restart the detector manually:

```bash
ssh root@node079 "cd /root/Evil-Twin-Detector && pkill -f Live_Detector.py || true && nohup python3 -u Live_Detector.py > detector.log 2>&1 < /dev/null &"
```
