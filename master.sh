#!/bin/bash
set -euo pipefail

# --- 1. Define Your Lab Nodes ---
GOOD="${GOOD:-node084}"
EVIL="${EVIL:-node086}"
USER1="${USER1:-node079}" # The Detector
USER2="${USER2:-node080}" # The Traffic Generator

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_NAME="$(basename "$PROJECT_DIR")"
REMOTE_DIR="/root/$PROJECT_NAME"
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)

echo "[*] Preparing local scripts in $PROJECT_DIR..."
chmod +x "$PROJECT_DIR"/*.sh

echo "[*] Teleporting project files to all nodes..."
pids=()
for NODE in "$GOOD" "$EVIL" "$USER1" "$USER2"; do
    scp "${SSH_OPTS[@]}" -r "$PROJECT_DIR" "root@$NODE:/root/" &
    pids+=("$!")
done

failed=0
for pid in "${pids[@]}"; do
    wait "$pid" || failed=1
done
if [ "$failed" -ne 0 ]; then
    echo "[-] File transfer failed on at least one node."
    exit 1
fi

for NODE in "$GOOD" "$EVIL" "$USER1" "$USER2"; do
    ssh "${SSH_OPTS[@]}" "root@$NODE" "chmod +x '$REMOTE_DIR'/*.sh"
done
echo "[+] Teleport complete!"

echo "[*] Reading legitimate AP hardware BSSID from $GOOD..."
GOOD_BSSID="$(ssh "${SSH_OPTS[@]}" "root@$GOOD" "cat /sys/class/net/wlan0/address" || true)"
if [ -z "$GOOD_BSSID" ]; then
    GOOD_BSSID="7c:c3:a1:a8:0b:60"
    echo "[!] Could not read BSSID from $GOOD. Falling back to $GOOD_BSSID."
else
    echo "[+] Legitimate AP BSSID will be $GOOD_BSSID"
fi

echo "[*] Compiling custom driver and arming Detector Node ($USER1) in monitor mode..."
ssh "${SSH_OPTS[@]}" "root@$USER1" "cd '$REMOTE_DIR' && ./setup_users.sh 192.168.1.2 monitor"

echo "[*] Starting live detector on $USER1..."
ssh "${SSH_OPTS[@]}" "root@$USER1" "cd '$REMOTE_DIR' && nohup python3 -u Live_Detector.py > detector.log 2>&1 < /dev/null &"

echo "[*] Starting Legitimate AP on $GOOD..."
ssh "${SSH_OPTS[@]}" "root@$GOOD" "cd '$REMOTE_DIR' && ./setup_good_ap.sh"

echo "[*] Starting Evil Twin AP on $EVIL using spoofed BSSID $GOOD_BSSID..."
ssh "${SSH_OPTS[@]}" "root@$EVIL" "cd '$REMOTE_DIR' && ./setup_evil_ap.sh '$GOOD_BSSID'"

echo "[*] Compiling driver and arming Traffic Generator Node ($USER2) -> IP: 192.168.1.3..."
ssh "${SSH_OPTS[@]}" "root@$USER2" "cd '$REMOTE_DIR' && ./setup_users.sh 192.168.1.3 station"

echo ""
echo "================================================="
echo "[+] DEPLOYMENT SUCCESSFUL. THE LAB IS LIVE."
echo "[+] Detector log: ssh root@$USER1 'tail -f $REMOTE_DIR/detector.log'"
echo "================================================="
