#!/bin/bash
set -euo pipefail

# --- 1. Define Your Lab Nodes ---
GOOD="${GOOD:-node084}"
EVIL="${EVIL:-node086}"
USER1="${USER1:-node079}" # The Detector
USER2="${USER2:-node080}" # Optional traffic generator; run with USER2= to skip.
DETECTOR_LOG="${DETECTOR_LOG:-detector.log}"
DETECTOR_CSV="${DETECTOR_CSV:-detector.csv}"
SUMMARY_INTERVAL="${SUMMARY_INTERVAL:-10}"
ALERT_COOLDOWN="${ALERT_COOLDOWN:-3}"

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_NAME="$(basename "$PROJECT_DIR")"
REMOTE_DIR="/root/$PROJECT_NAME"
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)

echo "[*] Preparing local scripts in $PROJECT_DIR..."
chmod +x "$PROJECT_DIR"/*.sh
PACKAGE_ROOT="$(mktemp -d)"
PACKAGE_DIR="$PACKAGE_ROOT/$PROJECT_NAME"
cleanup_package() {
    rm -rf "$PACKAGE_ROOT"
}
trap cleanup_package EXIT

mkdir -p "$PACKAGE_DIR"
tar -C "$PROJECT_DIR" \
    --exclude='./.git' \
    --exclude='./__pycache__' \
    --exclude='./*.pyc' \
    --exclude='./*.log' \
    --exclude='./*.csv' \
    --exclude='./linux-source-*' \
    -cf - . | tar -C "$PACKAGE_DIR" -xf -
chmod +x "$PACKAGE_DIR"/*.sh

echo "[*] Teleporting project files to all nodes..."
pids=()
for NODE in "$GOOD" "$EVIL" "$USER1" ${USER2:+"$USER2"}; do
    scp "${SSH_OPTS[@]}" -r "$PACKAGE_DIR" "root@$NODE:/root/" &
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

for NODE in "$GOOD" "$EVIL" "$USER1" ${USER2:+"$USER2"}; do
    ssh "${SSH_OPTS[@]}" "root@$NODE" "rm -rf '$REMOTE_DIR/.git' '$REMOTE_DIR/__pycache__'; chmod +x '$REMOTE_DIR'/*.sh"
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
timeout 5 ssh "${SSH_OPTS[@]}" "root@$USER1" "cd '$REMOTE_DIR' && rm -f '$DETECTOR_LOG' '$DETECTOR_CSV' && nohup setsid python3 -u Live_Detector.py --target-bssid '$GOOD_BSSID' --csv '$DETECTOR_CSV' --summary-interval '$SUMMARY_INTERVAL' --alert-cooldown '$ALERT_COOLDOWN' > '$DETECTOR_LOG' 2>&1 < /dev/null &" || true
sleep 2
ssh "${SSH_OPTS[@]}" "root@$USER1" "pgrep -af '[L]ive_Detector.py' >/dev/null && echo '[+] Live detector is running.' || { echo '[-] Live detector did not start.'; tail -20 '$REMOTE_DIR/$DETECTOR_LOG'; exit 1; }"

echo "[*] Starting Legitimate AP on $GOOD..."
ssh "${SSH_OPTS[@]}" "root@$GOOD" "cd '$REMOTE_DIR' && ./setup_good_ap.sh"

echo "[*] Starting Evil Twin AP on $EVIL using spoofed BSSID $GOOD_BSSID..."
ssh "${SSH_OPTS[@]}" "root@$EVIL" "cd '$REMOTE_DIR' && ./setup_evil_ap.sh '$GOOD_BSSID'"

if [ -n "$USER2" ]; then
    echo "[*] Compiling driver and arming Traffic Generator Node ($USER2) -> IP: 192.168.1.3..."
    ssh "${SSH_OPTS[@]}" "root@$USER2" "cd '$REMOTE_DIR' && ./setup_users.sh 192.168.1.3 station"
else
    echo "[*] No traffic generator node set; skipping client setup."
fi

echo ""
echo "================================================="
echo "[+] DEPLOYMENT SUCCESSFUL. THE LAB IS LIVE."
echo "[+] Detector log: ssh root@$USER1 'tail -f $REMOTE_DIR/$DETECTOR_LOG'"
echo "[+] Detector CSV: ssh root@$USER1 'tail -20 $REMOTE_DIR/$DETECTOR_CSV'"
echo "================================================="
