#!/bin/bash
set -euo pipefail

SSID="${1:-Iliadis}"
ROUNDS="${2:-20}"
INTERVAL="${3:-1}"
IFACE="${IFACE:-wlan0}"
LOG_PATH="${LOG_PATH:-active_challenge.log}"

echo "[*] Active probe challenge starting: ssid=$SSID iface=$IFACE rounds=$ROUNDS interval=${INTERVAL}s"
echo "[*] This sends ordinary active scan probes; detector node remains passive."

rfkill unblock all 2>/dev/null || true
ip link set "$IFACE" up 2>/dev/null || ifconfig "$IFACE" up 2>/dev/null || true

{
    echo "active_probe_challenge_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "ssid=$SSID"
    echo "iface=$IFACE"
    echo "rounds=$ROUNDS"
    echo "interval=$INTERVAL"
} > "$LOG_PATH"

for ROUND in $(seq 1 "$ROUNDS"); do
    echo "[*] Challenge round $ROUND/$ROUNDS"
    {
        echo ""
        echo "round=$ROUND started_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        iw dev "$IFACE" scan ssid "$SSID" 2>&1 || true
    } >> "$LOG_PATH"
    sleep "$INTERVAL"
done

echo "[+] Active probe challenge complete. Log: $LOG_PATH"
