#!/bin/bash
# Probes the access points: each round asks for the real network name, for any network (wildcard), and for a
# made-up name that an honest AP should not answer. The detector records the requests and the answers.
set -euo pipefail

SSID="${1:-Iliadis}"
ROUNDS="${2:-20}"
INTERVAL="${3:-1}"
IFACE="${IFACE:-wlan0}"
CHANNEL="${CHANNEL:-6}"
LOG_PATH="${LOG_PATH:-active_challenge.log}"
FREQ=$((2407 + 5 * CHANNEL)) # 2.4 GHz channels 1-13
RANDOM_SSID="etd-probe-$RANDOM$RANDOM"

echo "[*] Active probe challenge starting: ssid=$SSID iface=$IFACE freq=$FREQ rounds=$ROUNDS interval=${INTERVAL}s"
echo "[*] This sends ordinary active scan probes; detector node remains passive."

modprobe ath9k 2>/dev/null || true
rfkill unblock all 2>/dev/null || true
ip link set "$IFACE" down 2>/dev/null || true
iw dev "$IFACE" set type managed 2>/dev/null || true
ip link set "$IFACE" up 2>/dev/null || ifconfig "$IFACE" up

{
    echo "active_probe_challenge_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "ssid=$SSID"
    echo "random_ssid=$RANDOM_SSID"
    echo "iface=$IFACE"
    echo "rounds=$ROUNDS"
    echo "interval=$INTERVAL"
} > "$LOG_PATH"

SCANS_OK=0
probe() { # remaining arguments go to "iw scan"; none means a wildcard probe
    if iw dev "$IFACE" scan freq "$FREQ" flush "$@" >> "$LOG_PATH" 2>&1; then
        SCANS_OK=$((SCANS_OK + 1))
    fi
}

for ROUND in $(seq 1 "$ROUNDS"); do
    echo "[*] Challenge round $ROUND/$ROUNDS"
    printf '\nround=%s started_at_utc=%s\n' "$ROUND" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$LOG_PATH"
    probe ssid "$SSID"
    probe
    probe ssid "$RANDOM_SSID"
    sleep "$INTERVAL"
done

if [ "$SCANS_OK" -eq 0 ]; then
    echo "[-] Every scan failed; no probes were sent. See $LOG_PATH"
    exit 1
fi
echo "[+] Active probe challenge complete: $SCANS_OK of $((ROUNDS * 3)) scans succeeded. Log: $LOG_PATH"
