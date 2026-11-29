#!/bin/bash
set -euo pipefail

# --- 1. Define Your Lab Nodes ---
GOOD="${GOOD:-node084}"
EVIL="${EVIL:-node086}"
USER1="${USER1:-node079}" # The Detector
USER2="${USER2-node080}" # Optional traffic generator; run with USER2= to skip.
DETECTOR_LOG="${DETECTOR_LOG:-detector.log}"
DETECTOR_CSV="${DETECTOR_CSV:-detector.csv}"
DETECTOR_CSV_MODE="${DETECTOR_CSV_MODE:-all}"
DETECTOR_META="${DETECTOR_META:-experiment_meta.txt}"
SUMMARY_INTERVAL="${SUMMARY_INTERVAL:-10}"
ALERT_COOLDOWN="${ALERT_COOLDOWN:-3}"
BASELINE_SECONDS="${BASELINE_SECONDS:-20}"
RUN_EVIL="${RUN_EVIL:-1}"
EVIL_TOOL="${EVIL_TOOL:-hostapd}"
TAKEOVER="${TAKEOVER:-0}"
ZERO_DAY="${ZERO_DAY:-0}"
ACTIVE_CHALLENGE="${ACTIVE_CHALLENGE:-0}"
CHALLENGE_SSID="${CHALLENGE_SSID:-Iliadis}"
CHALLENGE_ROUNDS="${CHALLENGE_ROUNDS:-20}"
CHALLENGE_INTERVAL="${CHALLENGE_INTERVAL:-1}"
CHALLENGE_LOG="${CHALLENGE_LOG:-active_challenge.log}"
CAPTURE_SECONDS="${CAPTURE_SECONDS:-0}"
START_ORDER="${START_ORDER:-good_first}" # good_first | evil_first | simultaneous (ZERO_DAY=1 only)
WIFI_IFACE="${WIFI_IFACE:-wlan0}" # name of the ath9k interface on every node; R2lab calls it "atheros"
EXPERIMENT_LABEL="${EXPERIMENT_LABEL:-hostapd_evil_twin}"

# After a timed capture, stop the Evil Twin and keep recording this long: the stream that disappears was the evil one.
LABEL_TAIL_SECONDS="${LABEL_TAIL_SECONDS:-0}"

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The setup_*.sh scripts hardcode /root/Evil-Twin-Detector, so the remote folder name must not follow the local clone's name.
PROJECT_NAME="Evil-Twin-Detector"
REMOTE_DIR="/root/$PROJECT_NAME"
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=15 -o ServerAliveCountMax=4) # a dead node fails after ~1 min instead of hanging
# Extra ssh/scp options, e.g. SSH_EXTRA="-J user@gateway -i ~/.ssh/id_rsa" for w-iLab.t (see prep_wilab1.sh).
if [ -n "${SSH_EXTRA:-}" ]; then
    read -ra _extra <<< "$SSH_EXTRA"
    SSH_OPTS+=("${_extra[@]}")
fi
STARTED_AT_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
DETECTOR_STARTED_AT_EPOCH=0

case "$CAPTURE_SECONDS" in
    ''|*[!0-9]*)
        echo "[-] CAPTURE_SECONDS must be a non-negative integer."
        exit 1
        ;;
esac

finish_timed_capture() {
    if [ "$CAPTURE_SECONDS" -eq 0 ]; then
        return
    fi

    local now elapsed remaining
    now="$(date +%s)"
    elapsed=$((now - DETECTOR_STARTED_AT_EPOCH))
    remaining=$((CAPTURE_SECONDS - elapsed))
    if [ "$remaining" -gt 0 ]; then
        echo "[*] Fixed capture window: waiting ${remaining}s (${CAPTURE_SECONDS}s total)..."
        sleep "$remaining"
    fi

    if [ "$LABEL_TAIL_SECONDS" -gt 0 ] && [ "$EVIL_ENABLED" -eq 1 ]; then
        echo "[*] Ground truth: stopping the Evil Twin, then recording ${LABEL_TAIL_SECONDS}s more..."
        ssh "${SSH_OPTS[@]}" "root@$EVIL" \
            "killall hostapd airbase-ng 2>/dev/null || true; sleep 1; ! pgrep -x hostapd && ! pgrep -x airbase-ng" \
            || { echo '[-] Evil Twin is still running; this run cannot be labelled.'; exit 1; }
        # Timestamp from the detector node, the same clock as the CSV wall_time column.
        ssh "${SSH_OPTS[@]}" "root@$USER1" "echo evil_stopped_at=\$(date +%s.%N) >> '$REMOTE_DIR/$DETECTOR_META'"
        sleep "$LABEL_TAIL_SECONDS"
    fi

    echo "[*] Fixed capture window complete; stopping detector cleanly..."
    ssh "${SSH_OPTS[@]}" "root@$USER1" \
        "pkill -INT -f '[L]ive_Detector.py' 2>/dev/null || true"
    sleep 2
    if ssh "${SSH_OPTS[@]}" "root@$USER1" "pgrep -af '[L]ive_Detector.py' >/dev/null"; then
        echo "[!] Detector is still running after SIGINT; stopping it with SIGTERM."
        ssh "${SSH_OPTS[@]}" "root@$USER1" \
            "pkill -TERM -f '[L]ive_Detector.py' 2>/dev/null || true"
        sleep 1
    fi
    ssh "${SSH_OPTS[@]}" "root@$USER1" \
        "test -s '$REMOTE_DIR/$DETECTOR_CSV' && echo '[+] Timed detector CSV is ready.' || { echo '[-] Timed detector CSV is empty or missing.'; exit 1; }"
    # The detector's last answer to "which transmitter is the attacker?" (nothing if only one was heard).
    ssh "${SSH_OPTS[@]}" "root@$USER1" "grep '^\[suspect\]' '$REMOTE_DIR/$DETECTOR_LOG' | tail -n 1 || true"
}

case "$RUN_EVIL" in
    0|false|FALSE|no|NO|skip|SKIP)
        EVIL_ENABLED=0
        ;;
    *)
        EVIL_ENABLED=1
        ;;
esac

case "$EVIL_TOOL" in
    hostapd|airbase|mana)
        ;;
    *)
        echo "[-] EVIL_TOOL must be hostapd, airbase or mana."
        exit 1
        ;;
esac

case "$START_ORDER" in
    good_first|evil_first|simultaneous)
        ;;
    *)
        echo "[-] START_ORDER must be good_first, evil_first, or simultaneous."
        exit 1
        ;;
esac

AIRBASE_ARGS="${AIRBASE_ARGS:-}" # extra airbase-ng options (EVIL_TOOL=airbase only)
case "$AIRBASE_ARGS" in
    *[!A-Za-z0-9\ -]*)
        echo "[-] AIRBASE_ARGS may only contain letters, digits, spaces and -."
        exit 1
        ;;
esac

case "$LABEL_TAIL_SECONDS" in
    ''|*[!0-9]*)
        echo "[-] LABEL_TAIL_SECONDS must be a non-negative integer."
        exit 1
        ;;
esac
if [ "$LABEL_TAIL_SECONDS" -gt 0 ] && { [ "$CAPTURE_SECONDS" -eq 0 ] || [[ "$TAKEOVER" =~ ^(1|true|TRUE|yes|YES)$ ]]; }; then
    echo "[-] LABEL_TAIL_SECONDS needs a timed capture (CAPTURE_SECONDS>0) and TAKEOVER=0."
    exit 1
fi

case "$WIFI_IFACE" in
    ''|*[!A-Za-z0-9_.-]*)
        echo "[-] WIFI_IFACE must be a plain interface name such as wlan0 or atheros."
        exit 1
        ;;
esac

case "$TAKEOVER" in
    1|true|TRUE|yes|YES)
        TAKEOVER_ENABLED=1
        ;;
    *)
        TAKEOVER_ENABLED=0
        ;;
esac

case "$ZERO_DAY" in
    1|true|TRUE|yes|YES)
        ZERO_DAY_ENABLED=1
        BASELINE_SECONDS=0
        if [ "$EXPERIMENT_LABEL" = "hostapd_evil_twin" ]; then
            EXPERIMENT_LABEL="zero_day_first_contact"
        fi
        ;;
    *)
        ZERO_DAY_ENABLED=0
        ;;
esac

case "$ACTIVE_CHALLENGE" in
    1|true|TRUE|yes|YES)
        ACTIVE_CHALLENGE_ENABLED=1
        if [ "$EXPERIMENT_LABEL" = "hostapd_evil_twin" ] || [ "$EXPERIMENT_LABEL" = "zero_day_first_contact" ]; then
            EXPERIMENT_LABEL="${EXPERIMENT_LABEL}_active_probe"
        fi
        ;;
    *)
        ACTIVE_CHALLENGE_ENABLED=0
        ;;
esac

if [ "$START_ORDER" != "good_first" ] && [ "$ZERO_DAY_ENABLED" -ne 1 ]; then
    echo "[-] START_ORDER=$START_ORDER needs ZERO_DAY=1 (the baseline mode needs the good AP first)."
    exit 1
fi

if [ -z "$GOOD" ] || [ -z "$USER1" ] || { [ "$EVIL_ENABLED" -eq 1 ] && [ -z "$EVIL" ]; }; then
    echo "[-] Missing required node role. Need GOOD, USER1, and EVIL unless RUN_EVIL=0."
    exit 1
fi

if [ "$ACTIVE_CHALLENGE_ENABLED" -eq 1 ] && [ -z "$USER2" ]; then
    echo "[-] ACTIVE_CHALLENGE=1 needs USER2 set as the challenger node."
    exit 1
fi

DETECTOR_EXTRA_ARGS=""
if [ "$ACTIVE_CHALLENGE_ENABLED" -eq 1 ]; then
    DETECTOR_EXTRA_ARGS="--include-probe-responses"
fi

start_evil_ap() {
    echo "[*] Starting Evil Twin AP on $EVIL with EVIL_TOOL=$EVIL_TOOL and spoofed BSSID $GOOD_BSSID..."
    if [ "$EVIL_TOOL" = "airbase" ]; then
        ssh "${SSH_OPTS[@]}" "root@$EVIL" "cd '$REMOTE_DIR' && WIFI_IFACE='$WIFI_IFACE' AIRBASE_ARGS='$AIRBASE_ARGS' ./setup_evil_airbase.sh '$GOOD_BSSID' '$CHALLENGE_SSID'"
    elif [ "$EVIL_TOOL" = "mana" ]; then
        ssh "${SSH_OPTS[@]}" "root@$EVIL" "cd '$REMOTE_DIR' && WIFI_IFACE='$WIFI_IFACE' ./setup_evil_mana.sh '$GOOD_BSSID' '$CHALLENGE_SSID'"
    else
        ssh "${SSH_OPTS[@]}" "root@$EVIL" "cd '$REMOTE_DIR' && WIFI_IFACE='$WIFI_IFACE' ./setup_evil_ap.sh '$GOOD_BSSID'"
    fi
}

stop_good_ap_for_takeover() {
    if [ "$TAKEOVER_ENABLED" -ne 1 ]; then
        return
    fi

    echo "[*] TAKEOVER=1: stopping legitimate AP on $GOOD before starting Evil Twin..."
    ssh "${SSH_OPTS[@]}" "root@$GOOD" \
        "killall hostapd wpa_supplicant 2>/dev/null || true; ifconfig $WIFI_IFACE down 2>/dev/null || true"
    sleep 2
}

NODE_LIST=("$GOOD")
if [ "$EVIL_ENABLED" -eq 1 ]; then
    NODE_LIST+=("$EVIL")
fi
NODE_LIST+=("$USER1")
if [ -n "$USER2" ]; then
    NODE_LIST+=("$USER2")
fi

CLEANUP_NODE_LIST=("${NODE_LIST[@]}")
if [ -n "${EVIL:-}" ]; then
    CLEANUP_HAS_EVIL=0
    for NODE in "${CLEANUP_NODE_LIST[@]}"; do
        if [ "$NODE" = "$EVIL" ]; then
            CLEANUP_HAS_EVIL=1
        fi
    done
    if [ "$CLEANUP_HAS_EVIL" -eq 0 ]; then
        CLEANUP_NODE_LIST+=("$EVIL")
    fi
fi

for ((i = 0; i < ${#NODE_LIST[@]}; i++)); do
    for ((j = i + 1; j < ${#NODE_LIST[@]}; j++)); do
        if [ "${NODE_LIST[$i]}" = "${NODE_LIST[$j]}" ]; then
            echo "[-] Node ${NODE_LIST[$i]} is assigned to more than one active role."
            echo "[-] Active nodes: ${NODE_LIST[*]}"
            exit 1
        fi
    done
done

echo "[*] Role map: GOOD=$GOOD EVIL=${EVIL:-none} DETECTOR=$USER1 USER2=${USER2:-none} RUN_EVIL=$EVIL_ENABLED EVIL_TOOL=$EVIL_TOOL TAKEOVER=$TAKEOVER_ENABLED ZERO_DAY=$ZERO_DAY_ENABLED ACTIVE_CHALLENGE=$ACTIVE_CHALLENGE_ENABLED CAPTURE_SECONDS=$CAPTURE_SECONDS"
echo "[*] Cleanup nodes: ${CLEANUP_NODE_LIST[*]}"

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
    --exclude='./.claude-flow' \
    --exclude='*.p12' \
    --exclude='*.pem' \
    --exclude='./__pycache__' \
    --exclude='./*.pyc' \
    --exclude='./*.log' \
    --exclude='./*.csv' \
    --exclude='./linux-source-*' \
    --exclude='./campaigns' \
    --exclude='./evidence' \
    -cf - . | tar -C "$PACKAGE_DIR" -xf -
chmod +x "$PACKAGE_DIR"/*.sh

echo "[*] Teleporting project files to all nodes..."
pids=()
for NODE in "${NODE_LIST[@]}"; do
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

for NODE in "${NODE_LIST[@]}"; do
    ssh "${SSH_OPTS[@]}" "root@$NODE" "rm -rf '$REMOTE_DIR/.git' '$REMOTE_DIR/__pycache__'; chmod +x '$REMOTE_DIR'/*.sh"
done
echo "[+] Teleport complete!"

echo "[*] Cleaning stale processes from previous runs..."
for NODE in "${CLEANUP_NODE_LIST[@]}"; do
    if ssh "${SSH_OPTS[@]}" "root@$NODE" \
        "pkill -f '[L]ive_Detector.py' 2>/dev/null || true; \
         killall hostapd airbase-ng wpa_supplicant 2>/dev/null || true; \
         ifconfig $WIFI_IFACE down 2>/dev/null || true"; then
        echo "[+] Cleaned stale processes on $NODE"
    else
        echo "[!] Cleanup skipped or failed on $NODE"
    fi
done
echo "[+] Stale hostapd/detector processes cleared."

echo "[*] Reading legitimate AP hardware BSSID from $GOOD..."
# Read the card's permanent address: a node that served as Evil Twin keeps the copied address on its interface
# until the driver is reloaded.
GOOD_BSSID="$(ssh "${SSH_OPTS[@]}" "root@$GOOD" "modprobe ath9k 2>/dev/null; sleep 2; cat /sys/class/net/$WIFI_IFACE/phy80211/macaddress" || true)"
if [ -z "$GOOD_BSSID" ]; then
    # A guessed BSSID would not match the real AP, so the "evil twin" would not be a twin.
    echo "[-] Could not read the BSSID of $WIFI_IFACE on $GOOD. Check WIFI_IFACE."
    exit 1
fi
echo "[+] Legitimate AP BSSID will be $GOOD_BSSID"

echo "[*] Writing experiment metadata on $USER1..."
{
    printf 'experiment_label=%s\n' "$EXPERIMENT_LABEL"
    printf 'started_at_utc=%s\n' "$STARTED_AT_UTC"
    printf 'good_node=%s\n' "$GOOD"
    printf 'evil_node=%s\n' "${EVIL:-none}"
    printf 'evil_tool=%s\n' "$EVIL_TOOL"
    printf 'airbase_args=%s\n' "$AIRBASE_ARGS"
    printf 'takeover=%s\n' "$TAKEOVER_ENABLED"
    printf 'detector_node=%s\n' "$USER1"
    printf 'traffic_node=%s\n' "${USER2:-none}"
    printf 'cleanup_nodes=%s\n' "${CLEANUP_NODE_LIST[*]}"
    printf 'run_evil=%s\n' "$EVIL_ENABLED"
    printf 'zero_day=%s\n' "$ZERO_DAY_ENABLED"
    printf 'active_challenge=%s\n' "$ACTIVE_CHALLENGE_ENABLED"
    printf 'challenge_ssid=%s\n' "$CHALLENGE_SSID"
    printf 'challenge_node=%s\n' "${USER2:-none}"
    printf 'challenge_rounds=%s\n' "$CHALLENGE_ROUNDS"
    printf 'challenge_interval=%s\n' "$CHALLENGE_INTERVAL"
    printf 'capture_seconds=%s\n' "$CAPTURE_SECONDS"
    printf 'start_order=%s\n' "$START_ORDER"
    printf 'good_bssid=%s\n' "$GOOD_BSSID"
    printf 'baseline_seconds=%s\n' "$BASELINE_SECONDS"
    printf 'detector_csv=%s\n' "$DETECTOR_CSV"
    printf 'detector_csv_mode=%s\n' "$DETECTOR_CSV_MODE"
    printf 'summary_interval=%s\n' "$SUMMARY_INTERVAL"
    printf 'alert_cooldown=%s\n' "$ALERT_COOLDOWN"
} | ssh "${SSH_OPTS[@]}" "root@$USER1" "cat > '$REMOTE_DIR/$DETECTOR_META'"

echo "[*] Compiling custom driver and arming Detector Node ($USER1) in monitor mode..."
ssh "${SSH_OPTS[@]}" "root@$USER1" "cd '$REMOTE_DIR' && WIFI_IFACE='$WIFI_IFACE' ./setup_users.sh 192.168.1.2 monitor"

start_good_ap() {
    echo "[*] Starting Legitimate AP on $GOOD..."
    ssh "${SSH_OPTS[@]}" "root@$GOOD" "cd '$REMOTE_DIR' && WIFI_IFACE='$WIFI_IFACE' ./setup_good_ap.sh"
    # Both APs must share one address, otherwise this is not an Evil Twin run.
    local actual
    actual="$(ssh "${SSH_OPTS[@]}" "root@$GOOD" "cat /sys/class/net/$WIFI_IFACE/address" || true)"
    if [ "$actual" != "$GOOD_BSSID" ]; then
        echo "[-] The legitimate AP is using ${actual:-an unknown address}, not $GOOD_BSSID. Stopping."
        exit 1
    fi
}

if [ "$ZERO_DAY_ENABLED" -eq 1 ] && [ "$EVIL_ENABLED" -eq 1 ]; then
    echo "[*] ZERO_DAY=1: START_ORDER=$START_ORDER"
    case "$START_ORDER" in
        evil_first)
            start_evil_ap
            start_good_ap
            ;;
        simultaneous)
            # ponytail: both setup scripts take a few seconds, so this is "within about a second", not exact
            start_good_ap &
            good_pid=$!
            start_evil_ap &
            evil_pid=$!
            # One wait each: "wait a b" would report only b and hide a failed legitimate AP.
            wait "$good_pid"
            wait "$evil_pid"
            ;;
        *)
            start_good_ap
            start_evil_ap
            ;;
    esac
elif [ "$ZERO_DAY_ENABLED" -eq 1 ]; then
    start_good_ap
    echo "[*] ZERO_DAY=1 with RUN_EVIL=0: detector will observe good-only first contact."
else
    start_good_ap
fi

if [ "$ZERO_DAY_ENABLED" -eq 1 ]; then

    echo "[*] ZERO_DAY=1: starting live detector after APs are already present..."
    DETECTOR_STARTED_AT_EPOCH="$(date +%s)"
    timeout 5 ssh "${SSH_OPTS[@]}" "root@$USER1" "cd '$REMOTE_DIR' && rm -f '$DETECTOR_LOG' '$DETECTOR_CSV' && nohup setsid python3 -u Live_Detector.py --zero-day $DETECTOR_EXTRA_ARGS --target-bssid '$GOOD_BSSID' --csv '$DETECTOR_CSV' --csv-mode '$DETECTOR_CSV_MODE' --summary-interval '$SUMMARY_INTERVAL' --alert-cooldown '$ALERT_COOLDOWN' --baseline-seconds 0 > '$DETECTOR_LOG' 2>&1 < /dev/null &" || true
    sleep 2
    ssh "${SSH_OPTS[@]}" "root@$USER1" "pgrep -af '[L]ive_Detector.py' >/dev/null && echo '[+] Live detector is running.' || { echo '[-] Live detector did not start.'; tail -20 '$REMOTE_DIR/$DETECTOR_LOG'; exit 1; }"

    if [ -n "$USER2" ]; then
        # A prober only scans: it needs no custom driver and must not associate with either AP.
        if [ "$ACTIVE_CHALLENGE_ENABLED" -ne 1 ]; then
            echo "[*] Compiling driver and arming Traffic Generator Node ($USER2) -> IP: 192.168.1.3..."
            ssh "${SSH_OPTS[@]}" "root@$USER2" "cd '$REMOTE_DIR' && WIFI_IFACE='$WIFI_IFACE' ./setup_users.sh 192.168.1.3 station"
        else
            echo "[*] ACTIVE_CHALLENGE=1: running probe challenge from $USER2..."
            ssh "${SSH_OPTS[@]}" "root@$USER2" "cd '$REMOTE_DIR' && LOG_PATH='$CHALLENGE_LOG' IFACE='$WIFI_IFACE' ./active_probe_challenge.sh '$CHALLENGE_SSID' '$CHALLENGE_ROUNDS' '$CHALLENGE_INTERVAL'"
        fi
    else
        echo "[*] No traffic generator node set; skipping client setup."
    fi

    finish_timed_capture

    echo ""
    echo "================================================="
    if [ "$CAPTURE_SECONDS" -gt 0 ]; then
        echo "[+] ZERO-DAY CAPTURE COMPLETE. EVIDENCE IS READY."
    else
        echo "[+] ZERO-DAY DEPLOYMENT SUCCESSFUL. THE LAB IS LIVE."
    fi
    echo "[+] Detector log: ssh root@$USER1 'tail -f $REMOTE_DIR/$DETECTOR_LOG'"
    echo "[+] Detector CSV: ssh root@$USER1 'tail -20 $REMOTE_DIR/$DETECTOR_CSV'"
    echo "[+] Experiment meta: ssh root@$USER1 'cat $REMOTE_DIR/$DETECTOR_META'"
    if [ "$ACTIVE_CHALLENGE_ENABLED" -eq 1 ]; then
        echo "[+] Challenge log: ssh root@$USER2 'tail -40 $REMOTE_DIR/$CHALLENGE_LOG'"
    fi
    echo "================================================="
    exit 0
fi

echo "[*] Starting live detector on $USER1..."
DETECTOR_STARTED_AT_EPOCH="$(date +%s)"
timeout 5 ssh "${SSH_OPTS[@]}" "root@$USER1" "cd '$REMOTE_DIR' && rm -f '$DETECTOR_LOG' '$DETECTOR_CSV' && nohup setsid python3 -u Live_Detector.py $DETECTOR_EXTRA_ARGS --target-bssid '$GOOD_BSSID' --csv '$DETECTOR_CSV' --csv-mode '$DETECTOR_CSV_MODE' --summary-interval '$SUMMARY_INTERVAL' --alert-cooldown '$ALERT_COOLDOWN' --baseline-seconds '$BASELINE_SECONDS' > '$DETECTOR_LOG' 2>&1 < /dev/null &" || true
sleep 2
ssh "${SSH_OPTS[@]}" "root@$USER1" "pgrep -af '[L]ive_Detector.py' >/dev/null && echo '[+] Live detector is running.' || { echo '[-] Live detector did not start.'; tail -20 '$REMOTE_DIR/$DETECTOR_LOG'; exit 1; }"

if [ "$BASELINE_SECONDS" != "0" ]; then
    echo "[*] Baseline phase: waiting ${BASELINE_SECONDS}s with only the legitimate AP active..."
    sleep "$BASELINE_SECONDS"
fi

if [ "$EVIL_ENABLED" -eq 1 ]; then
    stop_good_ap_for_takeover
    start_evil_ap
else
    echo "[*] RUN_EVIL=0: skipping Evil AP. This is a good-only false-positive control run."
fi

if [ -n "$USER2" ]; then
    # A prober only scans: it needs no custom driver and must not associate with either AP.
    if [ "$ACTIVE_CHALLENGE_ENABLED" -ne 1 ]; then
        echo "[*] Compiling driver and arming Traffic Generator Node ($USER2) -> IP: 192.168.1.3..."
        ssh "${SSH_OPTS[@]}" "root@$USER2" "cd '$REMOTE_DIR' && WIFI_IFACE='$WIFI_IFACE' ./setup_users.sh 192.168.1.3 station"
    else
        echo "[*] ACTIVE_CHALLENGE=1: running probe challenge from $USER2..."
        ssh "${SSH_OPTS[@]}" "root@$USER2" "cd '$REMOTE_DIR' && LOG_PATH='$CHALLENGE_LOG' IFACE='$WIFI_IFACE' ./active_probe_challenge.sh '$CHALLENGE_SSID' '$CHALLENGE_ROUNDS' '$CHALLENGE_INTERVAL'"
    fi
else
    echo "[*] No traffic generator node set; skipping client setup."
fi

finish_timed_capture

echo ""
echo "================================================="
if [ "$CAPTURE_SECONDS" -gt 0 ]; then
    echo "[+] CAPTURE COMPLETE. EVIDENCE IS READY."
else
    echo "[+] DEPLOYMENT SUCCESSFUL. THE LAB IS LIVE."
fi
echo "[+] Detector log: ssh root@$USER1 'tail -f $REMOTE_DIR/$DETECTOR_LOG'"
echo "[+] Detector CSV: ssh root@$USER1 'tail -20 $REMOTE_DIR/$DETECTOR_CSV'"
echo "[+] Experiment meta: ssh root@$USER1 'cat $REMOTE_DIR/$DETECTOR_META'"
if [ "$ACTIVE_CHALLENGE_ENABLED" -eq 1 ]; then
    echo "[+] Challenge log: ssh root@$USER2 'tail -40 $REMOTE_DIR/$CHALLENGE_LOG'"
fi
echo "================================================="
