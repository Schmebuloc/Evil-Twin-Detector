#!/bin/bash
# Campaign runner: many zero-day master.sh runs in block-randomized order. Resumable; results are copied back after each run.
#
#   DRY_RUN=1 ./campaign.sh                 # show the plan, touch no node
#   GOOD=<node> EVIL=<node> USER1=<node> [SSH_EXTRA=...] [WIFI_IFACE=...] MAX_MINUTES=450 ./campaign.sh
#
# Run the same command again to continue: finished runs are skipped, failed ones are retried.
# First argument = campaign name (default campaign_a). Output: campaigns/<name>/ (never overwritten).
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME="${1:-campaign_a}"
OUT="$DIR/campaigns/$NAME"
REPEATS="${REPEATS:-8}"                     # attack runs per START_ORDER x EVIL_TOOL combination
CONTROLS="${CONTROLS:-20}"                  # short good-AP-only runs
LONG_CONTROLS="${LONG_CONTROLS:-3}"         # long good-AP-only runs
SHORT_SECONDS="${SHORT_SECONDS:-180}"
LONG_SECONDS="${LONG_SECONDS:-2700}"
OVERHEAD_SECONDS="${OVERHEAD_SECONDS:-180}" # setup + driver build per run (guess: check runs.tsv after the first runs)
TOOLS="${TOOLS:-hostapd airbase}"            # evil AP tools to include when a new schedule is made
PROBER="${PROBER:-}"                         # optional 4th node that probes both APs during every run
LABEL_TAIL_SECONDS="${LABEL_TAIL_SECONDS:-15}" # evil AP off at the end of attack runs, for ground truth (label_runs.py)
MAX_MINUTES="${MAX_MINUTES:-0}"             # do not start a run that would end after this budget; 0 = no limit
MAX_FAILURES="${MAX_FAILURES:-3}"           # stop after this many failures in a row
SEED="${SEED:-$RANDOM}"                     # only used when the schedule is first created
DRY_RUN="${DRY_RUN:-0}"

case "$NAME" in
    ''|*[!A-Za-z0-9_-]*) echo "[-] Campaign name may only contain letters, digits, _ and -."; exit 1 ;;
esac
for VAR in REPEATS CONTROLS LONG_CONTROLS SHORT_SECONDS LONG_SECONDS OVERHEAD_SECONDS LABEL_TAIL_SECONDS MAX_MINUTES MAX_FAILURES SEED; do
    case "${!VAR}" in
        ''|*[!0-9]*) echo "[-] $VAR must be a non-negative integer."; exit 1 ;;
    esac
done
for TOOL in $TOOLS; do
    case "$TOOL" in hostapd|airbase|mana) ;; *) echo "[-] TOOLS may only list hostapd, airbase and mana."; exit 1 ;; esac
done
# CAPTURE_SECONDS=0 would leave the detector running forever.
[ "$SHORT_SECONDS" -gt 0 ] && [ "$LONG_SECONDS" -gt 0 ] || { echo "[-] SHORT_SECONDS and LONG_SECONDS must be above 0."; exit 1; }
if [ "$DRY_RUN" != "1" ]; then
    # master.sh has NITOS node names as defaults, so require all three explicitly.
    : "${GOOD:?set GOOD}" "${EVIL:?set EVIL}" "${USER1:?set USER1 (detector)}"
fi

SCHEDULE="$OUT/schedule.tsv"
RUNS="$OUT/runs.tsv"
mkdir -p "$OUT"

# Columns: id kind run_evil start_order evil_tool capture_seconds
if [ ! -s "$SCHEDULE" ]; then
    # Block randomization: one block per repeat, each holding every order x tool combination once plus its
    # share of controls, shuffled inside the block. Slow drift in the testbed then affects all conditions alike.
    BLOCKS=$((REPEATS > 0 ? REPEATS : 1))
    {
        for ORDER in good_first evil_first simultaneous; do
            for TOOL in $TOOLS; do
                for ((r = 0; r < REPEATS; r++)); do echo "$r attack 1 $ORDER $TOOL $SHORT_SECONDS"; done
            done
        done
        for ((r = 0; r < CONTROLS; r++)); do echo "$((r % BLOCKS)) control 0 good_first hostapd $SHORT_SECONDS"; done
        for ((r = 0; r < LONG_CONTROLS; r++)); do
            echo "$((r * BLOCKS / LONG_CONTROLS)) long_control 0 good_first hostapd $LONG_SECONDS"
        done
    } | LC_ALL=C awk -v seed="$SEED" 'BEGIN { srand(seed) } { printf "%s %.12f %s %s %s %s %s\n", $1, rand(), $2, $3, $4, $5, $6 }' \
      | LC_ALL=C sort -k1,1n -k2,2n \
      | awk '{ printf "r%03d %s %s %s %s %s\n", NR, $3, $4, $5, $6, $7 }' > "$SCHEDULE.tmp"
    mv "$SCHEDULE.tmp" "$SCHEDULE"
    echo "seed=$SEED" > "$OUT/seed.txt"
    echo "[*] New schedule written to $SCHEDULE (seed $SEED)."
else
    echo "[*] Using the existing schedule $SCHEDULE (REPEATS/CONTROLS/SECONDS/SEED are ignored now)."
fi
touch "$RUNS"

is_done() { awk -F'\t' -v id="$1" '$1 == id && $2 == "ok" { found = 1 } END { exit !found }' "$RUNS"; }

mapfile -t ROWS < "$SCHEDULE"
PENDING=()
PENDING_SECONDS=0
for ROW in "${ROWS[@]}"; do
    read -r ID _ _ _ _ SECS <<< "$ROW"
    is_done "$ID" && continue
    PENDING+=("$ROW")
    PENDING_SECONDS=$((PENDING_SECONDS + SECS + OVERHEAD_SECONDS))
done
echo "[*] ${#PENDING[@]} of ${#ROWS[@]} runs pending, about $((PENDING_SECONDS / 60)) minutes."

if [ "$DRY_RUN" = "1" ]; then
    echo "id   kind run_evil start_order evil_tool seconds"
    [ "${#PENDING[@]}" -eq 0 ] || printf '%s\n' "${PENDING[@]}"
    echo "[*] DRY_RUN=1: no node was contacted."
    exit 0
fi

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
if [ -n "${SSH_EXTRA:-}" ]; then
    read -ra _extra <<< "$SSH_EXTRA"
    SSH_OPTS+=("${_extra[@]}")
fi
COMMIT="$(git -C "$DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)"
[ -z "$(git -C "$DIR" status --porcelain 2>/dev/null)" ] || COMMIT="$COMMIT-dirty"

BEGAN=$(date +%s)
FAILURES=0
for ROW in "${PENDING[@]}"; do
    read -r ID KIND RUN_EVIL_FLAG ORDER TOOL SECS <<< "$ROW"
    T0=$(date +%s)
    if [ "$MAX_MINUTES" -gt 0 ] && [ $((T0 - BEGAN + SECS + OVERHEAD_SECONDS)) -gt $((MAX_MINUTES * 60)) ]; then
        echo "[*] Time budget: $ID would not finish within $MAX_MINUTES minutes. Stopping here."
        break
    fi

    STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    TAG="${NAME}_${ID}_${STAMP}" # unique remote file names, so a failed run can never pick up an older CSV
    RUN_DIR="$OUT/${ID}_${KIND}_${STAMP}"
    mkdir -p "$RUN_DIR"
    echo "[*] === $ID $KIND order=$ORDER tool=$TOOL capture=${SECS}s ==="

    STATUS=ok
    USER2="$PROBER" ZERO_DAY=1 TAKEOVER=0 ACTIVE_CHALLENGE="$([ -n "$PROBER" ] && echo 1 || echo 0)" \
        RUN_EVIL="$RUN_EVIL_FLAG" START_ORDER="$ORDER" EVIL_TOOL="$TOOL" CAPTURE_SECONDS="$SECS" \
        EXPERIMENT_LABEL="${NAME}_${KIND}" LABEL_TAIL_SECONDS="$LABEL_TAIL_SECONDS" \
        DETECTOR_LOG="$TAG.log" DETECTOR_CSV="$TAG.csv" DETECTOR_META="$TAG.meta.txt" \
        bash "$DIR/master.sh" < /dev/null 2>&1 | tee "$RUN_DIR/master.log" || STATUS=failed

    for FILE in "$TAG.log" "$TAG.csv" "$TAG.meta.txt"; do
        scp "${SSH_OPTS[@]}" "root@$USER1:/root/Evil-Twin-Detector/$FILE" "$RUN_DIR/" < /dev/null || STATUS=failed
    done
    [ -s "$RUN_DIR/$TAG.csv" ] || STATUS=failed

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$ID" "$STATUS" "$KIND" "$ORDER" "$TOOL" "$SECS" "$(($(date +%s) - T0))" "$COMMIT" "${RUN_DIR##*/}" >> "$RUNS"
    echo "[*] $ID: $STATUS"

    if [ "$STATUS" = ok ]; then
        FAILURES=0
    else
        FAILURES=$((FAILURES + 1))
        if [ "$FAILURES" -ge "$MAX_FAILURES" ]; then
            echo "[-] $FAILURES failures in a row. Stopping; check $RUN_DIR/master.log."
            exit 1
        fi
    fi
done

DONE=$(awk -F'\t' '$2 == "ok" { seen[$1] = 1 } END { n = 0; for (i in seen) n++; print n }' "$RUNS")
echo "[+] $DONE of ${#ROWS[@]} runs complete. Results: $OUT (table: runs.tsv)"
