#!/usr/bin/env python3
"""Live Evil Twin detector for ath9k Netlink telemetry.

The modified driver sends beacon telemetry as:
    BSSID:<mac>,SEQ:<seq>,TSF:<timestamp>,LEN:<frame_len>

This detector keeps the old one-command behavior, but adds:
    - target BSSID filtering for controlled experiments
    - grouped alerts so repeated events do not flood the terminal
    - rolling summaries with packet and alert counts
    - CSV evidence output for reports
"""

import argparse
import csv
import os
import socket
import struct
import sys
import time
from collections import Counter, defaultdict, deque

NETLINK_WIDS = 31
MULTICAST_GROUP = 1
SEQ_MODULO = 4096
ZERO_BSSID = "00:00:00:00:00:00"


def normalize_bssid(value):
    return value.strip().lower()


def parse_target_bssids(value):
    if not value:
        return set()
    return {
        normalize_bssid(item)
        for item in value.replace(";", ",").split(",")
        if item.strip()
    }


def parse_payload(data):
    if len(data) < 16:
        return None

    nlmsg_len, _nlmsg_type, _nlmsg_flags, _nlmsg_seq, _nlmsg_pid = struct.unpack(
        "=LHHLL", data[:16]
    )
    payload = data[16:nlmsg_len].decode("utf-8", errors="ignore").strip("\x00")
    fields = {}

    for part in payload.split(","):
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        fields[key.strip().upper()] = value.strip()

    required = {"BSSID", "SEQ", "TSF", "LEN"}
    if not required.issubset(fields):
        return None

    try:
        return {
            "bssid": normalize_bssid(fields["BSSID"]),
            "seq": int(fields["SEQ"]),
            "tsf": int(fields["TSF"]),
            "frame_len": int(fields["LEN"]),
        }
    except ValueError:
        return None


def sequence_delta(current, previous):
    if current < previous and previous > 4000:
        return (current + SEQ_MODULO) - previous
    return current - previous


def severity(score):
    if score >= 80:
        return "HIGH"
    if score >= 45:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "OK"


def rolling_score(state):
    if not state["recent_scores"]:
        return 0
    return min(sum(state["recent_scores"]), 100)


def open_csv(path):
    handle = open(path, "a", newline="", encoding="utf-8")
    writer = csv.DictWriter(
        handle,
        fieldnames=[
            "wall_time",
            "bssid",
            "seq",
            "delta_seq",
            "tsf",
            "delta_tsf",
            "frame_len",
            "previous_len",
            "baseline_len",
            "events",
            "score",
            "severity",
            "rolling_score",
            "packets",
            "alerts",
        ],
    )
    if handle.tell() == 0:
        writer.writeheader()
    return handle, writer


def score_events(delta_seq, delta_tsf, frame_len, previous_len, args):
    events = []
    score = 0

    if frame_len != previous_len:
        events.append("IE_LEN_CHANGE")
        score += 20

    if delta_tsf > args.tsf_jump_us:
        events.append("TSF_JUMP")
        score += 30

    if delta_seq <= 0 and delta_tsf > 0:
        events.append("SEQ_REPLAY_OR_REVERSAL")
        score += 45
    elif delta_seq > args.seq_jump:
        events.append("SEQ_LARGE_JUMP")
        score += 25

    return min(score, 100), events


def print_grouped_event(bssid, event_text, score, pending):
    repeat_text = ""
    if pending["count"] > 1:
        repeat_text = " repeats={}".format(pending["count"])

    print(
        "[{sev:6}] {bssid} score={score:3d} event={event}{repeat} "
        "dseq={dseq} dtsf={dtsf} len={prev_len}->{frame_len}".format(
            sev=severity(score),
            bssid=bssid,
            score=score,
            event=event_text,
            repeat=repeat_text,
            dseq=pending["delta_seq"],
            dtsf=pending["delta_tsf"],
            prev_len=pending["previous_len"],
            frame_len=pending["frame_len"],
        ),
        flush=True,
    )
    pending["count"] = 0


def maybe_print_event(bssid, state, event_text, score, sample_info, args, now):
    if score < args.min_print_score:
        return

    pending = state["pending_events"][event_text]
    pending["count"] += 1
    pending.update(sample_info)

    last_print = state["last_print_by_event"].get(event_text, 0)
    if last_print == 0 or now - last_print >= args.alert_cooldown:
        print_grouped_event(bssid, event_text, score, pending)
        state["last_print_by_event"][event_text] = now


def format_top_events(counter, limit=3):
    if not counter:
        return "none"
    return ",".join("{}:{}".format(name, count) for name, count in counter.most_common(limit))


def print_summary(ap_data, target_bssids, args):
    if target_bssids:
        states = [(bssid, ap_data[bssid]) for bssid in sorted(target_bssids) if bssid in ap_data]
    else:
        states = sorted(
            ap_data.items(),
            key=lambda item: (rolling_score(item[1]), item[1]["alerts"], item[1]["packets"]),
            reverse=True,
        )[: args.summary_limit]

    if not states:
        print("[summary] no target packets observed yet", flush=True)
        return

    print("[summary]", flush=True)
    for bssid, state in states:
        score = rolling_score(state)
        print(
            "  {bssid} packets={packets} alerts={alerts} rolling_score={score} "
            "severity={severity} top_events={top_events}".format(
                bssid=bssid,
                packets=state["packets"],
                alerts=state["alerts"],
                score=score,
                severity=severity(score),
                top_events=format_top_events(state["event_counts"]),
            ),
            flush=True,
        )


def should_process_bssid(bssid, target_bssids, args):
    if bssid == ZERO_BSSID and not args.include_zero_bssid:
        return False
    if target_bssids and bssid not in target_bssids:
        return False
    return True


def write_csv_row(writer, now, bssid, seq, tsf, delta_seq, delta_tsf, frame_len, state, events, score):
    writer.writerow(
        {
            "wall_time": "{:.6f}".format(now),
            "bssid": bssid,
            "seq": seq,
            "delta_seq": delta_seq,
            "tsf": tsf,
            "delta_tsf": delta_tsf,
            "frame_len": frame_len,
            "previous_len": state["last_len"],
            "baseline_len": state["baseline_len"],
            "events": "+".join(events),
            "score": score,
            "severity": severity(score),
            "rolling_score": rolling_score(state),
            "packets": state["packets"],
            "alerts": state["alerts"],
        }
    )


def detect(args):
    target_arg = args.target_bssid or os.environ.get("TARGET_BSSID", "")
    target_bssids = parse_target_bssids(target_arg)
    ap_data = {}
    csv_handle = None
    csv_writer = None

    if args.csv:
        csv_handle, csv_writer = open_csv(args.csv)

    print("[*] Live Detector starting", flush=True)
    print("[*] Netlink protocol: 31, multicast group: 1", flush=True)
    if target_bssids:
        print("[*] Target BSSID filter: {}".format(",".join(sorted(target_bssids))), flush=True)
    else:
        print("[*] No target filter; monitoring all observed APs", flush=True)
    if args.csv:
        print("[*] CSV evidence log: {}".format(args.csv), flush=True)
    print(
        "[*] Alert cooldown: {}s, summary interval: {}s".format(
            args.alert_cooldown, args.summary_interval
        ),
        flush=True,
    )

    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_WIDS)
        sock.bind((os.getpid(), MULTICAST_GROUP))
    except Exception as exc:
        print("[-] FATAL: failed to bind Netlink socket: {}".format(exc), flush=True)
        print("[-] Run as root after loading the custom ath9k module.", flush=True)
        sys.exit(1)

    last_summary = time.time()

    try:
        while True:
            sample = parse_payload(sock.recv(65535))
            if not sample:
                continue

            bssid = sample["bssid"]
            if not should_process_bssid(bssid, target_bssids, args):
                continue

            seq = sample["seq"]
            tsf = sample["tsf"]
            frame_len = sample["frame_len"]
            now = time.time()

            if bssid not in ap_data:
                ap_data[bssid] = {
                    "last_seq": seq,
                    "last_tsf": tsf,
                    "last_len": frame_len,
                    "baseline_len": frame_len,
                    "packets": 1,
                    "alerts": 0,
                    "recent_scores": deque(maxlen=args.score_window),
                    "event_counts": Counter(),
                    "pending_events": defaultdict(lambda: {"count": 0}),
                    "last_print_by_event": {},
                }
                print("[new] {} baseline_len={}".format(bssid, frame_len), flush=True)
                continue

            state = ap_data[bssid]
            delta_seq = sequence_delta(seq, state["last_seq"])
            delta_tsf = abs(tsf - state["last_tsf"])
            previous_len = state["last_len"]
            score, events = score_events(delta_seq, delta_tsf, frame_len, previous_len, args)

            state["packets"] += 1
            if events:
                event_text = "+".join(events)
                state["alerts"] += 1
                state["event_counts"][event_text] += 1
                state["recent_scores"].append(score)
                maybe_print_event(
                    bssid,
                    state,
                    event_text,
                    score,
                    {
                        "delta_seq": delta_seq,
                        "delta_tsf": delta_tsf,
                        "previous_len": previous_len,
                        "frame_len": frame_len,
                    },
                    args,
                    now,
                )
            else:
                state["recent_scores"].append(0)

            if csv_writer and (args.csv_mode == "all" or events):
                write_csv_row(
                    csv_writer,
                    now,
                    bssid,
                    seq,
                    tsf,
                    delta_seq,
                    delta_tsf,
                    frame_len,
                    state,
                    events,
                    score,
                )
                csv_handle.flush()

            state["last_seq"] = seq
            state["last_tsf"] = tsf
            state["last_len"] = frame_len

            if args.summary_interval > 0 and now - last_summary >= args.summary_interval:
                print_summary(ap_data, target_bssids, args)
                last_summary = now

    except KeyboardInterrupt:
        print("\n[*] Detector stopped", flush=True)
    finally:
        if csv_handle:
            csv_handle.close()


def build_parser():
    parser = argparse.ArgumentParser(
        description="Live Evil Twin detector using ath9k Netlink telemetry."
    )
    parser.add_argument(
        "--target-bssid",
        help="Only process this BSSID. Comma-separated values are accepted.",
    )
    parser.add_argument(
        "--csv",
        default="detector.csv",
        help="CSV evidence log path. Use an empty string to disable.",
    )
    parser.add_argument(
        "--csv-mode",
        choices=["alerts", "all"],
        default="alerts",
        help="Write only alert rows or every observed packet to CSV.",
    )
    parser.add_argument(
        "--summary-interval",
        type=float,
        default=10.0,
        help="Seconds between rolling summaries. Use 0 to disable.",
    )
    parser.add_argument(
        "--summary-limit",
        type=int,
        default=8,
        help="Maximum APs shown in summaries when no target filter is set.",
    )
    parser.add_argument(
        "--alert-cooldown",
        type=float,
        default=3.0,
        help="Seconds to group repeated alerts for the same BSSID and event.",
    )
    parser.add_argument(
        "--seq-jump",
        type=int,
        default=50,
        help="Delta sequence threshold for a large sequence jump.",
    )
    parser.add_argument(
        "--tsf-jump-us",
        type=int,
        default=1000000,
        help="Delta TSF threshold in microseconds.",
    )
    parser.add_argument(
        "--score-window",
        type=int,
        default=20,
        help="Number of recent packets used for rolling score summaries.",
    )
    parser.add_argument(
        "--min-print-score",
        type=int,
        default=45,
        help="Minimum per-packet score required for live alert printing.",
    )
    parser.add_argument(
        "--include-zero-bssid",
        action="store_true",
        help="Do not suppress 00:00:00:00:00:00 telemetry records.",
    )
    return parser


def main():
    args = build_parser().parse_args()
    if args.csv == "":
        args.csv = None
    detect(args)


if __name__ == "__main__":
    main()
