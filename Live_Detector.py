#!/usr/bin/env python3
import argparse
import csv
import os
import socket
import struct
import sys
import time
from collections import deque

NETLINK_WIDS = 31
MULTICAST_GROUP = 1
SEQ_MODULO = 4096
ZERO_BSSID = "00:00:00:00:00:00"


def normalize_bssid(value):
    return value.strip().lower()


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
            "baseline_len",
            "events",
            "score",
            "severity",
        ],
    )
    if handle.tell() == 0:
        writer.writeheader()
    return handle, writer


def score_events(delta_seq, delta_tsf, frame_len, baseline_len, args):
    events = []
    score = 0

    if frame_len != baseline_len:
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


def print_event(bssid, delta_seq, delta_tsf, frame_len, baseline_len, events, score):
    sev = severity(score)
    event_text = "+".join(events)
    print(
        f"[{sev:6}] {bssid} score={score:3d} event={event_text} "
        f"dseq={delta_seq} dtsf={delta_tsf} len={baseline_len}->{frame_len}",
        flush=True,
    )


def print_summary(ap_data, target_bssid):
    states = [
        (bssid, state)
        for bssid, state in ap_data.items()
        if target_bssid is None or bssid == target_bssid
    ]
    if not states:
        print("[summary] no target packets observed yet", flush=True)
        return

    print("[summary]", flush=True)
    for bssid, state in sorted(states):
        recent_score = sum(state["recent_scores"])
        recent_score = min(recent_score, 100)
        print(
            f"  {bssid} packets={state['packets']} "
            f"alerts={state['alerts']} rolling_score={recent_score} "
            f"severity={severity(recent_score)}",
            flush=True,
        )


def detect(args):
    target_bssid = normalize_bssid(args.target_bssid) if args.target_bssid else None
    ap_data = {}
    csv_handle = None
    csv_writer = None

    if args.csv:
        csv_handle, csv_writer = open_csv(args.csv)

    print("[*] Live Detector v2 starting")
    print("[*] Netlink protocol: 31, multicast group: 1")
    if target_bssid:
        print(f"[*] Target BSSID filter: {target_bssid}")
    else:
        print("[*] No target BSSID filter; monitoring all observed APs")
    if args.csv:
        print(f"[*] CSV evidence log: {args.csv}")

    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_WIDS)
        sock.bind((os.getpid(), MULTICAST_GROUP))
    except Exception as exc:
        print(f"[-] FATAL: failed to bind Netlink socket: {exc}")
        print("[-] Run as root on the detector node after loading the custom ath9k module.")
        sys.exit(1)

    last_summary = time.time()

    try:
        while True:
            sample = parse_payload(sock.recv(65535))
            if not sample:
                continue

            bssid = sample["bssid"]
            if bssid == ZERO_BSSID and not args.include_zero_bssid:
                continue
            if target_bssid and bssid != target_bssid:
                continue

            seq = sample["seq"]
            tsf = sample["tsf"]
            frame_len = sample["frame_len"]
            now = time.time()

            if bssid not in ap_data:
                ap_data[bssid] = {
                    "last_seq": seq,
                    "last_tsf": tsf,
                    "baseline_len": frame_len,
                    "packets": 1,
                    "alerts": 0,
                    "recent_scores": deque(maxlen=args.score_window),
                }
                print(f"[new] {bssid} baseline_len={frame_len}", flush=True)
                continue

            state = ap_data[bssid]
            delta_seq = sequence_delta(seq, state["last_seq"])
            delta_tsf = abs(tsf - state["last_tsf"])
            baseline_len = state["baseline_len"]
            score, events = score_events(delta_seq, delta_tsf, frame_len, baseline_len, args)

            state["packets"] += 1
            state["last_seq"] = seq
            state["last_tsf"] = tsf
            state["baseline_len"] = frame_len

            if events:
                state["alerts"] += 1
                state["recent_scores"].append(score)
                if score >= args.min_print_score:
                    print_event(
                        bssid,
                        delta_seq,
                        delta_tsf,
                        frame_len,
                        baseline_len,
                        events,
                        score,
                    )
            else:
                state["recent_scores"].append(0)

            if csv_writer:
                csv_writer.writerow(
                    {
                        "wall_time": f"{now:.6f}",
                        "bssid": bssid,
                        "seq": seq,
                        "delta_seq": delta_seq,
                        "tsf": tsf,
                        "delta_tsf": delta_tsf,
                        "frame_len": frame_len,
                        "baseline_len": baseline_len,
                        "events": "+".join(events),
                        "score": score,
                        "severity": severity(score),
                    }
                )
                csv_handle.flush()

            if args.summary_interval > 0 and now - last_summary >= args.summary_interval:
                print_summary(ap_data, target_bssid)
                last_summary = now

    except KeyboardInterrupt:
        print("\n[*] Detector stopped")
    finally:
        if csv_handle:
            csv_handle.close()


def build_parser():
    parser = argparse.ArgumentParser(
        description="Live Evil Twin detector using ath9k Netlink telemetry."
    )
    parser.add_argument(
        "--target-bssid",
        help="Only process this BSSID, for example 7c:c3:a1:a8:0b:60.",
    )
    parser.add_argument(
        "--csv",
        default="detector_v2.csv",
        help="CSV evidence log path. Use empty string to disable.",
    )
    parser.add_argument(
        "--summary-interval",
        type=float,
        default=5.0,
        help="Seconds between rolling summaries. Use 0 to disable.",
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
        default=20,
        help="Minimum per-packet score required for printing an alert.",
    )
    parser.add_argument(
        "--include-zero-bssid",
        action="store_true",
        help="Do not suppress 00:00:00:00:00:00 telemetry records.",
    )
    return parser


if __name__ == "__main__":
    parsed_args = build_parser().parse_args()
    if parsed_args.csv == "":
        parsed_args.csv = None
    detect(parsed_args)
