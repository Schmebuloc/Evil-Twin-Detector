#!/usr/bin/env python3
"""Generate offline detector CSV simulations and evaluate them.

This does not replace live RF/NITlab evidence. It creates deterministic CSVs
with the same schema as Live_Detector.py so analyzer/evaluator behavior can be
tested while the wireless nodes are unavailable.
"""

import argparse
import csv
import os
from types import SimpleNamespace

import evaluate_runs


FIELDNAMES = [
    "wall_time",
    "phase",
    "bssid",
    "seq",
    "tsf",
    "delta_seq",
    "delta_tsf",
    "frame_len",
    "rssi",
    "noise",
    "frame_type",
    "rx_ns",
    "delta_rx_us",
    "tsf_rx_jitter_us",
    "jitter_stdev_us",
    "ta",
    "ie_hash",
    "capability",
    "beacon_interval",
    "ie_count",
    "vendor_ie_count",
    "rsn",
    "ht_cap",
    "ht_info",
    "clock_rms_us",
    "clock_slope",
    "clock_skew_ppm",
    "baseline_clock_skew_ppm",
    "stream_id",
    "stream_role",
    "stream_packets",
    "stream_baseline_packets",
    "stream_rssi_avg",
    "stream_match_cost",
    "stream_fingerprint",
    "stream_sequence_conflicts",
    "stream_clock_rms_us",
    "stream_clock_skew_ppm",
    "stream_rogue_rank",
    "stream_rogue_score",
    "stream_rogue_reasons",
    "challenge_response_count",
    "challenge_distinct_fingerprints",
    "challenge_distinct_ta",
    "challenge_top_stream",
    "challenge_top_stream_count",
    "challenge_top_stream_share",
    "challenge_rssi_stdev",
    "events",
    "score",
    "severity",
    "rolling_score",
    "packets",
    "alerts",
    "baseline_alerts",
    "monitor_alerts",
]


GOOD_BSSID = "7c:c3:a1:a8:1b:71"


def severity(score):
    if score >= 75:
        return "HIGH"
    if score >= 45:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "OK"


def base_row(wall_time, seq, stream_id, frame_type="beacon"):
    return {
        "wall_time": "{:.3f}".format(wall_time),
        "phase": "MONITOR",
        "bssid": GOOD_BSSID,
        "seq": str(seq),
        "tsf": str(int(wall_time * 1000000)),
        "delta_seq": "1",
        "delta_tsf": "102400",
        "frame_len": "196",
        "rssi": "39",
        "noise": "-95",
        "frame_type": frame_type,
        "rx_ns": str(int(wall_time * 1000000000)),
        "delta_rx_us": "102400.000",
        "tsf_rx_jitter_us": "5.000",
        "jitter_stdev_us": "2.000",
        "ta": "7c:c3:a1:a8:1b:71" if stream_id == "0" else "7c:c3:a1:a8:1b:70",
        "ie_hash": "goodhash" if stream_id == "0" else "evilhash",
        "capability": "0431",
        "beacon_interval": "100",
        "ie_count": "11",
        "vendor_ie_count": "2",
        "rsn": "1",
        "ht_cap": "1",
        "ht_info": "1",
        "clock_rms_us": "8.500" if stream_id == "0" else "14.000",
        "clock_slope": "1.000004000",
        "clock_skew_ppm": "-4.000" if stream_id == "0" else "-4.300",
        "baseline_clock_skew_ppm": "",
        "stream_id": stream_id,
        "stream_role": "candidate_stream",
        "stream_packets": "1",
        "stream_baseline_packets": "0",
        "stream_rssi_avg": "39.000",
        "stream_match_cost": "0.000",
        "stream_fingerprint": "goodhash" if stream_id == "0" else "evilhash",
        "stream_sequence_conflicts": "0",
        "stream_clock_rms_us": "8.500" if stream_id == "0" else "14.000",
        "stream_clock_skew_ppm": "-4.000" if stream_id == "0" else "-4.300",
        "stream_rogue_rank": "2" if stream_id == "0" else "1",
        "stream_rogue_score": "20.0" if stream_id == "0" else "60.0",
        "stream_rogue_reasons": "fingerprint_changes" if stream_id == "0" else "sequence_conflicts|fingerprint_changes",
        "challenge_response_count": "0",
        "challenge_distinct_fingerprints": "0",
        "challenge_distinct_ta": "0",
        "challenge_top_stream": "",
        "challenge_top_stream_count": "0",
        "challenge_top_stream_share": "",
        "challenge_rssi_stdev": "",
        "events": "",
        "score": "0",
        "severity": "OK",
        "rolling_score": "0",
        "packets": "1",
        "alerts": "0",
        "baseline_alerts": "0",
        "monitor_alerts": "0",
    }


def write_rows(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def write_meta(path, run_evil, label):
    values = {
        "experiment_label": label,
        "simulation": "1",
        "started_at_utc": "2026-06-16T00:00:00Z",
        "good_node": "sim_good",
        "evil_node": "sim_evil",
        "detector_node": "sim_detector",
        "traffic_node": "sim_client",
        "run_evil": str(run_evil),
        "zero_day": "1",
        "active_challenge": "1",
        "capture_seconds": "180",
        "challenge_ssid": "Iliadis",
        "good_bssid": GOOD_BSSID,
        "baseline_seconds": "0",
        "detector_csv": "detector.csv",
        "detector_csv_mode": "all",
    }
    with open(path, "w", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write("{}={}\n".format(key, value))


def append_probe_responses(rows, start_time, top_stream, support_events):
    total = 20
    for index in range(total):
        row = base_row(start_time + (index * 0.25), 3000 + index, "", "probe_resp")
        row["ta"] = "7c:c3:a1:a8:1b:70" if top_stream == "1" else "7c:c3:a1:a8:1b:71"
        row["ie_hash"] = "evilhash" if top_stream == "1" else "goodhash"
        row["stream_id"] = ""
        row["stream_role"] = ""
        row["stream_rogue_rank"] = ""
        row["stream_rogue_score"] = ""
        row["stream_rogue_reasons"] = ""
        row["challenge_response_count"] = str(index + 1)
        row["challenge_distinct_fingerprints"] = "1"
        row["challenge_distinct_ta"] = "1"
        row["challenge_top_stream"] = top_stream
        row["challenge_top_stream_count"] = str(index + 1)
        row["challenge_top_stream_share"] = "1.000"
        row["challenge_rssi_stdev"] = "1.250"
        if support_events and index >= 10:
            row["events"] = "ACTIVE_RESPONSE_MATCH_STREAM"
            row["score"] = "20"
            row["severity"] = "LOW"
            row["rolling_score"] = "88"
        rows.append(row)


def make_attack(path, meta_path, label, active_support):
    rows = []
    monitor_alerts = 0
    for index in range(1200):
        stream_id = "1" if index % 2 else "0"
        row = base_row(index * 0.1, index % 4096, stream_id)
        row["stream_packets"] = str(index // 2 + 1)
        row["packets"] = str(index + 1)
        if stream_id == "1":
            monitor_alerts += 1
            row["delta_seq"] = "-4"
            row["events"] = "SEQ_REPLAY_OR_REVERSAL+ZERO_DAY_ROGUE_CANDIDATE"
            row["score"] = "75"
            row["severity"] = "HIGH"
            row["rolling_score"] = "74"
            row["stream_sequence_conflicts"] = str(monitor_alerts)
            row["alerts"] = str(monitor_alerts)
            row["monitor_alerts"] = str(monitor_alerts)
        else:
            row["stream_rogue_reasons"] = "fingerprint_changes"
            row["alerts"] = str(monitor_alerts)
            row["monitor_alerts"] = str(monitor_alerts)
        rows.append(row)

    append_probe_responses(
        rows,
        start_time=125.0,
        top_stream="1" if active_support else "0",
        support_events=active_support,
    )
    write_rows(path, rows)
    write_meta(meta_path, 1, label)


def make_control(path, meta_path, label):
    rows = []
    monitor_alerts = 0
    for index in range(900):
        row = base_row(index * 0.1, index % 4096, "0")
        row["stream_rogue_rank"] = "1"
        row["stream_rogue_score"] = "0.0"
        row["stream_rogue_reasons"] = ""
        row["packets"] = str(index + 1)
        if index in {200, 420, 640, 820}:
            monitor_alerts += 1
            row["events"] = "RSSI_SWING"
            row["score"] = "10"
            row["severity"] = "LOW"
            row["rolling_score"] = "3"
        row["alerts"] = str(monitor_alerts)
        row["monitor_alerts"] = str(monitor_alerts)
        rows.append(row)

    append_probe_responses(rows, start_time=95.0, top_stream="0", support_events=False)
    write_rows(path, rows)
    write_meta(meta_path, 0, label)


def evaluate(generated, markdown_path):
    args = SimpleNamespace(
        target_bssid=None,
        verdict_score=75,
        max_baseline_alert_rate=1.5,
        min_attack_alert_rate=10.0,
        control_alert_rate=1.0,
    )
    results = [
        evaluate_runs.load_run(label, csv_path, meta_path, args)
        for label, csv_path, meta_path in generated
    ]
    evaluate_runs.print_results(results)
    with open(markdown_path, "w", encoding="utf-8") as handle:
        handle.write(evaluate_runs.markdown_report(results))
        handle.write("\n")
    print("\nWrote {}".format(markdown_path))


def main():
    parser = argparse.ArgumentParser(description="Generate and evaluate offline detector simulations.")
    parser.add_argument(
        "--out",
        default="simulation_runs",
        help="Output directory for simulated CSV/meta files.",
    )
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    generated = []

    scenarios = [
        ("sim_attack_passive", lambda csv_path, meta_path: make_attack(csv_path, meta_path, "offline_sim_attack_passive", False)),
        ("sim_attack_active_support", lambda csv_path, meta_path: make_attack(csv_path, meta_path, "offline_sim_attack_active_support", True)),
        ("sim_control_clean", lambda csv_path, meta_path: make_control(csv_path, meta_path, "offline_sim_control_clean")),
    ]

    for label, builder in scenarios:
        csv_path = os.path.join(args.out, label + ".csv")
        meta_path = os.path.join(args.out, label + "_meta.txt")
        builder(csv_path, meta_path)
        generated.append((label, csv_path, meta_path))

    evaluate(generated, os.path.join(args.out, "simulation_results.md"))


if __name__ == "__main__":
    main()
