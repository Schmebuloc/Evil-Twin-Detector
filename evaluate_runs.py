#!/usr/bin/env python3
"""Create a compact evaluation table from multiple detector CSV runs.

Examples:

    python3 evaluate_runs.py ~/attack_node072_good_node088_detector.csv \
        ~/control_good_only_node072_detector.csv

    python3 evaluate_runs.py attack=attack.csv control=control.csv --markdown results.md
"""

import argparse
import csv
import os
from collections import Counter, defaultdict


CRITICAL_EVENTS = {
    "SEQ_REPLAY_OR_REVERSAL",
    "SEQ_LARGE_JUMP",
    "TSF_JUMP",
    "IE_HASH_CHANGE",
    "CLOCK_SKEW_SHIFT",
    "CLOCK_FIT_RESIDUAL",
    "NEW_BEACON_STREAM",
    "LIKELY_ROGUE_STREAM",
    "ZERO_DAY_ROGUE_CANDIDATE",
    "ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY",
    "ACTIVE_RESPONSE_TA_DIVERSITY",
    "ACTIVE_RESPONSE_MATCH_STREAM",
}


def parse_float(value):
    try:
        if value in (None, ""):
            return None
        return float(value)
    except ValueError:
        return None


def parse_int(value):
    try:
        if value in (None, ""):
            return None
        return int(float(value))
    except ValueError:
        return None


def split_events(value):
    if not value:
        return []
    return [item for item in value.split("+") if item]


def split_reasons(value):
    if not value:
        return []
    return [item for item in value.split("|") if item]


def fmt_number(value, digits=2):
    if value is None:
        return "n/a"
    return ("{:.%df}" % digits).format(value)


def fmt_percent(numerator, denominator):
    if not denominator:
        return "0.0%"
    return "{:.1f}%".format(100.0 * numerator / denominator)


def fmt_counter(counter, limit=3):
    if not counter:
        return "none"
    return ", ".join("{}:{}".format(name, count) for name, count in counter.most_common(limit))


def mean(values):
    values = [value for value in values if value is not None]
    return sum(values) / len(values) if values else None


def load_metadata(path):
    if not path or not os.path.exists(path):
        return {}
    metadata = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or "=" not in line:
                continue
            key, value = line.split("=", 1)
            metadata[key.strip().lstrip("\ufeff")] = value.strip()
    metadata["_path"] = path
    return metadata


def infer_meta_path(csv_path):
    directory = os.path.dirname(os.path.abspath(csv_path))
    stem, _ext = os.path.splitext(os.path.basename(csv_path))
    candidates = [
        os.path.join(directory, "experiment_meta.txt"),
        os.path.join(directory, stem + "_meta.txt"),
        os.path.join(directory, stem.replace("_detector", "") + "_meta.txt"),
        os.path.join(directory, stem.replace("_detector", "_detector_meta") + ".txt"),
    ]
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return None


def parse_run_arg(value):
    if "=" in value:
        label, path = value.split("=", 1)
        return label.strip(), path.strip()
    path = value.strip()
    label = os.path.splitext(os.path.basename(path))[0]
    return label, path


def new_bucket():
    return {
        "rows": 0,
        "alerts": 0,
        "max_score": 0,
        "max_rolling": 0,
        "score_sum": 0,
        "first_time": None,
        "first_alert_time": None,
        "first_verdict_time": None,
        "events": Counter(),
        "stream_roles": Counter(),
        "stream_ids": Counter(),
        "stream_rows": Counter(),
        "stream_top_rows": Counter(),
        "stream_max_scores": defaultdict(float),
        "stream_reasons": defaultdict(Counter),
        "stream_clock_rms_us": defaultdict(list),
        "stream_clock_skew_ppm": defaultdict(list),
        "frame_types": Counter(),
    }


def add_row(bucket, row, verdict_score):
    wall_time = parse_float(row.get("wall_time"))
    events = split_events(row.get("events"))
    score = parse_int(row.get("score")) or 0
    rolling = parse_int(row.get("rolling_score")) or 0
    alert = bool(events) or score > 0

    bucket["rows"] += 1
    bucket["alerts"] += 1 if alert else 0
    bucket["frame_types"][row.get("frame_type") or "beacon"] += 1
    bucket["score_sum"] += score
    bucket["max_score"] = max(bucket["max_score"], score)
    bucket["max_rolling"] = max(bucket["max_rolling"], rolling)
    bucket["events"].update(events)
    stream_role = row.get("stream_role") or ""
    stream_id = row.get("stream_id") or ""
    if stream_role:
        bucket["stream_roles"][stream_role] += 1
    if stream_id:
        bucket["stream_ids"]["{}:{}".format(stream_id, stream_role or "unknown")] += 1
        bucket["stream_rows"][stream_id] += 1
        rogue_score = parse_float(row.get("stream_rogue_score")) or 0.0
        bucket["stream_max_scores"][stream_id] = max(
            bucket["stream_max_scores"][stream_id], rogue_score
        )
        if (row.get("stream_rogue_rank") or "") == "1":
            bucket["stream_top_rows"][stream_id] += 1
        for reason in split_reasons(row.get("stream_rogue_reasons")):
            bucket["stream_reasons"][stream_id][reason] += 1
        bucket["stream_clock_rms_us"][stream_id].append(
            parse_float(row.get("stream_clock_rms_us"))
        )
        bucket["stream_clock_skew_ppm"][stream_id].append(
            parse_float(row.get("stream_clock_skew_ppm"))
        )

    if wall_time is not None and bucket["first_time"] is None:
        bucket["first_time"] = wall_time
    if alert and bucket["first_alert_time"] is None:
        bucket["first_alert_time"] = wall_time
    if rolling >= verdict_score and bucket["first_verdict_time"] is None:
        bucket["first_verdict_time"] = wall_time


def load_run(label, csv_path, meta_path, args):
    metadata = load_metadata(meta_path or infer_meta_path(csv_path))
    target = args.target_bssid or metadata.get("good_bssid")
    if target:
        target = target.lower()

    buckets = defaultdict(new_bucket)
    bssid_counts = Counter()
    with open(csv_path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            bssid = (row.get("bssid") or "").lower()
            if target and bssid != target:
                continue
            bssid_counts[bssid] += 1
            phase = row.get("phase") or "UNKNOWN"
            add_row(buckets[phase], row, args.verdict_score)

    baseline = buckets.get("BASELINE", new_bucket())
    monitor = buckets.get("MONITOR", new_bucket())
    run_evil = metadata.get("run_evil", "unknown")
    run_type = "control" if run_evil == "0" else "attack"
    monitor_events = monitor["events"]
    baseline_events = baseline["events"]
    monitor_critical = sum(count for event, count in monitor_events.items() if event in CRITICAL_EVENTS)
    baseline_critical = sum(count for event, count in baseline_events.items() if event in CRITICAL_EVENTS)
    zero_day_control_evidence = bool(
        monitor_events.get("ZERO_DAY_ROGUE_CANDIDATE")
        or monitor_events.get("SEQ_REPLAY_OR_REVERSAL")
        or monitor_events.get("SEQ_LARGE_JUMP")
        or monitor_events.get("ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY")
        or monitor_events.get("ACTIVE_RESPONSE_TA_DIVERSITY")
    )
    zero_day = metadata.get("zero_day") == "1"
    active_challenge = metadata.get("active_challenge") == "1"
    candidate_ids = {
        key.split(":", 1)[0]
        for key in monitor["stream_ids"]
        if ":candidate_stream" in key or ":new_stream" in key
    }
    baseline_rate = 100.0 * baseline["alerts"] / baseline["rows"] if baseline["rows"] else 0.0
    monitor_rate = 100.0 * monitor["alerts"] / monitor["rows"] if monitor["rows"] else 0.0
    top_candidate = "n/a"
    if monitor["stream_rows"]:
        ranked_streams = sorted(
            monitor["stream_rows"],
            key=lambda stream_id: (
                monitor["stream_max_scores"].get(stream_id, 0.0),
                monitor["stream_top_rows"].get(stream_id, 0),
                monitor["stream_rows"].get(stream_id, 0),
            ),
            reverse=True,
        )
        stream_id = ranked_streams[0]
        reasons = fmt_counter(monitor["stream_reasons"].get(stream_id, Counter()), 2)
        top_candidate = "s{} score={} clock_rms={}us clock_skew={}ppm reasons={}".format(
            stream_id,
            fmt_number(monitor["stream_max_scores"].get(stream_id, 0.0), 1),
            fmt_number(mean(monitor["stream_clock_rms_us"].get(stream_id, [])), 3),
            fmt_number(mean(monitor["stream_clock_skew_ppm"].get(stream_id, [])), 3),
            reasons,
        )

    monitor_start = monitor["first_time"]
    first_alert_delay = None
    first_verdict_delay = None
    if monitor_start is not None and monitor["first_alert_time"] is not None:
        first_alert_delay = monitor["first_alert_time"] - monitor_start
    if monitor_start is not None and monitor["first_verdict_time"] is not None:
        first_verdict_delay = monitor["first_verdict_time"] - monitor_start

    if run_type == "control":
        if zero_day:
            if (
                monitor_rate <= args.control_alert_rate
                and not zero_day_control_evidence
                and len(candidate_ids) <= 1
            ):
                verdict = "PASS_ZERO_DAY_CONTROL"
            else:
                verdict = "CHECK_ZERO_DAY_CONTROL"
        elif baseline["alerts"] == 0 and monitor_rate <= args.control_alert_rate and monitor_critical == 0:
            verdict = "PASS_CONTROL"
        else:
            verdict = "CHECK_CONTROL"
    else:
        if zero_day:
            attack_detected = (
                len(candidate_ids) >= 2
                and monitor_critical > 0
                and monitor["max_rolling"] >= args.verdict_score
                and monitor_rate >= args.min_attack_alert_rate
            )
            if attack_detected:
                verdict = "PASS_ZERO_DAY_DETECTION"
            elif len(candidate_ids) >= 2:
                verdict = "WEAK_ZERO_DAY"
            else:
                verdict = "NO_STREAM_SPLIT"
        else:
            baseline_clean = baseline["rows"] > 0 and baseline_critical == 0 and baseline_rate <= args.max_baseline_alert_rate
            attack_detected = (
                monitor_critical > 0
                and monitor["max_rolling"] >= args.verdict_score
                and monitor_rate >= args.min_attack_alert_rate
            )
            if baseline_clean and attack_detected:
                verdict = "PASS_ATTACK"
            elif baseline["rows"] == 0:
                verdict = "NO_BASELINE"
            elif not baseline_clean:
                verdict = "BASELINE_NOISY"
            else:
                verdict = "WEAK_ATTACK"

    if target:
        target_bssid = target
    elif bssid_counts:
        target_bssid = bssid_counts.most_common(1)[0][0]
    else:
        target_bssid = "unknown"

    return {
        "label": label,
        "csv": csv_path,
        "meta": metadata.get("_path", ""),
        "type": ("active_" if active_challenge else "") + ("zero_day_" + run_type if zero_day else run_type),
        "good_node": metadata.get("good_node", "unknown"),
        "evil_node": metadata.get("evil_node", "unknown"),
        "detector_node": metadata.get("detector_node", "unknown"),
        "target_bssid": target_bssid,
        "baseline_rows": baseline["rows"],
        "baseline_alerts": baseline["alerts"],
        "baseline_rate": baseline_rate,
        "baseline_critical": baseline_critical,
        "monitor_rows": monitor["rows"],
        "monitor_alerts": monitor["alerts"],
        "monitor_rate": monitor_rate,
        "monitor_critical": monitor_critical,
        "candidate_streams": len(candidate_ids),
        "top_candidate": top_candidate,
        "max_rolling": monitor["max_rolling"],
        "first_alert_delay": first_alert_delay,
        "first_verdict_delay": first_verdict_delay,
        "top_events": fmt_counter(monitor_events),
        "verdict": verdict,
    }


def markdown_table(results):
    headers = [
        "Run",
        "Type",
        "Good",
        "Detector",
        "Baseline alerts",
        "Monitor alerts",
        "Candidate streams",
        "Top candidate",
        "Max rolling",
        "Detect delay",
        "Top monitor events",
        "Verdict",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in results:
        values = [
            row["label"],
            row["type"],
            row["good_node"],
            row["detector_node"],
            "{} / {} ({})".format(
                row["baseline_alerts"], row["baseline_rows"], fmt_percent(row["baseline_alerts"], row["baseline_rows"])
            ),
            "{} / {} ({})".format(
                row["monitor_alerts"], row["monitor_rows"], fmt_percent(row["monitor_alerts"], row["monitor_rows"])
            ),
            str(row["candidate_streams"]),
            row["top_candidate"],
            str(row["max_rolling"]),
            fmt_number(row["first_verdict_delay"], 3),
            row["top_events"],
            row["verdict"],
        ]
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines)


def print_results(results):
    print("Experiment evaluation summary")
    print(markdown_table(results))
    print("")
    for row in results:
        print(
            "{label}: {verdict} baseline_critical={baseline_critical} "
            "monitor_critical={monitor_critical} first_alert_s={first_alert} "
            "first_verdict_s={first_verdict}".format(
                label=row["label"],
                verdict=row["verdict"],
                baseline_critical=row["baseline_critical"],
                monitor_critical=row["monitor_critical"],
                first_alert=fmt_number(row["first_alert_delay"], 3),
                first_verdict=fmt_number(row["first_verdict_delay"], 3),
            )
        )


def build_parser():
    parser = argparse.ArgumentParser(description="Summarize multiple detector CSV runs.")
    parser.add_argument(
        "runs",
        nargs="+",
        help="CSV path or label=CSV path. Metadata is inferred from experiment_meta.txt or *_meta.txt.",
    )
    parser.add_argument("--target-bssid", help="Override target BSSID for all runs.")
    parser.add_argument(
        "--meta",
        action="append",
        default=[],
        help="Map a CSV to metadata as CSV=META. Can be used more than once.",
    )
    parser.add_argument(
        "--markdown",
        help="Write the Markdown table to this path.",
    )
    parser.add_argument(
        "--verdict-score",
        type=int,
        default=75,
        help="Rolling score threshold used as the attack detection threshold.",
    )
    parser.add_argument(
        "--max-baseline-alert-rate",
        type=float,
        default=1.5,
        help="Maximum acceptable baseline alert rate for an attack run.",
    )
    parser.add_argument(
        "--min-attack-alert-rate",
        type=float,
        default=10.0,
        help="Minimum monitor alert rate expected for a strong attack run.",
    )
    parser.add_argument(
        "--control-alert-rate",
        type=float,
        default=1.0,
        help="Maximum acceptable monitor alert rate for a control run.",
    )
    return parser


def main():
    args = build_parser().parse_args()
    meta_map = {}
    for item in args.meta:
        if "=" not in item:
            raise SystemExit("--meta must use CSV=META")
        csv_path, meta_path = item.split("=", 1)
        meta_map[os.path.abspath(csv_path)] = meta_path

    results = []
    for run_arg in args.runs:
        label, csv_path = parse_run_arg(run_arg)
        meta_path = meta_map.get(os.path.abspath(csv_path))
        results.append(load_run(label, csv_path, meta_path, args))

    print_results(results)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as handle:
            handle.write(markdown_table(results))
            handle.write("\n")
        print("\nWrote {}".format(args.markdown))


if __name__ == "__main__":
    main()
