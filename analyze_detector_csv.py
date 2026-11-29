#!/usr/bin/env python3
"""Summarize Evil Twin detector CSV evidence.

This is intentionally dependency-free so it can run on the NITOS gateway:

    python3 analyze_detector_csv.py detector.csv --target-bssid 7c:c3:a1:a8:0b:bc
"""

import argparse
import csv
import math
import os
from collections import Counter, defaultdict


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


def mean(values):
    values = [value for value in values if value is not None]
    return sum(values) / len(values) if values else None


def value_range(values):
    values = [value for value in values if value is not None]
    if not values:
        return None, None
    return min(values), max(values)


def fmt_number(value, digits=2):
    if value is None:
        return "n/a"
    if isinstance(value, float) and math.isfinite(value):
        return ("{:.%df}" % digits).format(value)
    return str(value)


def fmt_counter(counter, limit=5):
    if not counter:
        return "none"
    return ", ".join("{}:{}".format(name, count) for name, count in counter.most_common(limit))


def load_metadata(csv_path, meta_path):
    if meta_path:
        candidates = [meta_path]
    else:
        csv_dir = os.path.dirname(os.path.abspath(csv_path))
        candidates = [os.path.join(csv_dir, "experiment_meta.txt")]

    for candidate in candidates:
        if not candidate or not os.path.exists(candidate):
            continue
        metadata = {}
        with open(candidate, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                metadata[key.strip().lstrip("\ufeff")] = value.strip()
        metadata["_path"] = candidate
        return metadata
    return {}


def is_control_run(metadata, args):
    if args.expect_control:
        return True
    return metadata.get("run_evil") == "0"


def is_zero_day_run(metadata, args):
    if args.expect_zero_day:
        return True
    return metadata.get("zero_day") == "1"


def has_critical_sequence_evidence(bucket):
    return bool(
        bucket["events"].get("SEQ_REPLAY_OR_REVERSAL")
        or bucket["events"].get("SEQ_LARGE_JUMP")
        or bucket["events"].get("TSF_JUMP")
        or bucket["events"].get("IE_HASH_CHANGE")
        or bucket["events"].get("NEW_BEACON_STREAM")
        or bucket["events"].get("LIKELY_ROGUE_STREAM")
        or bucket["events"].get("ZERO_DAY_ROGUE_CANDIDATE")
        or bucket["events"].get("ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY")
        or bucket["events"].get("ACTIVE_RESPONSE_TA_DIVERSITY")
        or bucket["events"].get("ACTIVE_RESPONSE_MATCH_STREAM")
    )


def new_bucket():
    return {
        "rows": 0,
        "alerts": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "score_sum": 0,
        "max_score": 0,
        "max_rolling": 0,
        "first_alert_time": None,
        "first_high_time": None,
        "first_verdict_score_time": None,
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
        "challenge_max_responses": 0,
        "challenge_max_fingerprints": 0,
        "challenge_max_ta": 0,
        "challenge_final_top_stream": "",
        "challenge_final_top_stream_count": 0,
        "challenge_final_top_stream_share": None,
        "challenge_top_stream_share": [],
        "challenge_rssi_stdev": [],
        "rssi": [],
        "clock_rms_us": [],
        "clock_skew_ppm": [],
    }


def bucket_alert_rate(bucket):
    if not bucket["rows"]:
        return 0.0
    return 100.0 * bucket["alerts"] / bucket["rows"]


def add_row(bucket, row, verdict_score):
    wall_time = parse_float(row.get("wall_time"))
    score = parse_int(row.get("score")) or 0
    rolling = parse_int(row.get("rolling_score")) or 0
    severity = (row.get("severity") or "OK").upper()
    events = split_events(row.get("events"))
    alert = bool(events) or score > 0

    bucket["rows"] += 1
    bucket["frame_types"][row.get("frame_type") or "beacon"] += 1
    bucket["challenge_max_responses"] = max(
        bucket["challenge_max_responses"],
        parse_int(row.get("challenge_response_count")) or 0,
    )
    bucket["challenge_max_fingerprints"] = max(
        bucket["challenge_max_fingerprints"],
        parse_int(row.get("challenge_distinct_fingerprints")) or 0,
    )
    bucket["challenge_max_ta"] = max(
        bucket["challenge_max_ta"],
        parse_int(row.get("challenge_distinct_ta")) or 0,
    )
    response_count = parse_int(row.get("challenge_response_count")) or 0
    top_stream = row.get("challenge_top_stream") or ""
    if response_count >= bucket["challenge_max_responses"]:
        bucket["challenge_final_top_stream"] = top_stream
        bucket["challenge_final_top_stream_count"] = (
            parse_int(row.get("challenge_top_stream_count")) or 0
        )
        bucket["challenge_final_top_stream_share"] = parse_float(
            row.get("challenge_top_stream_share")
        )
    bucket["challenge_top_stream_share"].append(
        parse_float(row.get("challenge_top_stream_share"))
    )
    bucket["challenge_rssi_stdev"].append(parse_float(row.get("challenge_rssi_stdev")))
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
    bucket["rssi"].append(parse_float(row.get("rssi")))
    bucket["clock_rms_us"].append(parse_float(row.get("clock_rms_us")))
    bucket["clock_skew_ppm"].append(parse_float(row.get("clock_skew_ppm")))

    if alert:
        bucket["alerts"] += 1
        if bucket["first_alert_time"] is None:
            bucket["first_alert_time"] = wall_time
    if severity == "HIGH":
        bucket["high"] += 1
        if bucket["first_high_time"] is None:
            bucket["first_high_time"] = wall_time
    elif severity == "MEDIUM":
        bucket["medium"] += 1
    elif severity == "LOW":
        bucket["low"] += 1

    if rolling >= verdict_score and bucket["first_verdict_score_time"] is None:
        bucket["first_verdict_score_time"] = wall_time


def load_rows(path, target_bssid):
    target = target_bssid.lower() if target_bssid else None
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        rows = []
        for row in reader:
            bssid = (row.get("bssid") or "").lower()
            if target and bssid != target:
                continue
            if row.get("frame_type") in ("probe_req", "deauth", "disassoc"):  # not AP beacons; used by probe_profile.py and suspect.py
                continue
            rows.append(row)
        return rows


def format_stream_candidates(bucket, limit=3):
    if not bucket["stream_rows"]:
        return "none"
    ranked = sorted(
        bucket["stream_rows"],
        key=lambda stream_id: (
            bucket["stream_max_scores"].get(stream_id, 0.0),
            bucket["stream_top_rows"].get(stream_id, 0),
            bucket["stream_rows"].get(stream_id, 0),
        ),
        reverse=True,
    )
    parts = []
    for stream_id in ranked[:limit]:
        reasons = fmt_counter(bucket["stream_reasons"].get(stream_id, Counter()), 3)
        parts.append(
            "s{} score={} top_rows={} rows={} clock_rms={}us clock_skew={}ppm reasons={}".format(
                stream_id,
                fmt_number(bucket["stream_max_scores"].get(stream_id, 0.0), 1),
                bucket["stream_top_rows"].get(stream_id, 0),
                bucket["stream_rows"].get(stream_id, 0),
                fmt_number(mean(bucket["stream_clock_rms_us"].get(stream_id, [])), 3),
                fmt_number(mean(bucket["stream_clock_skew_ppm"].get(stream_id, [])), 3),
                reasons,
            )
        )
    return "; ".join(parts)


def analyze(path, args):
    metadata = load_metadata(path, args.meta)
    control_run = is_control_run(metadata, args)
    zero_day_run = is_zero_day_run(metadata, args)
    rows = load_rows(path, args.target_bssid)
    by_bssid = defaultdict(lambda: defaultdict(new_bucket))
    phase_first_time = {}
    phase_counts = Counter()

    for row in rows:
        bssid = (row.get("bssid") or "unknown").lower()
        phase = row.get("phase") or "UNKNOWN"
        wall_time = parse_float(row.get("wall_time"))
        phase_counts[phase] += 1
        if wall_time is not None and phase not in phase_first_time:
            phase_first_time[phase] = wall_time
        add_row(by_bssid[bssid][phase], row, args.verdict_score)

    print("Detector CSV analysis")
    print("file: {}".format(path))
    print("rows: {}".format(len(rows)))
    if metadata:
        print("meta: {}".format(metadata.get("_path")))
        print(
            "run_evil={} zero_day={} active_challenge={} good_node={} evil_node={} detector_node={}".format(
                metadata.get("run_evil", "unknown"),
                metadata.get("zero_day", "unknown"),
                metadata.get("active_challenge", "unknown"),
                metadata.get("good_node", "unknown"),
                metadata.get("evil_node", "unknown"),
                metadata.get("detector_node", "unknown"),
            )
        )
    elif args.expect_control:
        print("run_evil=0 (forced by --expect-control)")
    if args.target_bssid:
        print("target_bssid: {}".format(args.target_bssid.lower()))
    print("phases: {}".format(fmt_counter(phase_counts)))
    print("")

    if not rows:
        print("No rows matched the requested input.")
        return

    monitor_start = phase_first_time.get("MONITOR")
    for bssid in sorted(by_bssid):
        print("BSSID {}".format(bssid))
        for phase in sorted(by_bssid[bssid]):
            bucket = by_bssid[bssid][phase]
            alert_rate = bucket_alert_rate(bucket)
            avg_score = bucket["score_sum"] / bucket["rows"] if bucket["rows"] else 0.0
            rssi_min, rssi_max = value_range(bucket["rssi"])
            skew_min, skew_max = value_range(bucket["clock_skew_ppm"])
            print(
                "  {phase}: rows={rows} alerts={alerts} alert_rate={rate}% "
                "high={high} medium={medium} low={low} avg_score={avg_score} "
                "max_score={max_score} max_rolling={max_rolling}".format(
                    phase=phase,
                    rows=bucket["rows"],
                    alerts=bucket["alerts"],
                    rate=fmt_number(alert_rate, 1),
                    high=bucket["high"],
                    medium=bucket["medium"],
                    low=bucket["low"],
                    avg_score=fmt_number(avg_score, 1),
                    max_score=bucket["max_score"],
                    max_rolling=bucket["max_rolling"],
                )
            )
            print("    top_events: {}".format(fmt_counter(bucket["events"])))
            print("    frame_types: {}".format(fmt_counter(bucket["frame_types"])))
            if bucket["frame_types"].get("probe_resp"):
                print(
                    "    active_challenge: responses={} fingerprints={} ta={} rssi_stdev_avg={}".format(
                        bucket["challenge_max_responses"],
                        bucket["challenge_max_fingerprints"],
                        bucket["challenge_max_ta"],
                        fmt_number(mean(bucket["challenge_rssi_stdev"]), 3),
                    )
                )
                print(
                    "    active_response_match: top_stream={} matches={}/{} share={} "
                    "support_events={}".format(
                        (
                            "s" + bucket["challenge_final_top_stream"]
                            if bucket["challenge_final_top_stream"]
                            else "none"
                        ),
                        bucket["challenge_final_top_stream_count"],
                        bucket["challenge_max_responses"],
                        fmt_number(bucket["challenge_final_top_stream_share"], 3),
                        bucket["events"].get("ACTIVE_RESPONSE_MATCH_STREAM", 0),
                    )
                )
            if bucket["stream_roles"]:
                print(
                    "    stream_roles: {} stream_ids: {}".format(
                        fmt_counter(bucket["stream_roles"]),
                        fmt_counter(bucket["stream_ids"]),
                    )
                )
            if zero_day_run and bucket["stream_rows"]:
                print(
                    "    zero_day_candidates: {}".format(
                        format_stream_candidates(bucket)
                    )
                )
            print(
                "    rssi_avg={} rssi_range={}..{} clock_rms_avg_us={} "
                "clock_rms_max_us={} clock_skew_avg_ppm={} clock_skew_range_ppm={}..{}".format(
                    fmt_number(mean(bucket["rssi"]), 2),
                    fmt_number(rssi_min, 2),
                    fmt_number(rssi_max, 2),
                    fmt_number(mean(bucket["clock_rms_us"]), 3),
                    fmt_number(value_range(bucket["clock_rms_us"])[1], 3),
                    fmt_number(mean(bucket["clock_skew_ppm"]), 3),
                    fmt_number(skew_min, 3),
                    fmt_number(skew_max, 3),
                )
            )
            if phase == "MONITOR" and monitor_start is not None:
                first_alert = bucket["first_alert_time"]
                first_high = bucket["first_high_time"]
                first_score = bucket["first_verdict_score_time"]
                print(
                    "    detection_delay_s: first_alert={} first_high={} rolling>={}".format(
                        fmt_number(first_alert - monitor_start, 3) if first_alert else "n/a",
                        fmt_number(first_high - monitor_start, 3) if first_high else "n/a",
                        fmt_number(first_score - monitor_start, 3) if first_score else "n/a",
                    )
                )
        print("")

    print("Quick interpretation")
    for bssid in sorted(by_bssid):
        baseline = by_bssid[bssid].get("BASELINE", new_bucket())
        monitor = by_bssid[bssid].get("MONITOR", new_bucket())
        monitor_alert_rate = bucket_alert_rate(monitor)
        if zero_day_run and not control_run:
            candidate_ids = {
                key.split(":", 1)[0]
                for key in monitor["stream_ids"]
                if ":candidate_stream" in key or ":new_stream" in key
            }
            top_candidates = format_stream_candidates(monitor, 1)
            if monitor["rows"] == 0:
                print("- {}: zero-day run has no monitor rows.".format(bssid))
            elif monitor["events"].get("ZERO_DAY_ROGUE_CANDIDATE"):
                print(
                    "- {}: zero-day detection is supported and the detector ranked a top rogue candidate stream: {}.".format(
                        bssid, top_candidates
                    )
                )
            elif len(candidate_ids) >= 2 and has_critical_sequence_evidence(monitor):
                print(
                    "- {}: zero-day evidence shows {} candidate streams under one BSSID with critical interleaving; detection is supported, but the candidate score did not cross the attribution threshold. Top stream so far: {}.".format(
                        bssid, len(candidate_ids), top_candidates
                    )
                )
            elif len(candidate_ids) >= 2:
                print(
                    "- {}: zero-day run shows multiple candidate streams, but critical evidence is weak; inspect stream features before claiming attack.".format(
                        bssid
                    )
                )
            else:
                print(
                    "- {}: zero-day run did not separate multiple candidate streams; attack attribution is not supported by this CSV.".format(
                        bssid
                    )
                )
        elif control_run:
            candidate_ids = {
                key.split(":", 1)[0]
                for key in monitor["stream_ids"]
                if ":candidate_stream" in key or ":new_stream" in key
            }
            zero_day_control_evidence = bool(
                monitor["events"].get("ZERO_DAY_ROGUE_CANDIDATE")
                or monitor["events"].get("SEQ_REPLAY_OR_REVERSAL")
                or monitor["events"].get("SEQ_LARGE_JUMP")
                or monitor["events"].get("ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY")
                or monitor["events"].get("ACTIVE_RESPONSE_TA_DIVERSITY")
            )
            if zero_day_run and (
                monitor["alerts"] <= args.control_max_alerts
                and monitor_alert_rate <= args.control_alert_rate
                and not zero_day_control_evidence
                and len(candidate_ids) <= 1
            ):
                print(
                    "- {}: zero-day good-only control stayed clean; monitor alerts={} ({:.1f}%), candidate_streams={}, rogue_candidate=none.".format(
                        bssid, monitor["alerts"], monitor_alert_rate, len(candidate_ids)
                    )
                )
            elif zero_day_run:
                print(
                    "- {}: zero-day control produced suspicious evidence; alerts={} ({:.1f}%), candidate_streams={}. Check stale Evil AP or tune thresholds.".format(
                        bssid, monitor["alerts"], monitor_alert_rate, len(candidate_ids)
                    )
                )
            elif baseline["rows"] == 0:
                print(
                    "- {}: control run has no baseline rows; rerun with DETECTOR_CSV_MODE=all.".format(
                        bssid
                    )
                )
            elif baseline["alerts"] > 0:
                print(
                    "- {}: control baseline has {} alerts ({:.1f}%); check stale APs or thresholds.".format(
                        bssid, baseline["alerts"], bucket_alert_rate(baseline)
                    )
                )
            elif (
                monitor["alerts"] <= args.control_max_alerts
                and monitor_alert_rate <= args.control_alert_rate
                and not has_critical_sequence_evidence(monitor)
            ):
                print(
                    "- {}: good-only control stayed clean; monitor alerts={} ({:.1f}%), critical sequence evidence=none.".format(
                        bssid, monitor["alerts"], monitor_alert_rate
                    )
                )
            else:
                print(
                    "- {}: control monitor has {} alerts ({:.1f}%); inspect for stale Evil AP or tune thresholds.".format(
                        bssid, monitor["alerts"], monitor_alert_rate
                    )
                )
        elif baseline["rows"] == 0 and monitor["rows"] > 0:
            print(
                "- {}: monitor alerts are present, but this CSV has no baseline rows; "
                "rerun through master.sh with DETECTOR_CSV_MODE=all for report-grade proof.".format(
                    bssid
                )
            )
        elif baseline["rows"] > 0 and baseline["alerts"] == 0 and monitor["alerts"] > 0:
            print("- {}: clean baseline and monitor-phase alerts; good attack evidence.".format(bssid))
        elif baseline["rows"] > 0 and baseline["alerts"] > 0:
            print(
                "- {}: baseline has {} alerts ({:.1f}%); check false positives before claiming detection.".format(
                    bssid, baseline["alerts"], bucket_alert_rate(baseline)
                )
            )
        elif baseline["rows"] > 0 and monitor["rows"] > 0 and monitor["alerts"] == 0:
            print(
                "- {}: baseline and monitor stayed clean; useful good-only false-positive control evidence.".format(
                    bssid
                )
            )
        elif monitor["alerts"] == 0:
            print("- {}: no monitor alerts; attack was not detected in this CSV.".format(bssid))


def build_parser():
    parser = argparse.ArgumentParser(description="Analyze detector.csv evidence.")
    parser.add_argument("csv_path", help="Path to detector.csv")
    parser.add_argument("--target-bssid", help="Only analyze one BSSID.")
    parser.add_argument(
        "--meta",
        help="Path to experiment_meta.txt. Defaults to experiment_meta.txt beside the CSV.",
    )
    parser.add_argument(
        "--expect-control",
        action="store_true",
        help="Interpret the run as a good-only false-positive control.",
    )
    parser.add_argument(
        "--expect-zero-day",
        action="store_true",
        help="Interpret the run as a zero-day first-contact experiment.",
    )
    parser.add_argument(
        "--control-alert-rate",
        type=float,
        default=1.0,
        help="Maximum acceptable monitor alert rate for a good-only control run.",
    )
    parser.add_argument(
        "--control-max-alerts",
        type=int,
        default=10,
        help="Maximum acceptable monitor alert count for a good-only control run.",
    )
    parser.add_argument(
        "--verdict-score",
        type=int,
        default=75,
        help="Rolling score threshold used for detection-delay reporting.",
    )
    return parser


def main():
    args = build_parser().parse_args()
    analyze(args.csv_path, args)


if __name__ == "__main__":
    main()
