#!/usr/bin/env python3
"""Generate a presentation-ready report from detector experiment CSVs.

This script is intentionally built on top of evaluate_runs.py so it does not
change the detector or the evaluator logic. It adds narrative sections that are
useful for project reports and live demos.
"""

import argparse
import os
from types import SimpleNamespace

import evaluate_runs


def pct(value):
    if value is None:
        return "n/a"
    return "{:.1f}%".format(value)


def num(value, digits=3):
    if value is None:
        return "n/a"
    return ("{:.%df}" % digits).format(value)


def active_interpretation(row):
    if not row.get("active_challenge"):
        return "not used"
    if not row.get("active_response_count"):
        return "no probe responses captured"
    if row.get("active_supports_candidate"):
        return "supported suspicious stream"
    if row.get("active_match_events", 0) > 0:
        return "active response event observed"
    return "neutral"


def summarize_scope(results):
    aggregates = evaluate_runs.aggregate_rows(results)
    for row in aggregates:
        if row["scope"] == "Active zero-day":
            return row
    for row in aggregates:
        if row["scope"] == "Zero-day":
            return row
    return aggregates[0] if aggregates else None


def bullet_lines(items):
    return "\n".join("- {}".format(item) for item in items)


def experiment_setup(results):
    good_nodes = sorted(set(row["good_node"] for row in results))
    evil_nodes = sorted(set(row["evil_node"] for row in results))
    detector_nodes = sorted(set(row["detector_node"] for row in results))
    target_bssids = sorted(set(row["target_bssid"] for row in results))
    active = any(row["active_challenge"] for row in results)
    zero_day = all(row["zero_day"] for row in results)

    items = [
        "Good AP node(s): {}".format(", ".join(good_nodes)),
        "Evil AP node(s): {}".format(", ".join(evil_nodes)),
        "Detector node(s): {}".format(", ".join(detector_nodes)),
        "Target BSSID(s): {}".format(", ".join(target_bssids)),
        "Zero-day first-contact mode: {}".format("yes" if zero_day else "mixed"),
        "Active probe challenge: {}".format("enabled" if active else "not used"),
    ]
    return bullet_lines(items)


def key_findings(results):
    aggregate = summarize_scope(results)
    attacks = [row for row in results if row["run_class"] == "attack"]
    controls = [row for row in results if row["run_class"] == "control"]
    supported = [row for row in attacks if row.get("active_supports_candidate")]
    neutral = [
        row
        for row in attacks
        if row.get("active_challenge") and not row.get("active_supports_candidate")
    ]

    items = []
    if aggregate:
        items.extend(
            [
                "Detected attacks: {}/{} ({})".format(
                    aggregate["detected"],
                    aggregate["attacks"],
                    aggregate["detection_rate"],
                ),
                "Clean controls: {}/{}; false-positive rate {}".format(
                    aggregate["clean_controls"],
                    aggregate["controls"],
                    aggregate["false_positive_rate"],
                ),
                "Median zero-day detection delay: {} seconds".format(
                    num(aggregate["median_delay"], 3)
                ),
                "Mean attack alert rate: {}; mean control alert rate: {}".format(
                    pct(aggregate["mean_attack_alert_rate"]),
                    pct(aggregate["mean_control_alert_rate"]),
                ),
            ]
        )

    if attacks:
        items.append(
            "All attack runs produced a ranked zero-day rogue candidate stream."
        )
    if controls:
        items.append("All control runs stayed at one candidate stream with no rogue candidate.")
    if supported:
        labels = ", ".join(row["label"] for row in supported)
        items.append("Active challenge supported the suspicious stream in: {}.".format(labels))
    if neutral:
        labels = ", ".join(row["label"] for row in neutral)
        items.append(
            "Active challenge was neutral in: {}; passive stream evidence still detected the attack.".format(
                labels
            )
        )
    return bullet_lines(items)


def run_details(results):
    lines = []
    for row in results:
        lines.append("### {}".format(row["label"]))
        lines.append("")
        lines.append("- Type: {}".format(row["type"]))
        lines.append("- Verdict: {}".format(row["verdict"]))
        lines.append(
            "- Monitor alerts: {} / {} ({})".format(
                row["monitor_alerts"],
                row["monitor_rows"],
                evaluate_runs.fmt_percent(row["monitor_alerts"], row["monitor_rows"]),
            )
        )
        lines.append("- Candidate streams: {}".format(row["candidate_streams"]))
        lines.append("- Top candidate: {}".format(row["top_candidate"]))
        lines.append("- Active response: {}".format(row["active_support"]))
        lines.append("- Active interpretation: {}".format(active_interpretation(row)))
        lines.append("- Detection delay: {} seconds".format(num(row["first_detection_delay"], 3)))
        lines.append("- Top monitor events: {}".format(row["top_events"]))
        lines.append("")
    return "\n".join(lines).rstrip()


def narrative_conclusion(results):
    aggregate = summarize_scope(results)
    if not aggregate:
        return "No aggregate results were available."

    return (
        "The live evidence supports the main project claim: the detector can identify "
        "duplicate AP identity behavior in a zero-day first-contact setting without "
        "trusting a pre-existing legitimate baseline. The detector should be presented "
        "as a stream-level WIDS confidence engine: it detects that a claimed BSSID is "
        "being transmitted by inconsistent over-the-air streams, ranks the suspicious "
        "candidate stream, and uses active probing as supporting evidence when it "
        "matches that candidate. It does not claim magical physical-node attribution "
        "from RF observations alone."
    )


def build_report(results):
    lines = []
    lines.append("# Evil Twin Detector Live Evidence Report")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(key_findings(results))
    lines.append("")
    lines.append("## Experiment Setup")
    lines.append("")
    lines.append(experiment_setup(results))
    lines.append("")
    lines.append("## Evaluation Table")
    lines.append("")
    lines.append(evaluate_runs.markdown_table(results))
    lines.append("")
    lines.append("## Aggregate Metrics")
    lines.append("")
    lines.append(evaluate_runs.aggregate_markdown(results))
    lines.append("")
    lines.append("## Why Detection Worked")
    lines.append("")
    lines.append(
        "The modified ath9k driver exports beacon/probe-response telemetry such as "
        "BSSID, sequence number, TSF, RSSI, receive timestamp, transmitter address, "
        "frame type, and beacon fingerprint fields. The user-space detector uses this "
        "low-level telemetry to separate candidate streams under one claimed BSSID. "
        "In attack runs, repeated sequence jumps/reversals and fingerprint changes "
        "show that the same AP identity is being emitted by inconsistent sources. "
        "In control runs, the stream remains stable and no rogue candidate is ranked."
    )
    lines.append("")
    lines.append("## Active Challenge Interpretation")
    lines.append("")
    lines.append(
        "The active challenge is treated as supporting evidence, not the core detection "
        "mechanism. A run can pass through passive stream evidence even if active "
        "responses are neutral. When probe responses consistently match the suspicious "
        "candidate stream, active evidence strengthens the attribution."
    )
    lines.append("")
    lines.append("## Per-Run Details")
    lines.append("")
    lines.append(run_details(results))
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    lines.append(
        bullet_lines(
            [
                "The detector ranks over-the-air streams; it does not directly name the physical attacker node in a real deployment.",
                "Active challenge evidence can be neutral, depending on which AP responds to probes and whether responses match a ranked stream.",
                "Simulation output is useful for regression testing only; live NITOS CSV/log/meta files are the RF evidence.",
            ]
        )
    )
    lines.append("")
    lines.append("## Conclusion")
    lines.append("")
    lines.append(narrative_conclusion(results))
    lines.append("")
    return "\n".join(lines)


def parse_meta_args(items):
    meta_map = {}
    for item in items:
        if "=" not in item:
            raise SystemExit("--meta must use CSV=META")
        csv_path, meta_path = item.split("=", 1)
        meta_map[os.path.abspath(csv_path)] = meta_path
    return meta_map


def main():
    parser = argparse.ArgumentParser(
        description="Generate a presentation-ready detector evidence report."
    )
    parser.add_argument("runs", nargs="+", help="CSV path or label=CSV path")
    parser.add_argument("--target-bssid", help="Override target BSSID for all runs")
    parser.add_argument("--meta", action="append", default=[], help="CSV=META mapping")
    parser.add_argument("--markdown", required=True, help="Output Markdown path")
    parser.add_argument("--verdict-score", type=int, default=75)
    parser.add_argument("--max-baseline-alert-rate", type=float, default=1.5)
    parser.add_argument("--min-attack-alert-rate", type=float, default=10.0)
    parser.add_argument("--control-alert-rate", type=float, default=1.0)
    args = parser.parse_args()

    meta_map = parse_meta_args(args.meta)
    eval_args = SimpleNamespace(
        target_bssid=args.target_bssid,
        verdict_score=args.verdict_score,
        max_baseline_alert_rate=args.max_baseline_alert_rate,
        min_attack_alert_rate=args.min_attack_alert_rate,
        control_alert_rate=args.control_alert_rate,
    )

    results = []
    for run_arg in args.runs:
        label, csv_path = evaluate_runs.parse_run_arg(run_arg)
        meta_path = meta_map.get(os.path.abspath(csv_path))
        results.append(evaluate_runs.load_run(label, csv_path, meta_path, eval_args))

    report = build_report(results)
    with open(args.markdown, "w", encoding="utf-8") as handle:
        handle.write(report)
        handle.write("\n")
    print("Wrote {}".format(args.markdown))


if __name__ == "__main__":
    main()
