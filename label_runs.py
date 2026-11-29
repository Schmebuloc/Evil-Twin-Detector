#!/usr/bin/env python3
"""Score a campaign against ground truth: did the detector name the right stream as the Evil Twin?

At the end of each attack run master.sh stops the Evil Twin (meta key evil_stopped_at) while the detector keeps
recording. The stream that is still receiving beacons afterwards is the legitimate AP. This label comes from
what we did to the radios, not from any feature the detector uses.

usage: python3 label_runs.py campaigns/<name>      |      python3 label_runs.py --self-test
"""
import collections
import csv
import glob
import gzip
import math
import os
import sys

SETTLE_SECONDS = 1.0  # ignore beacons right after the stop
MIN_TAIL_BEACONS = 20
MIN_TAIL_SHARE = 0.95
ALERT = "ZERO_DAY_ROGUE_CANDIDATE"


def score_run(rows, cut):
    """rows: detector CSV rows. cut: time the Evil Twin was stopped, or None for a good-only control."""
    beacons = [r for r in rows if r.get("frame_type", "beacon") == "beacon"]
    before = beacons if cut is None else [r for r in beacons if float(r["wall_time"]) < cut]
    alerts = collections.Counter(r["stream_id"] for r in before if ALERT in r["events"])
    result = {"detected": bool(alerts), "identified": None}
    if cut is None:
        return result
    tail = collections.Counter(r["stream_id"] for r in beacons if float(r["wall_time"]) >= cut + SETTLE_SECONDS)
    total = sum(tail.values())
    if total < MIN_TAIL_BEACONS or tail.most_common(1)[0][1] < MIN_TAIL_SHARE * total:
        result["identified"] = "unlabelled"
    elif not alerts:
        result["identified"] = "none"
    else:
        good = tail.most_common(1)[0][0]
        # The detector's answer is the stream it raised the most rogue-candidate alerts on.
        result["identified"] = "wrong" if alerts.most_common(1)[0][0] == good else "correct"
    return result


def wilson(successes, n, z=1.96):
    """95% Wilson score interval, as text."""
    if n == 0:
        return "n/a"
    p = successes / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return "{}/{} = {:.0%} (95% CI {:.0%}-{:.0%})".format(successes, n, p, max(0, centre - half), min(1, centre + half))


def read_rows(path):
    """Detector CSV rows; evidence copies are stored gzip-compressed."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", newline="") as handle:
        return list(csv.DictReader(handle))


def find_csvs(folder):
    return glob.glob(os.path.join(folder, "*.csv")) + glob.glob(os.path.join(folder, "*.csv.gz"))


def read_meta(path):
    with open(path) as handle:
        return dict(line.rstrip("\n").split("=", 1) for line in handle if "=" in line)


def report(campaign):
    with open(os.path.join(campaign, "runs.tsv")) as handle:
        runs = [line.rstrip("\n").split("\t") for line in handle if line.strip()]
    attacks = collections.defaultdict(list)
    controls = []
    skipped = []
    for run in runs:
        run_id, status, folder = run[0], run[1], run[-1]
        if status != "ok":
            continue
        csvs = find_csvs(os.path.join(campaign, folder))
        metas = glob.glob(os.path.join(campaign, folder, "*.meta.txt"))
        if len(csvs) != 1 or len(metas) != 1:
            skipped.append(run_id + " (files missing)")
            continue
        meta = read_meta(metas[0])
        rows = read_rows(csvs[0])
        if meta.get("run_evil") == "0":
            controls.append(score_run(rows, None))
        elif "evil_stopped_at" in meta:
            attacks[(meta.get("start_order"), meta.get("evil_tool"))].append(score_run(rows, float(meta["evil_stopped_at"])))
        else:
            skipped.append(run_id + " (attack run without evil_stopped_at)")

    print("| Start order | Evil AP tool | Runs | Attack detected | Evil stream named correctly | Wrong | Unlabelled |")
    print("| --- | --- | --- | --- | --- | --- | --- |")
    groups = sorted(attacks.items())
    if groups:
        groups.append((("all", "all"), [r for _, results in groups for r in results]))
    for (order, tool), results in groups:
        outcome = collections.Counter(r["identified"] for r in results)
        labelled = len(results) - outcome["unlabelled"]
        print("| {} | {} | {} | {} | {} | {} | {} |".format(
            order, tool, len(results), wilson(sum(r["detected"] for r in results), len(results)),
            wilson(outcome["correct"], labelled), outcome["wrong"], outcome["unlabelled"]))
    print()
    print("Controls with a false alarm:", wilson(sum(r["detected"] for r in controls), len(controls)))
    if skipped:
        print("Skipped:", ", ".join(skipped))


def self_test():
    def row(t, stream, alert=False):
        return {"wall_time": str(t), "stream_id": stream, "events": ALERT if alert else "", "frame_type": "beacon"}

    # Stream 1 stops at t=100, so stream 0 is the legitimate AP.
    tail = [row(102 + i * 0.1, "0") for i in range(30)]
    assert score_run([row(1, "0"), row(2, "1", True)] + tail, 100.0)["identified"] == "correct"
    assert score_run([row(1, "0", True), row(2, "1")] + tail, 100.0)["identified"] == "wrong"
    assert score_run([row(1, "0"), row(2, "1")] + tail, 100.0) == {"detected": False, "identified": "none"}
    assert score_run([row(2, "1", True)] + tail[:5], 100.0)["identified"] == "unlabelled"
    mixed = tail + [row(103 + i * 0.1, "1") for i in range(10)]
    assert score_run([row(2, "1", True)] + mixed, 100.0)["identified"] == "unlabelled"
    # Alerts raised only after the evil AP is gone must not count.
    assert score_run([row(1, "0"), row(105, "0", True)] + tail, 100.0)["detected"] is False
    assert score_run([row(1, "0", True)], None) == {"detected": True, "identified": None}
    assert wilson(0, 0) == "n/a" and wilson(7, 7).startswith("7/7 = 100% (95% CI 65%-100%")
    print("self-test passed")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    self_test() if sys.argv[1] == "--self-test" else report(sys.argv[1])
