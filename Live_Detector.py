#!/usr/bin/env python3
"""Live Evil Twin detector for ath9k Netlink telemetry.

The modified driver sends beacon telemetry as:
    BSSID:<mac>,SEQ:<seq>,TSF:<timestamp>,LEN:<frame_len>

Newer builds also include:
    RSSI:<db>,NOISE:<db>,RXNS:<ktime_ns>,IEHASH:<fnv32>

Current builds add beacon fingerprint hints:
    TA:<mac>,FTYPE:<BEACON|PROBE_RESP>,CAP:<hex>,BI:<tu>,IECOUNT:<n>,VENDORIES:<n>,RSN:<0|1>,HTCAP:<0|1>

This detector keeps the old one-command behavior, but adds:
    - target BSSID filtering for controlled experiments
    - grouped alerts so repeated events do not flood the terminal
    - rolling summaries with packet and alert counts
    - CSV evidence output for reports
    - optional RSSI, jitter, clock-fit, clock-skew, and IE fingerprint evidence
"""

import argparse
import csv
import math
import os
import socket
import struct
import sys
import time
from collections import Counter, defaultdict, deque

import suspect  # suspect.py (with label_runs.py and probe_profile.py) sits next to this file

NETLINK_WIDS = 31
SUSPECT_FRAMES = 3000  # per BSSID: about two minutes of beacons from two access points
SUSPECT_EVERY_S = 10
MULTICAST_GROUP = 1
SEQ_MODULO = 4096
ZERO_BSSID = "00:00:00:00:00:00"
FINGERPRINT_FIELDS = (
    "ta",
    "capability",
    "beacon_interval",
    "ie_count",
    "vendor_ie_count",
    "rsn",
    "ht_cap",
    "ht_info",
)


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


def parse_int_value(value, base=10):
    if value in (None, ""):
        return None
    try:
        return int(value, base)
    except ValueError:
        return int(value, 0)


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
        sample = {
            "bssid": normalize_bssid(fields["BSSID"]),
            "seq": int(fields["SEQ"]),
            "tsf": int(fields["TSF"]),
            "frame_len": int(fields["LEN"]),
        }
        optional_ints = {
            "RSSI": ("rssi", 10),
            "NOISE": ("noise", 10),
            "RXNS": ("rx_ns", 10),
            "CAP": ("capability", 16),
            "BI": ("beacon_interval", 10),
            "IECOUNT": ("ie_count", 10),
            "VENDORIES": ("vendor_ie_count", 10),
            "RSN": ("rsn", 10),
            "HTCAP": ("ht_cap", 10),
            "HTINFO": ("ht_info", 10),
            "BTS": ("beacon_ts", 10),  # timestamp written by the sending AP (TSF above is our receive time)
            "RATE": ("hw_rate", 10),  # ath9k hardware rate code
            "RETRY": ("retry", 10),  # 802.11 retry bit
        }
        for field_name, (sample_name, base) in optional_ints.items():
            if field_name in fields:
                sample[sample_name] = parse_int_value(fields[field_name], base)
            else:
                sample[sample_name] = None
        sample["ta"] = normalize_bssid(fields["TA"]) if fields.get("TA") else None
        sample["frame_type"] = fields.get("FTYPE", "BEACON").lower()
        sample["ie_hash"] = fields.get("IEHASH")
        sample["ra"] = normalize_bssid(fields["RA"]) if fields.get("RA") else None
        sample["ssid_hex"] = fields.get("SSID")
        return sample
    except ValueError:
        return None


def sequence_delta(current, previous):
    if current < previous and previous > 4000:
        return (current + SEQ_MODULO) - previous
    return current - previous


def severity(score):
    if score >= 75:
        return "HIGH"
    if score >= 45:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "OK"


def rolling_score(state):
    """Fuse recent packet scores into a bounded rogue-probability score.

    The old prototype summed recent scores, so one repeated noisy feature could
    pin the score to 100. This keeps repeated critical evidence useful, but
    rewards feature diversity and alert density separately.
    """
    scores = list(state["recent_scores"])
    if not scores:
        return 0

    avg_score = mean(scores)
    alert_density = 100.0 * sum(1 for score in scores if score > 0) / len(scores)
    recent_features = set()
    for feature_set in state.get("recent_feature_sets", []):
        recent_features.update(feature_set)

    diversity_bonus = min(max(len(recent_features) - 1, 0) * 7, 20)
    critical_bonus = 0
    if "SEQ_REPLAY_OR_REVERSAL" in recent_features or "SEQ_LARGE_JUMP" in recent_features:
        critical_bonus = 20
    if "LIKELY_ROGUE_STREAM" in recent_features:
        critical_bonus = max(critical_bonus, 25)
    if "ZERO_DAY_ROGUE_CANDIDATE" in recent_features:
        critical_bonus = max(critical_bonus, 30)
    if (
        "ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY" in recent_features
        or "ACTIVE_RESPONSE_TA_DIVERSITY" in recent_features
        or "ACTIVE_RESPONSE_MATCH_STREAM" in recent_features
    ):
        critical_bonus = max(critical_bonus, 15)

    fused = (0.55 * avg_score) + (0.25 * alert_density) + diversity_bonus + critical_bonus
    return min(int(round(fused)), 100)


def mean(values):
    return sum(values) / len(values) if values else 0.0


def stdev(values):
    if len(values) < 2:
        return 0.0
    avg = mean(values)
    variance = sum((value - avg) ** 2 for value in values) / (len(values) - 1)
    return math.sqrt(variance)


def median(values):
    values = sorted(value for value in values if value is not None)
    if not values:
        return None
    middle = len(values) // 2
    if len(values) % 2:
        return values[middle]
    return (values[middle - 1] + values[middle]) / 2.0


def clock_fit_metrics(samples):
    if len(samples) < 3:
        return {"rms_us": 0.0, "slope": None, "skew_ppm": None}

    base_rx = samples[0][0]
    base_tsf = samples[0][1]
    xs = [(rx_ns - base_rx) / 1000.0 for rx_ns, _tsf in samples]
    ys = [tsf - base_tsf for _rx_ns, tsf in samples]
    avg_x = mean(xs)
    avg_y = mean(ys)
    denominator = sum((x - avg_x) ** 2 for x in xs)
    if denominator == 0:
        return {"rms_us": 0.0, "slope": None, "skew_ppm": None}

    slope = sum((x - avg_x) * (y - avg_y) for x, y in zip(xs, ys)) / denominator
    intercept = avg_y - slope * avg_x
    residuals = [y - (slope * x + intercept) for x, y in zip(xs, ys)]
    rms_us = math.sqrt(mean([residual ** 2 for residual in residuals]))
    skew_ppm = (slope - 1.0) * 1000000.0
    return {"rms_us": rms_us, "slope": slope, "skew_ppm": skew_ppm}


def dominant_counter_value(counter):
    if not counter:
        return None, 0
    value, count = counter.most_common(1)[0]
    return value, count


def update_ie_hash_model(state, ie_hash, phase, args):
    if not ie_hash:
        return
    state["ie_hash_counts"][ie_hash] += 1
    dominant_hash, dominant_count = dominant_counter_value(state["ie_hash_counts"])
    state["dominant_ie_hash"] = dominant_hash
    if phase == "BASELINE" and dominant_count >= args.ie_hash_min_count:
        state["baseline_ie_hash"] = dominant_hash


def bounded_abs(value, maximum):
    return min(abs(value), maximum)


def stream_rssi_mean(stream):
    values = [value for value in stream["rssi_samples"] if value is not None]
    return mean(values) if values else None


def stream_rssi_stdev(stream):
    values = [value for value in stream["rssi_samples"] if value is not None]
    return stdev(values) if len(values) >= 2 else 0.0


def beacon_fingerprint(sample):
    values = tuple(sample.get(name) for name in FINGERPRINT_FIELDS)
    if all(value in (None, "") for value in values):
        return None
    return values


def fingerprint_text(fingerprint):
    if not fingerprint:
        return ""
    return "ta={};cap={};bi={};ies={};vendor={};rsn={};htcap={};htinfo={}".format(
        fingerprint[0] or "",
        "" if fingerprint[1] is None else "{:04x}".format(fingerprint[1]),
        "" if fingerprint[2] is None else fingerprint[2],
        "" if fingerprint[3] is None else fingerprint[3],
        "" if fingerprint[4] is None else fingerprint[4],
        "" if fingerprint[5] is None else fingerprint[5],
        "" if fingerprint[6] is None else fingerprint[6],
        "" if fingerprint[7] is None else fingerprint[7],
    )


def stream_dominant_fingerprint(stream):
    fingerprint, _count = dominant_counter_value(stream["fingerprint_counts"])
    return fingerprint


def stream_ta(stream):
    value, _count = dominant_counter_value(stream["ta_counts"])
    return value


def fingerprint_distance(left, right):
    if not left or not right:
        return None

    weighted_fields = [
        (1, 2),  # capability
        (2, 1),  # beacon interval
        (3, 2),  # IE count
        (4, 2),  # vendor IE count
        (5, 3),  # RSN present
        (6, 2),  # HT capability present
        (7, 2),  # HT info present
    ]
    compared = 0
    distance = 0
    for index, weight in weighted_fields:
        if left[index] is None or right[index] is None:
            continue
        compared += weight
        if left[index] != right[index]:
            distance += weight

    if compared == 0:
        return None
    return distance


def best_stream_for_response(state, sample, args):
    response_fingerprint = beacon_fingerprint(sample)
    if not response_fingerprint:
        return None, None

    candidates = []
    for stream in state.get("streams", []):
        if stream["packets"] < args.stream_min_packets:
            continue
        stream_fingerprint = stream_dominant_fingerprint(stream)
        distance = fingerprint_distance(response_fingerprint, stream_fingerprint)
        if distance is None:
            continue
        candidates.append((distance, stream))

    if not candidates:
        return None, None

    candidates.sort(key=lambda item: (item[0], -item[1]["packets"]))
    best_distance, best_stream = candidates[0]
    if best_distance > args.challenge_stream_match_distance:
        return None, best_distance
    return best_stream, best_distance


def stream_packet_share(stream, state):
    total = sum(item["packets"] for item in state.get("streams", []))
    return float(stream["packets"]) / total if total else 0.0


def zero_day_stream_rankings(state, args):
    streams = [
        stream
        for stream in state.get("streams", [])
        if stream["packets"] >= args.stream_min_packets
    ]
    if not args.zero_day or len(streams) < 2:
        return []

    fingerprint_counts = Counter()
    ta_counts = Counter()
    for stream in streams:
        fingerprint = stream_dominant_fingerprint(stream)
        if fingerprint:
            fingerprint_counts[fingerprint] += stream["packets"]
        ta = stream_ta(stream)
        if ta:
            ta_counts[ta] += stream["packets"]

    dominant_fingerprint, _fp_count = dominant_counter_value(fingerprint_counts)
    dominant_ta, _ta_count = dominant_counter_value(ta_counts)
    clock_skew_center = median(
        [
            stream.get("clock_skew_ppm")
            for stream in streams
            if len(stream.get("clock_samples", [])) >= args.min_clock_samples
        ]
    )
    rankings = []
    for stream in streams:
        score = 0
        reasons = []
        monitor_packets = max(stream["monitor_packets"], stream["packets"], 1)
        conflict_rate = 100.0 * stream["sequence_conflicts"] / monitor_packets
        if stream["sequence_conflicts"]:
            score += min(40, 12 + int(round(conflict_rate)))
            reasons.append("sequence_conflicts")

        fingerprint = stream_dominant_fingerprint(stream)
        if dominant_fingerprint and fingerprint and fingerprint != dominant_fingerprint:
            score += args.stream_fingerprint_weight
            reasons.append("fingerprint_minority")
        if stream["fingerprint_changes"]:
            score += min(20, 5 + stream["fingerprint_changes"])
            reasons.append("fingerprint_changes")

        ta = stream_ta(stream)
        if ta and ta != state.get("bssid"):
            score += 35
            reasons.append("ta_differs_from_bssid")
        elif dominant_ta and ta and ta != dominant_ta:
            score += 25
            reasons.append("ta_minority")

        share = stream_packet_share(stream, state)
        if share < args.stream_min_share:
            score += 10
            reasons.append("minority_share")

        rssi_sigma = stream_rssi_stdev(stream)
        if rssi_sigma >= args.stream_rssi_stdev_db:
            score += 10
            reasons.append("rssi_variance")

        clock_rms = stream.get("clock_rms_us") or 0.0
        if clock_rms >= args.stream_clock_rms_us:
            score += 10
            reasons.append("clock_residual")

        clock_skew = stream.get("clock_skew_ppm")
        if (
            clock_skew_center is not None
            and clock_skew is not None
            and abs(clock_skew - clock_skew_center)
            >= args.stream_clock_skew_delta_ppm
        ):
            score += 15
            reasons.append("clock_skew_outlier")

        rankings.append(
            {
                "id": stream["id"],
                "score": min(score, 100),
                "reasons": reasons or ["insufficient_distinguishing_evidence"],
                "fingerprint": fingerprint_text(fingerprint),
                "packets": stream["packets"],
                "clock_rms_us": clock_rms,
                "clock_skew_ppm": clock_skew,
            }
        )

    rankings.sort(key=lambda item: (item["score"], item["packets"]), reverse=True)
    for index, item in enumerate(rankings, start=1):
        item["rank"] = index
    return rankings


def zero_day_rank_map(state, args):
    return {item["id"]: item for item in zero_day_stream_rankings(state, args)}


def stream_role(stream, phase, args):
    if args.zero_day:
        if stream["packets"] >= args.stream_min_packets:
            return "candidate_stream"
        return "new_stream"
    if stream["baseline_packets"] > 0:
        return "baseline_like"
    if phase == "MONITOR" and stream["packets"] >= args.stream_min_packets:
        return "likely_rogue"
    return "new_stream"


def format_streams(state, args):
    if not state.get("streams"):
        return "none"
    rankings = zero_day_rank_map(state, args)
    parts = []
    for stream in state["streams"]:
        role = stream_role(stream, "MONITOR", args)
        rssi_avg = stream_rssi_mean(stream)
        rssi_text = "n/a" if rssi_avg is None else "{:.1f}".format(rssi_avg)
        rank = rankings.get(stream["id"])
        rank_text = ""
        if rank:
            rank_text = "/rank={rank}/zscore={score}".format(
                rank=rank["rank"], score=rank["score"]
            )
        parts.append(
            "s{id}:{role}/pkts={packets}/base={baseline}/rssi={rssi}{rank}".format(
                id=stream["id"],
                role=role,
                packets=stream["packets"],
                baseline=stream["baseline_packets"],
                rssi=rssi_text,
                rank=rank_text,
            )
        )
    return ";".join(parts)


def format_zero_day_top_candidate(state, args):
    rankings = zero_day_stream_rankings(state, args)
    if not rankings:
        return "none"
    top = rankings[0]
    clock_skew = (
        "n/a"
        if top.get("clock_skew_ppm") is None
        else "{:.2f}".format(top["clock_skew_ppm"])
    )
    return "s{id}/rank={rank}/score={score}/clock_rms={rms:.2f}us/clock_skew={skew}ppm/reasons={reasons}".format(
        id=top["id"],
        rank=top["rank"],
        score=top["score"],
        rms=top.get("clock_rms_us") or 0.0,
        skew=clock_skew,
        reasons="|".join(top["reasons"][:3]),
    )


def create_stream(stream_id, sample, phase, now):
    stream = {
        "id": stream_id,
        "created_phase": phase,
        "first_seen": now,
        "last_seen": now,
        "last_seq": sample["seq"],
        "last_tsf": sample["tsf"],
        "last_rx_ns": sample.get("rx_ns"),
        "last_len": sample["frame_len"],
        "last_ie_hash": sample.get("ie_hash"),
        "last_fingerprint": None,
        "packets": 0,
        "baseline_packets": 0,
        "monitor_packets": 0,
        "seq_errors": 0,
        "sequence_conflicts": 0,
        "fingerprint_changes": 0,
        "rssi_samples": deque(maxlen=30),
        "ie_hash_counts": Counter(),
        "fingerprint_counts": Counter(),
        "ta_counts": Counter(),
        "clock_samples": deque(maxlen=40),
        "clock_rms_us": 0.0,
        "clock_skew_ppm": None,
    }
    update_stream(stream, sample, phase, now)
    return stream


def update_stream(stream, sample, phase, now):
    stream["packets"] += 1
    if phase == "BASELINE":
        stream["baseline_packets"] += 1
    elif phase == "MONITOR":
        stream["monitor_packets"] += 1
    stream["last_seen"] = now
    stream["last_seq"] = sample["seq"]
    stream["last_tsf"] = sample["tsf"]
    stream["last_rx_ns"] = sample.get("rx_ns")
    stream["last_len"] = sample["frame_len"]
    stream["last_ie_hash"] = sample.get("ie_hash")
    stream["rssi_samples"].append(sample.get("rssi"))
    if sample.get("ie_hash"):
        stream["ie_hash_counts"][sample["ie_hash"]] += 1
    fingerprint = beacon_fingerprint(sample)
    if fingerprint:
        if stream["last_fingerprint"] and stream["last_fingerprint"] != fingerprint:
            stream["fingerprint_changes"] += 1
        stream["fingerprint_counts"][fingerprint] += 1
        stream["last_fingerprint"] = fingerprint
    if sample.get("ta"):
        stream["ta_counts"][sample["ta"]] += 1
    if sample.get("rx_ns") is not None:
        stream["clock_samples"].append((sample["rx_ns"], sample["tsf"]))
        clock_fit = clock_fit_metrics(list(stream["clock_samples"]))
        stream["clock_rms_us"] = clock_fit["rms_us"]
        stream["clock_skew_ppm"] = clock_fit["skew_ppm"]


def stream_match_cost(stream, sample, args):
    cost = 0.0
    delta_seq = sequence_delta(sample["seq"], stream["last_seq"])
    if delta_seq <= 0:
        cost += 80 + bounded_abs(delta_seq, 80)
    elif delta_seq <= args.stream_seq_window:
        cost += delta_seq
    else:
        cost += min(delta_seq, 120)

    delta_tsf = abs(sample["tsf"] - stream["last_tsf"])
    if delta_tsf < args.stream_min_tsf_us or delta_tsf > args.stream_max_tsf_us:
        cost += 25

    rssi = sample.get("rssi")
    avg_rssi = stream_rssi_mean(stream)
    if rssi is not None and avg_rssi is not None:
        cost += min(abs(rssi - avg_rssi), 35)

    ie_hash = sample.get("ie_hash")
    if ie_hash and stream["ie_hash_counts"]:
        dominant_hash, _count = dominant_counter_value(stream["ie_hash_counts"])
        if dominant_hash and ie_hash != dominant_hash:
            cost += 25

    fingerprint = beacon_fingerprint(sample)
    dominant_fingerprint = stream_dominant_fingerprint(stream)
    if fingerprint and dominant_fingerprint and fingerprint != dominant_fingerprint:
        cost += args.stream_fingerprint_weight

    if sample["frame_len"] != stream["last_len"]:
        cost += 15

    return cost


def assign_stream(state, sample, phase, now, args):
    if not state["streams"]:
        stream = create_stream(0, sample, phase, now)
        state["streams"].append(stream)
        return stream, [], 0.0

    ranked = [
        (stream_match_cost(stream, sample, args), stream)
        for stream in state["streams"]
    ]
    ranked.sort(key=lambda item: item[0])
    best_cost, best_stream = ranked[0]

    events = []
    if (
        phase == "MONITOR"
        and best_cost >= args.stream_new_cost
        and len(state["streams"]) < args.max_streams
    ):
        best_stream = create_stream(len(state["streams"]), sample, phase, now)
        state["streams"].append(best_stream)
        events.append("NEW_BEACON_STREAM")
        best_cost = 0.0
    else:
        delta_seq = sequence_delta(sample["seq"], best_stream["last_seq"])
        if delta_seq <= 0 or delta_seq > args.stream_seq_window:
            best_stream["seq_errors"] += 1
        update_stream(best_stream, sample, phase, now)

    role = stream_role(best_stream, phase, args)
    if role == "likely_rogue":
        events.append("LIKELY_ROGUE_STREAM")

    return best_stream, events, best_cost


def open_csv(path):
    handle = open(path, "a", newline="", encoding="utf-8")
    writer = csv.DictWriter(
        handle,
        fieldnames=[
            "wall_time",
            "phase",
            "bssid",
            "frame_type",
            "seq",
            "delta_seq",
            "tsf",
            "delta_tsf",
            "frame_len",
            "previous_len",
            "baseline_len",
            "rssi",
            "noise",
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
            # Newer columns go at the end so older column positions do not move.
            "beacon_ts",
            "hw_rate",
            "retry",
            "ra",
            "ssid_hex",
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


def score_optional_features(sample, state, delta_tsf, phase, args):
    events = []
    score = 0
    metrics = {
        "delta_rx_us": "",
        "tsf_rx_jitter_us": "",
        "jitter_stdev_us": "",
        "clock_rms_us": "",
        "clock_slope": "",
        "clock_skew_ppm": "",
        "baseline_clock_skew_ppm": "",
    }

    ie_hash = sample.get("ie_hash")
    if ie_hash:
        reference_hash = state.get("baseline_ie_hash") or state.get("dominant_ie_hash")
        reference_count = state["ie_hash_counts"].get(reference_hash, 0) if reference_hash else 0
        if reference_hash and ie_hash != reference_hash and reference_count >= args.ie_hash_min_count:
            events.append("IE_HASH_CHANGE")
            score += args.ie_hash_weight

    rssi = sample.get("rssi")
    if rssi is not None and state.get("last_rssi") is not None:
        delta_rssi = abs(rssi - state["last_rssi"])
        if delta_rssi >= args.rssi_jump_db:
            events.append("RSSI_SWING")
            score += args.rssi_weight

    rx_ns = sample.get("rx_ns")
    if rx_ns is not None and state.get("last_rx_ns") is not None:
        delta_rx_us = abs(rx_ns - state["last_rx_ns"]) / 1000.0
        tsf_rx_jitter_us = abs(delta_tsf - delta_rx_us)
        state["jitter_samples"].append(tsf_rx_jitter_us)
        jitter_stdev_us = stdev(list(state["jitter_samples"]))
        metrics["delta_rx_us"] = "{:.3f}".format(delta_rx_us)
        metrics["tsf_rx_jitter_us"] = "{:.3f}".format(tsf_rx_jitter_us)
        metrics["jitter_stdev_us"] = "{:.3f}".format(jitter_stdev_us)

        if tsf_rx_jitter_us >= args.jitter_us:
            events.append("TSF_RX_JITTER")
            score += args.jitter_weight
        elif len(state["jitter_samples"]) >= args.min_clock_samples and jitter_stdev_us >= args.jitter_stdev_us:
            events.append("TSF_JITTER_VARIANCE")
            score += args.jitter_weight

        state["clock_samples"].append((rx_ns, sample["tsf"]))
        clock_fit = clock_fit_metrics(list(state["clock_samples"]))
        clock_rms = clock_fit["rms_us"]
        clock_slope = clock_fit["slope"]
        clock_skew_ppm = clock_fit["skew_ppm"]
        metrics["clock_rms_us"] = "{:.3f}".format(clock_rms)
        if clock_slope is not None:
            metrics["clock_slope"] = "{:.9f}".format(clock_slope)
        if clock_skew_ppm is not None:
            metrics["clock_skew_ppm"] = "{:.3f}".format(clock_skew_ppm)

        if phase == "BASELINE" and clock_skew_ppm is not None:
            state["baseline_clock_skews"].append(clock_skew_ppm)
            state["baseline_clock_skew_ppm"] = mean(list(state["baseline_clock_skews"]))
        if state.get("baseline_clock_skew_ppm") is not None:
            metrics["baseline_clock_skew_ppm"] = "{:.3f}".format(
                state["baseline_clock_skew_ppm"]
            )

        if len(state["clock_samples"]) >= args.min_clock_samples and clock_rms >= args.clock_rms_us:
            events.append("CLOCK_FIT_RESIDUAL")
            score += args.clock_weight
        if (
            phase == "MONITOR"
            and clock_skew_ppm is not None
            and state.get("baseline_clock_skew_ppm") is not None
            and abs(clock_skew_ppm - state["baseline_clock_skew_ppm"]) >= args.clock_skew_ppm
        ):
            events.append("CLOCK_SKEW_SHIFT")
            score += args.clock_weight
    elif rx_ns is not None:
        state["clock_samples"].append((rx_ns, sample["tsf"]))

    return min(score, 100), events, metrics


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


def phase_for(now, first_packet_at, args):
    if first_packet_at is None:
        return "WAITING"
    if args.baseline_seconds > 0 and now - first_packet_at < args.baseline_seconds:
        return "BASELINE"
    return "MONITOR"


def print_summary(ap_data, target_bssids, args, phase):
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
            "  {bssid} phase={phase} packets={packets} alerts={alerts} "
            "baseline_alerts={baseline_alerts} monitor_alerts={monitor_alerts} "
            "rolling_score={score} severity={severity} top_events={top_events} "
            "top_features={top_features} streams={streams}".format(
                bssid=bssid,
                phase=phase,
                packets=state["packets"],
                alerts=state["alerts"],
                baseline_alerts=state["baseline_alerts"],
                monitor_alerts=state["monitor_alerts"],
                score=score,
                severity=severity(score),
                top_events=format_top_events(state["event_counts"]),
                top_features=format_top_events(state["feature_counts"]),
                streams=format_streams(state, args),
            ),
            flush=True,
        )


def should_process_bssid(bssid, target_bssids, args):
    if bssid == ZERO_BSSID and not args.include_zero_bssid:
        return False
    if target_bssids and bssid not in target_bssids:
        return False
    return True


def should_process_frame(sample, args):
    frame_type = sample.get("frame_type") or "beacon"
    if frame_type == "beacon":
        return True
    if frame_type == "probe_resp" and args.include_probe_responses:
        return True
    return False


def maybe_print_verdict(bssid, state, args):
    score = rolling_score(state)
    if state["verdict_printed"]:
        return
    if state["monitor_alerts"] < args.verdict_alerts:
        return
    if score < args.verdict_score:
        return

    print(
        "[verdict] EVIL_TWIN_DETECTED bssid={bssid} monitor_alerts={alerts} "
        "rolling_score={score} top_events={events} top_features={features} "
        "top_candidate={candidate} streams={streams}".format(
            bssid=bssid,
            alerts=state["monitor_alerts"],
            score=score,
            events=format_top_events(state["event_counts"]),
            features=format_top_events(state["feature_counts"]),
            candidate=format_zero_day_top_candidate(state, args),
            streams=format_streams(state, args),
        ),
        flush=True,
    )
    state["verdict_printed"] = True


def challenge_metrics(state):
    if not state:
        return {
            "challenge_response_count": 0,
            "challenge_distinct_fingerprints": 0,
            "challenge_distinct_ta": 0,
            "challenge_top_stream": "",
            "challenge_top_stream_count": 0,
            "challenge_top_stream_share": "",
            "challenge_rssi_stdev": "",
        }
    top_stream, top_count = dominant_counter_value(state["challenge_stream_matches"])
    top_share = (
        float(top_count) / state["challenge_response_count"]
        if state["challenge_response_count"]
        else 0.0
    )
    return {
        "challenge_response_count": state["challenge_response_count"],
        "challenge_distinct_fingerprints": len(state["challenge_fingerprint_counts"]),
        "challenge_distinct_ta": len(state["challenge_ta_counts"]),
        "challenge_top_stream": top_stream if top_stream is not None else "",
        "challenge_top_stream_count": top_count,
        "challenge_top_stream_share": "{:.3f}".format(top_share),
        "challenge_rssi_stdev": "{:.3f}".format(
            stream_rssi_stdev({"rssi_samples": state["challenge_rssi_samples"]})
        ),
    }


def update_challenge_response_model(state, sample, args):
    state["challenge_response_count"] += 1
    fingerprint = beacon_fingerprint(sample)
    if fingerprint:
        state["challenge_fingerprint_counts"][fingerprint] += 1
    if sample.get("ta"):
        state["challenge_ta_counts"][sample["ta"]] += 1
    state["challenge_rssi_samples"].append(sample.get("rssi"))
    matched_stream, match_distance = best_stream_for_response(state, sample, args)
    if matched_stream is not None:
        state["challenge_stream_matches"][matched_stream["id"]] += 1
    state["challenge_last_match_distance"] = match_distance

    score = 0
    events = []
    stable_fingerprints = [
        fingerprint
        for fingerprint, count in state["challenge_fingerprint_counts"].items()
        if count >= args.challenge_min_fingerprint_count
    ]
    stable_tas = [
        ta
        for ta, count in state["challenge_ta_counts"].items()
        if count >= args.challenge_min_ta_count
    ]

    if state["challenge_response_count"] < args.challenge_min_responses:
        return 0, [], challenge_metrics(state)

    if len(stable_fingerprints) >= 2:
        events.append("ACTIVE_RESPONSE_FINGERPRINT_DIVERSITY")
        score += args.challenge_fingerprint_weight

    if len(stable_tas) >= 2:
        events.append("ACTIVE_RESPONSE_TA_DIVERSITY")
        score += args.challenge_ta_weight

    if events and stream_rssi_stdev({"rssi_samples": state["challenge_rssi_samples"]}) >= args.challenge_rssi_stdev_db:
        events.append("ACTIVE_RESPONSE_RSSI_SPREAD")
        score += args.challenge_rssi_weight

    top_stream, top_count = dominant_counter_value(state["challenge_stream_matches"])
    eligible_streams = [
        stream
        for stream in state.get("streams", [])
        if stream["packets"] >= args.stream_min_packets
    ]
    ranked_streams = zero_day_stream_rankings(state, args)
    top_ranked_stream = ranked_streams[0]["id"] if ranked_streams else None
    if (
        top_stream is not None
        and len(eligible_streams) >= 2
        and top_ranked_stream is not None
        and top_stream == top_ranked_stream
        and top_count >= args.challenge_stream_match_min_count
        and float(top_count) / state["challenge_response_count"]
        >= args.challenge_stream_match_min_share
    ):
        events.append("ACTIVE_RESPONSE_MATCH_STREAM")
        score += args.challenge_stream_match_weight

    return min(score, 100), events, challenge_metrics(state)


def write_csv_row(
    writer,
    now,
    phase,
    bssid,
    sample,
    delta_seq,
    delta_tsf,
    metrics,
    stream,
    state,
    events,
    score,
    args,
):
    rssi_avg = stream_rssi_mean(stream) if stream else None
    rank_info = zero_day_rank_map(state, args).get(stream["id"]) if stream else None
    fingerprint = stream_dominant_fingerprint(stream) if stream else None
    challenge = challenge_metrics(state)
    writer.writerow(
        {
            "wall_time": "{:.6f}".format(now),
            "phase": phase,
            "bssid": bssid,
            "frame_type": sample.get("frame_type") or "beacon",
            "seq": sample["seq"],
            "delta_seq": delta_seq,
            "tsf": sample["tsf"],
            "delta_tsf": delta_tsf,
            "frame_len": sample["frame_len"],
            "previous_len": state["last_len"],
            "baseline_len": state["baseline_len"],
            "rssi": sample.get("rssi"),
            "noise": sample.get("noise"),
            "rx_ns": sample.get("rx_ns"),
            "delta_rx_us": metrics.get("delta_rx_us", ""),
            "tsf_rx_jitter_us": metrics.get("tsf_rx_jitter_us", ""),
            "jitter_stdev_us": metrics.get("jitter_stdev_us", ""),
            "ta": sample.get("ta") or "",
            "ie_hash": sample.get("ie_hash") or "",
            "capability": (
                "{:04x}".format(sample["capability"])
                if sample.get("capability") is not None
                else ""
            ),
            "beacon_interval": sample.get("beacon_interval"),
            "ie_count": sample.get("ie_count"),
            "vendor_ie_count": sample.get("vendor_ie_count"),
            "rsn": sample.get("rsn"),
            "ht_cap": sample.get("ht_cap"),
            "ht_info": sample.get("ht_info"),
            "clock_rms_us": metrics.get("clock_rms_us", ""),
            "clock_slope": metrics.get("clock_slope", ""),
            "clock_skew_ppm": metrics.get("clock_skew_ppm", ""),
            "baseline_clock_skew_ppm": metrics.get("baseline_clock_skew_ppm", ""),
            "stream_id": stream["id"] if stream else "",
            "stream_role": stream_role(stream, phase, args) if stream else "",
            "stream_packets": stream["packets"] if stream else "",
            "stream_baseline_packets": stream["baseline_packets"] if stream else "",
            "stream_rssi_avg": "{:.2f}".format(rssi_avg) if rssi_avg is not None else "",
            "stream_match_cost": metrics.get("stream_match_cost", ""),
            "stream_fingerprint": fingerprint_text(fingerprint),
            "stream_sequence_conflicts": stream["sequence_conflicts"] if stream else "",
            "stream_clock_rms_us": (
                "{:.3f}".format(stream["clock_rms_us"]) if stream else ""
            ),
            "stream_clock_skew_ppm": (
                "{:.3f}".format(stream["clock_skew_ppm"])
                if stream and stream.get("clock_skew_ppm") is not None
                else ""
            ),
            "stream_rogue_rank": rank_info["rank"] if rank_info else "",
            "stream_rogue_score": rank_info["score"] if rank_info else "",
            "stream_rogue_reasons": "|".join(rank_info["reasons"]) if rank_info else "",
            "challenge_response_count": challenge["challenge_response_count"],
            "challenge_distinct_fingerprints": challenge["challenge_distinct_fingerprints"],
            "challenge_distinct_ta": challenge["challenge_distinct_ta"],
            "challenge_top_stream": challenge["challenge_top_stream"],
            "challenge_top_stream_count": challenge["challenge_top_stream_count"],
            "challenge_top_stream_share": challenge["challenge_top_stream_share"],
            "challenge_rssi_stdev": challenge["challenge_rssi_stdev"],
            "events": "+".join(events),
            "score": score,
            "severity": severity(score),
            "rolling_score": rolling_score(state),
            "packets": state["packets"],
            "alerts": state["alerts"],
            "baseline_alerts": state["baseline_alerts"],
            "monitor_alerts": state["monitor_alerts"],
            "beacon_ts": sample.get("beacon_ts"),
            "hw_rate": sample.get("hw_rate"),
            "retry": sample.get("retry"),
            "ra": sample.get("ra"),
            "ssid_hex": sample.get("ssid_hex"),
        }
    )


def write_probe_request_csv_row(writer, now, sample):
    """Probe requests and deauth/disassoc frames: recorded, never scored by the detection model."""
    row = {"wall_time": "{:.6f}".format(now), "frame_type": sample.get("frame_type") or "probe_req"}
    for name in ("bssid", "seq", "tsf", "frame_len", "rssi", "noise", "rx_ns", "ta", "hw_rate", "retry", "ra", "ssid_hex"):
        row[name] = sample.get(name)
    writer.writerow(row)


def write_probe_response_csv_row(writer, now, phase, bssid, sample, state, events, score, metrics):
    writer.writerow(
        {
            "wall_time": "{:.6f}".format(now),
            "phase": phase,
            "bssid": bssid,
            "frame_type": sample.get("frame_type") or "probe_resp",
            "seq": sample["seq"],
            "tsf": sample["tsf"],
            "frame_len": sample["frame_len"],
            "rssi": sample.get("rssi"),
            "noise": sample.get("noise"),
            "rx_ns": sample.get("rx_ns"),
            "ta": sample.get("ta") or "",
            "ie_hash": sample.get("ie_hash") or "",
            "capability": (
                "{:04x}".format(sample["capability"])
                if sample.get("capability") is not None
                else ""
            ),
            "beacon_interval": sample.get("beacon_interval"),
            "ie_count": sample.get("ie_count"),
            "vendor_ie_count": sample.get("vendor_ie_count"),
            "rsn": sample.get("rsn"),
            "ht_cap": sample.get("ht_cap"),
            "ht_info": sample.get("ht_info"),
            "challenge_response_count": metrics.get("challenge_response_count", 0),
            "challenge_distinct_fingerprints": metrics.get("challenge_distinct_fingerprints", 0),
            "challenge_distinct_ta": metrics.get("challenge_distinct_ta", 0),
            "challenge_top_stream": metrics.get("challenge_top_stream", ""),
            "challenge_top_stream_count": metrics.get("challenge_top_stream_count", 0),
            "challenge_top_stream_share": metrics.get("challenge_top_stream_share", ""),
            "challenge_rssi_stdev": metrics.get("challenge_rssi_stdev", ""),
            "events": "+".join(events),
            "score": score,
            "severity": severity(score),
            "rolling_score": rolling_score(state) if state else 0,
            "packets": state["packets"] if state else 0,
            "alerts": state["alerts"] if state else 0,
            "baseline_alerts": state["baseline_alerts"] if state else 0,
            "monitor_alerts": state["monitor_alerts"] if state else 0,
            "beacon_ts": sample.get("beacon_ts"),
            "hw_rate": sample.get("hw_rate"),
            "retry": sample.get("retry"),
            "ra": sample.get("ra"),
            "ssid_hex": sample.get("ssid_hex"),
        }
    )


def remember_frame(buffers, sample):
    """Keep recent frames per BSSID in the text form suspect.py reads from a CSV."""
    row = {"frame_type": sample.get("frame_type") or "beacon"}
    for name in ("bssid", "tsf", "beacon_ts", "beacon_interval", "seq", "ra", "ta", "retry", "rssi", "ssid_hex"):
        value = sample.get(name)
        row[name] = "" if value is None else str(value)
    buffers.setdefault(sample["bssid"], deque(maxlen=SUSPECT_FRAMES)).append(row)


def print_suspects(buffers):
    """Zero-day answer to "which one is it?". Output only: it does not change any detection score."""
    for bssid, rows in buffers.items():
        found = suspect.transmitters(rows, bssid)
        if len(found) < 2:
            continue
        index, _basis, why = suspect.judge(found)
        if index is None:
            text = "cannot tell which one is the attacker. {}".format(why)
        else:
            chosen = found[index]
            text = "SUSPECT is the transmitter at signal {:.0f}, running {:.0f} s: {}".format(
                median([int(f["row"]["rssi"]) for f in chosen["frames"] if f["row"]["rssi"]]) or 0,
                chosen["frames"][-1]["stamp"] / 1e6, why)
        print("[suspect] {}: {} transmitters; {}".format(bssid, len(found), text), flush=True)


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
        "[*] Alert cooldown: {}s, summary interval: {}s, baseline: {}s, zero_day: {}".format(
            args.alert_cooldown, args.summary_interval, args.baseline_seconds, args.zero_day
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

    first_packet_at = None
    last_summary = time.time()
    recent_frames = {}
    last_suspect = time.time()
    baseline_done_printed = False
    current_phase = "WAITING"

    try:
        while True:
            sample = parse_payload(sock.recv(65535))
            if not sample:
                continue
            if sample.get("frame_type") == "probe_req":
                if csv_writer and args.include_probe_responses:
                    write_probe_request_csv_row(csv_writer, time.time(), sample)
                    csv_handle.flush()
                continue
            if sample.get("frame_type") in ("deauth", "disassoc"):
                # Rare, so always recorded; suspect.py matches them to a transmitter by signal strength.
                if should_process_bssid(sample["bssid"], target_bssids, args):
                    if csv_writer:
                        write_probe_request_csv_row(csv_writer, time.time(), sample)
                        csv_handle.flush()
                    remember_frame(recent_frames, sample)
                continue
            if not should_process_frame(sample, args):
                continue

            bssid = sample["bssid"]
            if not should_process_bssid(bssid, target_bssids, args):
                continue

            seq = sample["seq"]
            tsf = sample["tsf"]
            frame_len = sample["frame_len"]
            now = time.time()
            remember_frame(recent_frames, sample)
            if now - last_suspect >= SUSPECT_EVERY_S:
                print_suspects(recent_frames)
                last_suspect = now
            if first_packet_at is None:
                first_packet_at = now
                if args.baseline_seconds > 0:
                    print(
                        "[phase] BASELINE started; observing legitimate AP for {}s".format(
                            args.baseline_seconds
                        ),
                        flush=True,
                    )
            phase = phase_for(now, first_packet_at, args)
            current_phase = phase
            if phase == "MONITOR" and args.baseline_seconds > 0 and not baseline_done_printed:
                print("[phase] MONITOR started; attack evidence is now counted", flush=True)
                baseline_done_printed = True

            if sample.get("frame_type") == "probe_resp":
                state = ap_data.get(bssid)
                score = 0
                events = []
                metrics = challenge_metrics(state)
                if state:
                    score, events, metrics = update_challenge_response_model(
                        state, sample, args
                    )
                    if events:
                        event_text = "+".join(events)
                        state["alerts"] += 1
                        if phase == "BASELINE":
                            state["baseline_alerts"] += 1
                        else:
                            state["monitor_alerts"] += 1
                        state["event_counts"][event_text] += 1
                        state["feature_counts"].update(events)
                        state["recent_scores"].append(score)
                        state["recent_feature_sets"].append(tuple(events))
                        maybe_print_event(
                            bssid,
                            state,
                            event_text,
                            score,
                            {
                                "delta_seq": 0,
                                "delta_tsf": 0,
                                "previous_len": state["last_len"],
                                "frame_len": frame_len,
                            },
                            args,
                            now,
                        )
                        if phase == "MONITOR":
                            maybe_print_verdict(bssid, state, args)
                if csv_writer and args.csv_mode == "all":
                    write_probe_response_csv_row(
                        csv_writer, now, phase, bssid, sample, state, events, score, metrics
                    )
                    csv_handle.flush()
                continue

            if bssid not in ap_data:
                ap_data[bssid] = {
                    "bssid": bssid,
                    "last_seq": seq,
                    "last_tsf": tsf,
                    "last_len": frame_len,
                    "baseline_len": frame_len,
                    "last_rssi": sample.get("rssi"),
                    "last_rx_ns": sample.get("rx_ns"),
                    "last_ie_hash": sample.get("ie_hash"),
                    "packets": 1,
                    "alerts": 0,
                    "baseline_alerts": 0,
                    "monitor_alerts": 0,
                    "recent_scores": deque(maxlen=args.score_window),
                    "recent_feature_sets": deque(maxlen=args.score_window),
                    "jitter_samples": deque(maxlen=args.jitter_window),
                    "clock_samples": deque(
                        [(sample["rx_ns"], tsf)] if sample.get("rx_ns") is not None else [],
                        maxlen=args.clock_window,
                    ),
                    "event_counts": Counter(),
                    "feature_counts": Counter(),
                    "ie_hash_counts": Counter(),
                    "dominant_ie_hash": None,
                    "baseline_ie_hash": None,
                    "baseline_clock_skews": deque(maxlen=args.clock_window),
                    "baseline_clock_skew_ppm": None,
                    "challenge_response_count": 0,
                    "challenge_fingerprint_counts": Counter(),
                    "challenge_ta_counts": Counter(),
                    "challenge_stream_matches": Counter(),
                    "challenge_last_match_distance": None,
                    "challenge_rssi_samples": deque(maxlen=args.challenge_rssi_window),
                    "streams": [],
                    "pending_events": defaultdict(lambda: {"count": 0}),
                    "last_print_by_event": {},
                    "verdict_printed": False,
                }
                assign_stream(ap_data[bssid], sample, phase, now, args)
                update_ie_hash_model(ap_data[bssid], sample.get("ie_hash"), phase, args)
                print("[new] {} baseline_len={}".format(bssid, frame_len), flush=True)
                continue

            state = ap_data[bssid]
            stream, stream_events, stream_cost = assign_stream(state, sample, phase, now, args)
            delta_seq = sequence_delta(seq, state["last_seq"])
            delta_tsf = abs(tsf - state["last_tsf"])
            previous_len = state["last_len"]
            score, events = score_events(delta_seq, delta_tsf, frame_len, previous_len, args)
            if stream and phase != "BASELINE" and (
                "SEQ_REPLAY_OR_REVERSAL" in events or "SEQ_LARGE_JUMP" in events
            ):
                stream["sequence_conflicts"] += 1
            optional_score, optional_events, metrics = score_optional_features(
                sample, state, delta_tsf, phase, args
            )
            score = min(score + optional_score, 100)
            events.extend(optional_events)
            if stream_events:
                events.extend(stream_events)
                score = min(score + args.stream_weight * len(stream_events), 100)
            if args.zero_day and phase == "MONITOR" and stream:
                rank_info = zero_day_rank_map(state, args).get(stream["id"])
                if (
                    rank_info
                    and rank_info["rank"] == 1
                    and rank_info["score"] >= args.stream_candidate_score
                ):
                    events.append("ZERO_DAY_ROGUE_CANDIDATE")
                    score = min(score + args.stream_candidate_weight, 100)
            metrics["stream_match_cost"] = "{:.3f}".format(stream_cost)

            state["packets"] += 1
            if events:
                event_text = "+".join(events)
                state["alerts"] += 1
                if phase == "BASELINE":
                    state["baseline_alerts"] += 1
                else:
                    state["monitor_alerts"] += 1
                state["event_counts"][event_text] += 1
                state["feature_counts"].update(events)
                state["recent_scores"].append(score)
                state["recent_feature_sets"].append(tuple(events))
                if phase != "BASELINE" or args.print_baseline_alerts:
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
                if phase == "MONITOR":
                    maybe_print_verdict(bssid, state, args)
            else:
                state["recent_scores"].append(0)
                state["recent_feature_sets"].append(tuple())

            if csv_writer and (args.csv_mode == "all" or events):
                write_csv_row(
                    csv_writer,
                    now,
                    phase,
                    bssid,
                    sample,
                    delta_seq,
                    delta_tsf,
                    metrics,
                    stream,
                    state,
                    events,
                    score,
                    args,
                )
                csv_handle.flush()

            state["last_seq"] = seq
            state["last_tsf"] = tsf
            state["last_len"] = frame_len
            state["last_rssi"] = sample.get("rssi")
            state["last_rx_ns"] = sample.get("rx_ns")
            state["last_ie_hash"] = sample.get("ie_hash")
            update_ie_hash_model(state, sample.get("ie_hash"), phase, args)

            if args.summary_interval > 0 and now - last_summary >= args.summary_interval:
                print_summary(ap_data, target_bssids, args, phase)
                last_summary = now

    except KeyboardInterrupt:
        print("\n[*] Detector stopped", flush=True)
        print("[final]", flush=True)
        print_summary(ap_data, target_bssids, args, current_phase)
        print_suspects(recent_frames)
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
        "--baseline-seconds",
        type=float,
        default=0.0,
        help="Seconds to treat as legitimate-only baseline before attack evidence is counted.",
    )
    parser.add_argument(
        "--zero-day",
        action="store_true",
        help="Treat all observed streams as first-contact candidates; do not assign baseline-like or likely-rogue roles from a trusted baseline.",
    )
    parser.add_argument(
        "--include-probe-responses",
        action="store_true",
        help="Include Probe Response management frames. Use this only for optional active challenge experiments.",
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
        "--jitter-us",
        type=float,
        default=50000.0,
        help="Per-packet TSF/RX-time jitter threshold in microseconds.",
    )
    parser.add_argument(
        "--jitter-stdev-us",
        type=float,
        default=25000.0,
        help="Rolling TSF/RX-time jitter standard deviation threshold.",
    )
    parser.add_argument(
        "--rssi-jump-db",
        type=int,
        default=12,
        help="RSSI swing threshold in dB between consecutive beacons.",
    )
    parser.add_argument(
        "--clock-rms-us",
        type=float,
        default=75000.0,
        help="Clock-fit RMS residual threshold in microseconds.",
    )
    parser.add_argument(
        "--clock-skew-ppm",
        type=float,
        default=2500.0,
        help="Clock skew shift threshold in ppm compared with the baseline phase.",
    )
    parser.add_argument(
        "--score-window",
        type=int,
        default=20,
        help="Number of recent packets used for rolling score summaries.",
    )
    parser.add_argument(
        "--jitter-window",
        type=int,
        default=30,
        help="Number of recent packets used for jitter variance.",
    )
    parser.add_argument(
        "--clock-window",
        type=int,
        default=40,
        help="Number of recent packets used for TSF/RX clock-fit residuals.",
    )
    parser.add_argument(
        "--min-clock-samples",
        type=int,
        default=10,
        help="Minimum samples before clock-fit and jitter variance are scored.",
    )
    parser.add_argument(
        "--min-print-score",
        type=int,
        default=45,
        help="Minimum per-packet score required for live alert printing.",
    )
    parser.add_argument(
        "--ie-hash-weight",
        type=int,
        default=35,
        help="Score contribution for IE hash changes.",
    )
    parser.add_argument(
        "--ie-hash-min-count",
        type=int,
        default=5,
        help="Samples required before an IE hash becomes the consistency reference.",
    )
    parser.add_argument(
        "--rssi-weight",
        type=int,
        default=10,
        help="Score contribution for RSSI swings.",
    )
    parser.add_argument(
        "--jitter-weight",
        type=int,
        default=20,
        help="Score contribution for TSF/RX jitter anomalies.",
    )
    parser.add_argument(
        "--clock-weight",
        type=int,
        default=20,
        help="Score contribution for clock-fit residual anomalies.",
    )
    parser.add_argument(
        "--max-streams",
        type=int,
        default=3,
        help="Maximum beacon source streams tracked per claimed BSSID.",
    )
    parser.add_argument(
        "--stream-min-packets",
        type=int,
        default=5,
        help="Monitor packets required before a new stream is labeled likely rogue.",
    )
    parser.add_argument(
        "--stream-seq-window",
        type=int,
        default=8,
        help="Expected maximum sequence-number delta inside one beacon stream.",
    )
    parser.add_argument(
        "--stream-new-cost",
        type=float,
        default=95.0,
        help="Match-cost threshold for creating a new beacon stream.",
    )
    parser.add_argument(
        "--stream-min-tsf-us",
        type=float,
        default=70000.0,
        help="Minimum expected TSF gap within one beacon stream.",
    )
    parser.add_argument(
        "--stream-max-tsf-us",
        type=float,
        default=150000.0,
        help="Maximum expected TSF gap within one beacon stream.",
    )
    parser.add_argument(
        "--stream-weight",
        type=int,
        default=20,
        help="Score contribution for new or likely rogue beacon stream evidence.",
    )
    parser.add_argument(
        "--stream-fingerprint-weight",
        type=int,
        default=25,
        help="Match-cost and ranking contribution for beacon fingerprint differences.",
    )
    parser.add_argument(
        "--stream-candidate-score",
        type=int,
        default=35,
        help="Zero-day stream score required before marking the top stream as a rogue candidate.",
    )
    parser.add_argument(
        "--stream-candidate-weight",
        type=int,
        default=30,
        help="Packet score contribution for ZERO_DAY_ROGUE_CANDIDATE evidence.",
    )
    parser.add_argument(
        "--stream-min-share",
        type=float,
        default=0.20,
        help="Packet share below which a zero-day stream is treated as a minority candidate.",
    )
    parser.add_argument(
        "--stream-rssi-stdev-db",
        type=float,
        default=8.0,
        help="Per-stream RSSI standard deviation threshold used in zero-day ranking.",
    )
    parser.add_argument(
        "--stream-clock-rms-us",
        type=float,
        default=50000.0,
        help="Per-stream clock-fit RMS threshold used in zero-day ranking.",
    )
    parser.add_argument(
        "--stream-clock-skew-delta-ppm",
        type=float,
        default=25.0,
        help="No-baseline stream clock-skew outlier threshold in ppm.",
    )
    parser.add_argument(
        "--challenge-min-responses",
        type=int,
        default=8,
        help="Probe Responses required before active-challenge evidence can score.",
    )
    parser.add_argument(
        "--challenge-min-fingerprint-count",
        type=int,
        default=3,
        help="Occurrences required before a Probe Response fingerprint is treated as stable.",
    )
    parser.add_argument(
        "--challenge-min-ta-count",
        type=int,
        default=3,
        help="Occurrences required before a Probe Response transmitter address is treated as stable.",
    )
    parser.add_argument(
        "--challenge-fingerprint-weight",
        type=int,
        default=20,
        help="Score contribution for multiple stable Probe Response fingerprints.",
    )
    parser.add_argument(
        "--challenge-ta-weight",
        type=int,
        default=25,
        help="Score contribution for multiple stable Probe Response transmitter addresses.",
    )
    parser.add_argument(
        "--challenge-rssi-weight",
        type=int,
        default=10,
        help="Score contribution for RSSI spread across active challenge responses.",
    )
    parser.add_argument(
        "--challenge-rssi-stdev-db",
        type=float,
        default=8.0,
        help="RSSI standard deviation threshold for active challenge response spread.",
    )
    parser.add_argument(
        "--challenge-rssi-window",
        type=int,
        default=50,
        help="Probe Response RSSI samples kept for active challenge scoring.",
    )
    parser.add_argument(
        "--challenge-stream-match-distance",
        type=int,
        default=2,
        help="Maximum fingerprint distance for matching a Probe Response to a beacon stream.",
    )
    parser.add_argument(
        "--challenge-stream-match-min-count",
        type=int,
        default=4,
        help="Probe Response matches required before active response stream support can score.",
    )
    parser.add_argument(
        "--challenge-stream-match-min-share",
        type=float,
        default=0.60,
        help="Minimum share of Probe Responses matching one stream before active support can score.",
    )
    parser.add_argument(
        "--challenge-stream-match-weight",
        type=int,
        default=15,
        help="Score contribution when active Probe Responses consistently match one stream.",
    )
    parser.add_argument(
        "--verdict-alerts",
        type=int,
        default=10,
        help="Monitor-phase alert count required before printing EVIL_TWIN_DETECTED.",
    )
    parser.add_argument(
        "--verdict-score",
        type=int,
        default=75,
        help="Rolling score required before printing EVIL_TWIN_DETECTED.",
    )
    parser.add_argument(
        "--print-baseline-alerts",
        action="store_true",
        help="Print baseline-phase alerts instead of only counting them.",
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
