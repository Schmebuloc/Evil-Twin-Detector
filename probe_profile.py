#!/usr/bin/env python3
"""Per-transmitter profile of one run: who is sending under this BSSID, and how does each one behave?

Transmitters are separated by their own clocks: (timestamp inside the frame) minus (our receive time) stays
nearly constant for one radio and differs between radios, whatever their sequence counters do. The same
value tells which radio sent each probe response. Needs a CSV with the beacon_ts column (new driver), and
probe requests (ACTIVE_CHALLENGE=1) for the answer statistics. It describes; it does not accuse.

usage: python3 probe_profile.py <detector.csv> [bssid]      |      python3 probe_profile.py --self-test
"""
import collections
import csv
import statistics
import sys

TOLERANCE_US = 1000        # offset change allowed between two frames of one radio ...
DRIFT = 200e-6             # ... plus this much per microsecond elapsed (clock difference)
ANSWER_WINDOW_US = 200000  # a response counts as the answer to a request at most this old
MIN_FRAMES = 5             # smaller groups are reported together as erratic timestamps


def number(row, name):
    try:
        return int(row.get(name) or "")
    except ValueError:
        return None


def group_by_clock(frames):
    groups = []
    for frame in frames:
        best = None
        for group in groups:
            error = abs(frame["offset"] - group[-1]["offset"])
            if error <= TOLERANCE_US + DRIFT * abs(frame["rx"] - group[-1]["rx"]) and (best is None or error < best[0]):
                best = (error, group)
        if best:
            best[1].append(frame)
        else:
            groups.append([frame])
    return groups


def slope(points):
    mean_x = statistics.mean(x for x, _ in points)
    mean_y = statistics.mean(y for _, y in points)
    spread = sum((x - mean_x) ** 2 for x, _ in points)
    return sum((x - mean_x) * (y - mean_y) for x, y in points) / spread if spread else 0.0


def profile(rows, bssid=None):
    frames, requests, name_hex = [], [], collections.Counter()
    for row in rows:
        kind, rx = row.get("frame_type"), number(row, "tsf")
        if rx is None:
            continue
        if kind == "probe_req":
            requests.append({"rx": rx, "client": row.get("ta"), "ssid": row.get("ssid_hex") or ""})
            continue
        stamp = number(row, "beacon_ts")
        if not stamp or (bssid and row.get("bssid") != bssid):
            continue
        frames.append({"rx": rx, "offset": stamp - rx, "stamp": stamp, "kind": kind, "row": row})
        if kind == "beacon" and row.get("ssid_hex"):
            name_hex[row["ssid_hex"]] += 1
    network = name_hex.most_common(1)[0][0] if name_hex else None

    result = {"transmitters": [], "erratic_frames": 0, "requests": collections.Counter()}
    for request in requests:
        request["type"] = "any" if not request["ssid"] else "named" if request["ssid"] == network else "made-up"
        result["requests"][request["type"]] += 1

    for group in group_by_clock(frames):
        if len(group) < MIN_FRAMES:
            result["erratic_frames"] += len(group)
            continue
        beacons = [f for f in group if f["kind"] == "beacon"]
        points = [(f["rx"], f["offset"]) for f in group]
        gradient = slope(points)
        mean_x = statistics.mean(x for x, _ in points)
        mean_y = statistics.mean(y for _, y in points)
        residuals = [y - (mean_y + gradient * (x - mean_x)) for x, y in points]
        delays = collections.defaultdict(list)
        for response in (f for f in group if f["kind"] == "probe_resp"):
            asked = [r for r in requests if r["client"] == response["row"].get("ra")
                     and 0 <= response["rx"] - r["rx"] <= ANSWER_WINDOW_US]
            if asked:
                latest = max(asked, key=lambda r: r["rx"])
                delays[latest["type"]].append((id(latest), (response["rx"] - latest["rx"]) / 1000.0))
        result["transmitters"].append({
            "beacons": len(beacons),
            "responses": len(group) - len(beacons),
            "uptime_s": group[-1]["stamp"] / 1e6,
            "clock_vs_detector_ppm": gradient * 1e6,
            "timestamp_noise_us": statistics.pstdev(residuals),
            "rssi": statistics.median([number(f["row"], "rssi") or 0 for f in group]),
            "rates": dict(collections.Counter(f["row"].get("hw_rate") for f in group)),
            "retry_share": sum(number(f["row"], "retry") or 0 for f in group) / len(group),
            "beacon_contents": len({f["row"].get("ie_hash") for f in beacons}),
            # answered requests, and median delay to the first response, per request type
            "answers": {kind: (len({key for key, _ in values}),
                               statistics.median([min(d for k, d in values if k == key) for key in {k for k, _ in values}]))
                        for kind, values in delays.items()},
        })
    result["transmitters"].sort(key=lambda t: -t["uptime_s"])
    return result


def show(result):
    print("Probe requests heard:", dict(result["requests"]) or "none")
    print("Transmitters told apart by their clocks: {} (longest running first)".format(len(result["transmitters"])))
    for index, t in enumerate(result["transmitters"], 1):
        print("\nTransmitter {}: {} beacons, {} probe responses".format(index, t["beacons"], t["responses"]))
        print("  uptime {:.1f} s | clock {:+.2f} ppm against detector | timestamp noise {:.1f} us".format(
            t["uptime_s"], t["clock_vs_detector_ppm"], t["timestamp_noise_us"]))
        print("  median RSSI {} | rate codes {} | resent {:.1%} | distinct beacon contents {}".format(
            t["rssi"], t["rates"], t["retry_share"], t["beacon_contents"]))
        for kind, total in sorted(result["requests"].items()):
            answered, delay = t["answers"].get(kind, (0, None))
            print("  answered {}/{} '{}' requests{}".format(
                answered, total, kind, "" if delay is None else ", median {:.2f} ms".format(delay)))
    if result["erratic_frames"]:
        print("\n{} frames had timestamps that fit no steady clock.".format(result["erratic_frames"]))


def self_test():
    rows = []
    # Two radios: A up for 1000 s, B for 20 s, clocks 30 ppm apart. Interleaved beacons every 102.4 ms.
    for i in range(300):
        for rx, start, drift in ((i * 102400, 10**9, 10e-6), (i * 102400 + 50000, 2 * 10**7, -20e-6)):
            rows.append({"frame_type": "beacon", "tsf": str(rx), "beacon_ts": str(int(start + rx * (1 + drift))),
                         "ssid_hex": "aa", "bssid": "x", "rssi": "40"})
    for i, ssid in enumerate(["aa", "", "bb"] * 5):
        rx = 1000000 + i * 1000000
        rows.append({"frame_type": "probe_req", "tsf": str(rx), "ta": "client", "ssid_hex": ssid})
        answerers = [(2 * 10**7, -20e-6, 3000)] + ([(10**9, 10e-6, 1000)] if ssid != "bb" else [])
        for start, drift, delay in answerers:
            rows.append({"frame_type": "probe_resp", "tsf": str(rx + delay), "ra": "client", "bssid": "x",
                         "beacon_ts": str(int(start + (rx + delay) * (1 + drift)))})
    rows.sort(key=lambda r: int(r["tsf"]))
    result = profile(rows)
    old, new = result["transmitters"]
    assert result["requests"] == {"named": 5, "any": 5, "made-up": 5}
    assert (old["beacons"], new["beacons"], old["responses"], new["responses"]) == (300, 300, 10, 15)
    assert abs(old["clock_vs_detector_ppm"] - 10) < 0.5 and abs(new["clock_vs_detector_ppm"] + 20) < 0.5
    assert old["answers"]["named"] == (5, 1.0) and "made-up" not in old["answers"]
    assert new["answers"]["made-up"] == (5, 3.0) and result["erratic_frames"] == 0
    assert profile([{"frame_type": "beacon", "tsf": "1"}])["transmitters"] == []  # old CSV: no beacon_ts
    print("self-test passed")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if sys.argv[1] == "--self-test":
        self_test()
    else:
        with open(sys.argv[1], newline="") as handle:
            output = profile(list(csv.DictReader(handle)), sys.argv[2] if len(sys.argv) > 2 else None)
        if not output["transmitters"] and not output["erratic_frames"]:
            sys.exit("No frames with beacon_ts: this CSV was recorded with the older driver.")
        show(output)
