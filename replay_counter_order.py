#!/usr/bin/env python3
"""Replay a recorded detector CSV through Live_Detector.detect(), changing only the sequence counters.

Shows how far the zero-day "which stream is the rogue" ranking depends on which radio's 802.11 sequence
counter is ahead. No hardware needed: the Netlink socket is faked and the recorded wall times are reused.
Only beacon rows are replayed. "Radio 0/1" are the two streams the original recording separated.

usage: python3 replay_counter_order.py <run.csv>
June example: evidence/active_180_r1/active_attack_180_r1_node072_node088.csv (radio 0 is about 25 ahead of
radio 1; radio 1 is taken to be the evil twin from the start order and counters, not from an independent record).
"""
import collections
import contextlib
import csv
import io
import os
import socket
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import Live_Detector as detector  # noqa: E402

# name -> sequence number offset added per original radio. Nothing else is modified.
VARIANTS = [
    ("A: as recorded", {}),
    ("B: radio 1 +50", {"1": 50}),
    ("C: radio 0 +1500", {"0": 1500}),
    ("D: radio 1 +1500", {"1": 1500}),
]


def message(row, seq):
    pairs = [("BSSID", row["bssid"]), ("TA", row["ta"]), ("FTYPE", "BEACON"), ("SEQ", seq),
             ("TSF", row["tsf"]), ("LEN", row["frame_len"]), ("RSSI", row["rssi"]),
             ("NOISE", row["noise"]), ("RXNS", row["rx_ns"]), ("IEHASH", row["ie_hash"]),
             ("CAP", row["capability"]), ("BI", row["beacon_interval"]),
             ("IECOUNT", row["ie_count"]), ("VENDORIES", row["vendor_ie_count"]),
             ("RSN", row["rsn"]), ("HTCAP", row["ht_cap"]), ("HTINFO", row["ht_info"])]
    body = ",".join("{}:{}".format(k, v) for k, v in pairs).encode() + b"\0"
    return struct.pack("=LHHLL", 16 + len(body), 3, 0, 0, 0) + body


def replay(rows, name, offsets, out_csv):
    clock = [float(rows[0]["wall_time"])]
    feed = iter(rows)

    class FakeSocket:
        def __init__(self, *args):
            pass

        def bind(self, address):
            pass

        def recv(self, size):
            row = next(feed, None)
            if row is None:
                raise KeyboardInterrupt  # the detector's normal way to stop
            clock[0] = float(row["wall_time"])
            return message(row, (int(row["seq"]) + offsets.get(row["stream_id"], 0)) % 4096)

    socket.AF_NETLINK = getattr(socket, "AF_NETLINK", 16)
    socket.socket = FakeSocket
    detector.time.time = lambda: clock[0]
    args = detector.build_parser().parse_args(
        ["--zero-day", "--target-bssid", rows[0]["bssid"], "--csv", out_csv, "--csv-mode", "all",
         "--baseline-seconds", "0", "--summary-interval", "0"])
    with contextlib.redirect_stdout(io.StringIO()):
        detector.detect(args)

    with open(out_csv, newline="") as handle:
        out = list(csv.DictReader(handle))
    # The detector writes one row per beacon, except for the first beacon of a BSSID.
    paired = list(zip(rows[len(rows) - len(out):], out))
    owner = collections.defaultdict(collections.Counter)
    candidates = collections.Counter()
    reversals = collections.Counter()
    for original, new in paired:
        owner[new["stream_id"]][original["stream_id"]] += 1
        if "ZERO_DAY_ROGUE_CANDIDATE" in new["events"]:
            candidates[original["stream_id"]] += 1
        if "SEQ_REPLAY_OR_REVERSAL" in new["events"]:
            reversals[original["stream_id"]] += 1
    last = {new["stream_id"]: new for _, new in paired}
    print("== {}: {} beacons".format(name, len(paired)))
    for stream, row in sorted(last.items()):
        radio, count = owner[stream].most_common(1)[0]
        print("   detector stream {} = radio {} ({:.1f}% pure): final rank {} score {} {}".format(
            stream, radio, 100.0 * count / sum(owner[stream].values()),
            row["stream_rogue_rank"] or "-", row["stream_rogue_score"] or "-", row["stream_rogue_reasons"]))
    print("   reversal alerts by radio: {} | rogue-candidate alerts by radio: {}".format(
        dict(reversals), dict(candidates)))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], newline="") as handle:
        rows = [r for r in csv.DictReader(handle) if r["frame_type"] == "beacon"]
    two_radios = len({r["stream_id"] for r in rows}) > 1
    with tempfile.TemporaryDirectory() as tmp:
        for index, (name, offsets) in enumerate(VARIANTS if two_radios else VARIANTS[:1]):
            replay(rows, name, offsets, os.path.join(tmp, "{}.csv".format(index)))


if __name__ == "__main__":
    main()
