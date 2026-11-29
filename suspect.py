#!/usr/bin/env python3
"""Which transmitter is the suspect? A zero-day rule: no baseline, only how the transmitters behave in one run.

The detector says that two transmitters share one identity. This step compares them:
  1. beacon timing   a transmitter whose beacons miss the interval it announces by more than 0.5 %
  2. repeat answers  a transmitter that sends probe responses again with the same sequence number and the
                     retry flag NOT set (a normal 802.11 retransmission sets that flag)
  3. extra names     a transmitter that answers probes under two or more network names, although it shares one BSSID
                     (an access point has one name per BSSID; "karma" attackers answer to whatever is asked)
  4. disconnects     a transmitter that sends deauthentication or disassociation frames under the shared BSSID.
                     These frames carry no timestamp, so each is matched to the transmitter with the nearest
                     signal strength, and only when the two transmitters' signals differ enough to tell apart.
A suspect is named only when exactly one transmitter shows such behaviour; otherwise the answer is "can't tell".
Running time is reported but never decides: it was right in 3 and wrong in 3 of the identical-hostapd pilot runs,
because it fails whenever the Evil Twin starts first.

usage: python3 suspect.py <detector.csv> <bssid>
       python3 suspect.py --score campaigns/<name> [...]      compare with ground truth
       python3 suspect.py --self-test
"""
import collections
import glob
import os
import statistics
import sys

from label_runs import SETTLE_SECONDS, find_csvs, read_meta, read_rows, wilson
from probe_profile import group_by_clock, number

MIN_BEACONS = 50          # fewer frames than this do not count as a transmitter
TIMING_TOLERANCE = 0.005  # share of the announced beacon interval
MIN_REPEATS = 3           # sequence numbers sent more than once without the retry flag
MIN_NAME_ANSWERS = 3      # answers before a network name counts, so one damaged frame cannot add a name
# Sequence numbers wrap after 4096 frames, so an equal number only means "sent again" when it follows closely.
REPEAT_WINDOW_US = 100000
MIN_TEARDOWNS = 3         # deauth/disassoc frames before a transmitter counts as disconnecting clients
MIN_SIGNAL_GAP = 4        # dB between the transmitters' median signals before frames are matched by signal
TEARDOWN = ("deauth", "disassoc")
TIME_UNIT_US = 1024


def transmitters(rows, bssid):
    frames = []
    for row in rows:
        rx, stamp = number(row, "tsf"), number(row, "beacon_ts")
        if rx is None or not stamp or row.get("bssid") != bssid or row.get("frame_type") == "probe_req":
            continue
        frames.append({"rx": rx, "offset": stamp - rx, "stamp": stamp, "row": row})
    found = []
    for group in group_by_clock(frames):
        beacons = [f for f in group if f["row"].get("frame_type") == "beacon"]
        if len(beacons) < MIN_BEACONS:
            continue
        step = statistics.median(b["stamp"] - a["stamp"] for a, b in zip(beacons, beacons[1:]))
        announced = number(beacons[0]["row"], "beacon_interval") * TIME_UNIT_US
        copies = collections.defaultdict(list)
        for f in group:
            if f["row"].get("frame_type") == "probe_resp" and number(f["row"], "retry") == 0:
                copies[(f["row"].get("seq"), f["row"].get("ra"))].append(f["rx"])
        names = collections.Counter(
            f["row"].get("ssid_hex") for f in group if f["row"].get("frame_type") == "probe_resp")
        found.append({
            "frames": group,
            "age_at_start_s": beacons[0]["stamp"] / 1e6,
            "interval_us": step,
            "timing_off": abs(step - announced) / announced > TIMING_TOLERANCE,
            "repeats": sum(1 for times in map(sorted, copies.values())
                           if any(b - a <= REPEAT_WINDOW_US for a, b in zip(times, times[1:]))),
            # Older CSVs have no ssid_hex column: they then count no names.
            "names": sum(1 for name, count in names.items() if name and count >= MIN_NAME_ANSWERS),
            "signal": statistics.median(number(b["row"], "rssi") or 0 for b in beacons),
            "teardowns": 0,
        })
    attribute_teardowns(rows, bssid, found)
    return found


def attribute_teardowns(rows, bssid, found):
    """Give each deauth/disassoc frame sent as the AP to the transmitter with the nearest median signal."""
    if len(found) < 2:
        return
    signals = sorted(t["signal"] for t in found)
    if min(b - a for a, b in zip(signals, signals[1:])) < MIN_SIGNAL_GAP:
        return  # too alike to say who sent them; the frames still count for the alarm elsewhere
    for row in rows:
        if row.get("frame_type") in TEARDOWN and row.get("bssid") == bssid and row.get("ta") == bssid:
            rssi = number(row, "rssi")
            if rssi is not None:
                min(found, key=lambda t: abs(t["signal"] - rssi))["teardowns"] += 1


def judge(found):
    """Return (suspect index or None, which evidence decided, explanation)."""
    if len(found) < 2:
        return None, "one transmitter", "Only one transmitter heard: nothing to compare."
    reasons = {}
    for index, t in enumerate(found):
        why = []
        if t["timing_off"]:
            why.append("beacons every {:.1f} ms, not the interval it announces".format(t["interval_us"] / 1000))
        if t["repeats"] >= MIN_REPEATS:
            why.append("repeated {} probe responses without the retry flag".format(t["repeats"]))
        if t["names"] >= 2:
            why.append("answered probes under {} different network names".format(t["names"]))
        if t["teardowns"] >= MIN_TEARDOWNS:
            why.append("sent {} disconnect frames to clients".format(t["teardowns"]))
        if why:
            reasons[index] = why
    if len(reasons) == 1:
        index, why = next(iter(reasons.items()))
        return index, "behaviour", "; ".join(why)
    if reasons:
        return None, "can't tell", "More than one transmitter behaves oddly."
    return None, "can't tell", "The transmitters behave alike."


def score_run(rows, bssid, cut):
    """Judge the beacons before the Evil Twin was stopped; the transmitter still heard afterwards is legitimate."""
    found = transmitters([r for r in rows if float(r["wall_time"]) < cut], bssid)
    index, basis, _ = judge(found)
    if len(found) < 2:
        return "invalid", basis
    after = [r for r in rows if r.get("frame_type") == "beacon" and float(r["wall_time"]) >= cut + SETTLE_SECONDS]
    # Match each transmitter's clock offset against the beacons heard after the stop.
    late = collections.Counter()
    for row in after:
        offset = number(row, "beacon_ts") - number(row, "tsf")
        nearest = min(range(len(found)), key=lambda i: abs(found[i]["frames"][-1]["offset"] - offset))
        late[nearest] += 1
    if sum(late.values()) < 20 or late.most_common(1)[0][1] < 0.95 * sum(late.values()):
        return "invalid", basis
    if index is None:
        return "can't tell", basis
    return ("wrong" if index == late.most_common(1)[0][0] else "right"), basis


def score(campaigns):
    totals = collections.defaultdict(collections.Counter)
    print("| Campaign | Run | Start order | Evil AP tool | Decided by | Result |")
    print("| --- | --- | --- | --- | --- | --- |")
    for campaign in campaigns:
        for folder in sorted(glob.glob(os.path.join(campaign, "r[0-9]*_*"))):
            csvs, metas = find_csvs(folder), glob.glob(os.path.join(folder, "*.meta.txt"))
            if len(csvs) != 1 or len(metas) != 1:
                continue
            meta = read_meta(metas[0])
            if "evil_stopped_at" not in meta:
                continue  # controls have a single transmitter and nothing to choose between
            result, basis = score_run(read_rows(csvs[0]), meta["good_bssid"], float(meta["evil_stopped_at"]))
            tool = meta.get("evil_tool")
            print("| {} | {} | {} | {} | {} | {} |".format(
                os.path.basename(campaign.rstrip("/\\")), os.path.basename(folder)[:4], meta.get("start_order"), tool, basis, result))
            totals[tool][result] += 1
    print()
    for tool, outcome in sorted(totals.items()):
        named = outcome["right"] + outcome["wrong"]
        print("{}: right {}, wrong {}, can't tell {}, invalid {} | right when it named one: {}".format(
            tool, outcome["right"], outcome["wrong"], outcome["can't tell"], outcome["invalid"], wilson(outcome["right"], named)))


def self_test():
    def radio(start_us, step_us, seconds=20, offset=0):
        return [{"frame_type": "beacon", "tsf": str(offset + i * step_us), "beacon_ts": str(start_us + i * step_us),
                 "bssid": "x", "beacon_interval": "100", "wall_time": str((offset + i * step_us) / 1e6)}
                for i in range(int(seconds * 1e6 / step_us))]

    def answers(start_us, seqs, retry="0"):
        return [{"frame_type": "probe_resp", "tsf": str(10**6 + 5000 + n), "beacon_ts": str(start_us + 10**6 + 5000 + n),
                 "bssid": "x", "seq": str(seq), "ra": "c", "retry": retry, "wall_time": "1.0"} for n, seq in enumerate(seqs)]

    def named(start_us, names):
        return [dict(row, ssid_hex=name) for row, name in zip(answers(start_us, range(100, 100 + len(names))), names)]

    def run(*parts):
        rows = sorted((r for part in parts for r in part), key=lambda r: int(r["tsf"]))
        found = transmitters(rows, "x")
        index, basis, _ = judge(found)
        return (None if index is None else round(found[index]["age_at_start_s"])), basis

    old, new = radio(10**9, 102400), radio(5 * 10**7, 102400, offset=50000)
    assert run(old, new) == (None, "can't tell")  # a different running time alone never names a suspect
    # Software timing: the long-running one is the suspect, whatever the running times say.
    assert run(radio(10**9, 100400), new) == (1000, "behaviour")
    repeated = [1, 1, 1, 2, 2, 2, 3, 3, 3]
    assert run(old, new, answers(10**9, repeated)) == (1000, "behaviour")
    assert run(old, new, answers(10**9, repeated, retry="1")) == (None, "can't tell")  # normal retransmissions
    assert run(old, new, answers(10**9, [1, 1, 2, 3, 4])) == (None, "can't tell")      # a single repeat
    later = [dict(row, tsf=str(int(row["tsf"]) + 10**7), beacon_ts=str(int(row["beacon_ts"]) + 10**7))
             for row in answers(10**9, [1, 2, 3])]
    assert run(old, new, answers(10**9, [1, 2, 3]), later) == (None, "can't tell")      # numbers reused after wrapping
    assert run(old, new, named(10**9, ["aa"] * 3 + ["bb"] * 3)) == (1000, "behaviour")   # answers to a made-up name
    assert run(old, new, named(10**9, ["aa"] * 6)) == (None, "can't tell")               # one name
    assert run(old, new, named(10**9, ["aa"] * 5 + ["bb"])) == (None, "can't tell")      # one stray answer
    def loud(rows, rssi):
        return [dict(row, rssi=str(rssi)) for row in rows]

    def kicks(rssi, ta="x", count=3):
        return [{"frame_type": "deauth", "tsf": str(2 * 10**6 + n), "beacon_ts": "0", "bssid": "x", "ta": ta,
                 "ra": "c", "rssi": str(rssi), "wall_time": "2.0"} for n in range(count)]

    near, far = loud(old, 55), loud(new, 40)
    assert run(near, far, kicks(54)) == (1000, "behaviour")                           # disconnects, matched by signal
    assert run(near, far, kicks(54, count=2)) == (None, "can't tell")                 # too few
    assert run(near, far, kicks(54, ta="c")) == (None, "can't tell")                  # sent by a client, not as the AP
    assert run(near, loud(new, 53), kicks(54)) == (None, "can't tell")                # signals too alike to attribute
    assert run(old) == (None, "one transmitter")
    assert run(radio(10**9, 100400), radio(5 * 10**7, 100400, offset=50000)) == (None, "can't tell")
    # Scoring: B stops at t=20 s, A continues, so naming B is right.
    a, b = radio(10**9, 102400, seconds=30), radio(5 * 10**7, 100400, offset=50000)
    rows = sorted(a + b, key=lambda r: int(r["tsf"]))
    assert score_run(rows, "x", 20.1) == ("right", "behaviour")
    print("self-test passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) > 2 and sys.argv[1] == "--score":
        score(sys.argv[2:])
    elif len(sys.argv) == 3:
        seen = transmitters(read_rows(sys.argv[1]), sys.argv[2].lower())
        chosen, decided_by, text = judge(seen)
        for number_, t in enumerate(seen, 1):
            print("Transmitter {}: running {:.1f} s when first heard, beacon every {:.1f} ms, repeated answers {}, names answered {}".format(
                number_, t["age_at_start_s"], t["interval_us"] / 1000, t["repeats"], t["names"]))
        print("Suspect: {} ({}). {}".format("none" if chosen is None else "transmitter {}".format(chosen + 1), decided_by, text))
    else:
        sys.exit(__doc__)
