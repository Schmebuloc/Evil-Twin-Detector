# R2lab testbed results, 28-29 November 2026

## Question

Two access points are on air with the same SSID and BSSID. With **no baseline** (the detector has never seen
either one before), can the system notice this, and can it say which one is the Evil Twin?

## Short answer

| | Result (95 % Wilson interval) |
| --- | --- |
| Attack noticed (at least one rogue-candidate alert) | 37 of 37 attack runs (91-100 %) |
| False alarms in good-AP-only runs | 0 of 5 |
| `airbase-ng` Evil Twin named correctly by `suspect.py` | 22 of 22 (85-100 %) |
| of which on runs not examined before the rules were fixed | 13 of 13 (77-100 %) |
| Identical `hostapd` Evil Twin | no suspect named: "cannot tell" in 15 of 15 |
| Real AP accused by `suspect.py` | never |
| Older sequence-counter ranking named the Evil Twin | 10 of 37 (15-43 %) |

So: the system detects both attackers. It identifies a **software** Evil Twin (`airbase-ng`) from its behaviour. It
**cannot** identify an identical copy built with the same software and hardware, and says so.

## Setup

- [R2lab](https://r2lab.inria.fr), Inria Sophia Antipolis: shielded room, Atheros AR93xx cards, channel 6 (2.4 GHz),
  open network `Iliadis`.
- Ubuntu 20.04 image `u20.04-quectel`, kernel `5.4.0-73`, modified `ath9k` module built on the detector node.
- Real AP: `hostapd`. Evil Twin: `hostapd` or `airbase-ng`, cloning the real AP's BSSID.
- Each attack run: 120 s capture (live demo: 100 s), then the Evil Twin is switched off for 15 s.
- **Ground truth:** the transmitter still heard after the switch-off is the real AP. This label does not use any
  feature that either method decides with.

## How a suspect is named

Transmitters are first separated by their own clocks (timestamp inside the frame minus receive time). A suspect is
named only if exactly one transmitter:

1. sends beacons more than 0.5 % off the interval it announces, or
2. sends at least 3 probe responses again with the same sequence number **without** the 802.11 retry flag.

Observed: `hostapd` transmitters kept the announced 102.4 ms (one had a median of 102.3 ms, within tolerance).
`airbase-ng` with default settings sent every 100.3-100.7 ms. In probing runs it also repeated its answers to
wildcard probes.

## Runs

Node roles are real AP / Evil Twin / detector. "Probing" means a fourth node (`fit05`) sent probe requests.

| Folder | Nodes | Probing | Valid attacks | `airbase-ng` right | `hostapd` cannot tell | Controls (alarms) | Older ranking right |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `first_run` | fit01/fit03/fit02 | no | 1 | - | 1 of 1 | - | 0 of 1 |
| `pilot` | fit01/fit03/fit02 | no | 6 | 3 of 3 | 3 of 3 | 1 (0) | 2 of 6 |
| `pilot_swap` | fit03/fit01/fit02 | no | 5 | 3 of 3 | 2 of 2 | 1 (0) | 0 of 5 |
| `pilot_probe` | fit01/fit03/fit02 | yes | 6 | 3 of 3 | 3 of 3 | 1 (0) | 2 of 6 |
| `probe_swap` | fit03/fit01/fit02 | yes | 12 | 6 of 6 | 6 of 6 | 2 (0) | 4 of 12 |
| `tuned` (`airbase-ng -I 102`) | fit01/fit03/fit02 | yes | 6 | 6 of 6 | - | - | 2 of 6 |
| `live_demo` | fit01/fit03/fit02 | yes | 1 | 1 of 1 | - | - | 0 of 1 |

Attack runs cover three start orders (real AP first, Evil Twin first, together).

**Live demo.** With the Evil Twin started first, the running detector printed a `[suspect]` line naming it, from the
first report until the end. See `live_demo/detector.log`.

## How the rules were chosen

They were **not** fixed in advance of all data.

1. The timing rule and its threshold were chosen after looking at `pilot`.
2. The repeated-response rule was chosen after looking at the first three runs of `pilot_probe`.
3. An earlier "the one running for less time is the suspect" hint was removed after `pilot`, `pilot_swap` and
   `pilot_probe`: on identical `hostapd` copies it is wrong whenever the Evil Twin starts first. On `probe_swap`
   the earlier version, run unchanged, got 2 right and 2 wrong with that hint.

`probe_swap`, `tuned` and `live_demo` had not been examined when the two behaviour rules were fixed.

For `tuned`, the prediction beforehand was that the timing rule might fail. It did not: with `-I 102`, `airbase-ng`
announced an interval of 102 time units (104.4 ms) but sent about every 102.2-102.4 ms.

## Excluded run

`pilot_swap` run `r001` is invalid: the two APs used different BSSIDs. The script had read an address left on the
interface from the node's earlier role as Evil Twin. `master.sh` now reads the card's permanent address and checks
the real AP uses it.

## Limits

- One testbed, a shielded room without outside interference, one channel, an open network, almost no client traffic.
- Two attack tools. An attacker that keeps its announced beacon interval and sets the retry flag correctly would not
  be identified by these rules. Other tools and real hardware access points are untested.
- Only five short good-AP-only runs (about 10 minutes), so the false alarm rate is poorly measured.
- Small samples; runs from one session on neighbouring nodes are not fully independent.
- Naming a suspect is separate from the alarm: the older ranking in the detector output is unreliable.

## Reproduce

From the repository root (Python 3, no packages needed):

```bash
base=evidence/r2lab_2026_11_29
python3 suspect.py --score $base/pilot $base/pilot_swap $base/pilot_probe $base/probe_swap $base/tuned
python3 label_runs.py $base/probe_swap          # alarm and older ranking, per campaign
python3 suspect.py $base/live_demo/detector.csv.gz 7c:c3:a1:a2:67:f5
python3 suspect.py $base/first_run/detector.csv.gz 7c:c3:a1:a2:67:f5
```

`SHA256SUMS.txt` lists the checksum of every data file.

## Acknowledgment

We would like to thank the FIT R2lab team from Inria, Sophia Antipolis, for their help in using the FIT-R2lab
testbed (https://fit-r2lab.inria.fr/).
