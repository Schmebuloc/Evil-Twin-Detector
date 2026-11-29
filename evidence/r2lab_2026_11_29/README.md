# R2lab testbed results, 28-29 November 2026

## Question

Two access points are on air with the same SSID and BSSID. With **no baseline** (the detector has never seen
either one before), can the system notice this, and can it say which one is the Evil Twin?

## Short answer

| | Result (95 % Wilson interval) |
| --- | --- |
| Attack noticed (at least one rogue-candidate alert) | 114 of 114 attack runs (97-100 %) |
| False alarms in good-AP-only runs | 0 of 19 (0-17 %), about 153 minutes in total |
| `airbase-ng` Evil Twin named correctly by `suspect.py` | 49 of 49 (93-100 %) |
| of which on runs not examined before rules 1 and 2 were fixed | 40 of 40 (91-100 %) |
| `hostapd-mana` Evil Twin (correct timing, answers any name) named correctly | 13 of 13 (77-100 %) |
| Identical `hostapd` Evil Twin | no suspect named: "cannot tell" in 52 of 52 |
| Real AP accused by `suspect.py` | never, also not in the good-AP-only runs |
| Older sequence-counter ranking named the Evil Twin | 31 of 114 (20-36 %) |

So: the system detects all three attackers. It identifies a **software** Evil Twin (`airbase-ng`, `hostapd-mana`)
from its behaviour. It **cannot** identify an identical copy built with the same software and hardware, and says so.

## Setup

- [R2lab](https://r2lab.inria.fr), Inria Sophia Antipolis: shielded room, Atheros AR93xx cards, channel 6 (2.4 GHz),
  open network `Iliadis`.
- Ubuntu 20.04 image `u20.04-quectel`, kernel `5.4.0-73`, modified `ath9k` module built on the detector node.
- Real AP: `hostapd`. Evil Twin: `hostapd`, `airbase-ng` or `hostapd-mana` (pinned commit, `enable_mana=1`,
  `mana_loud=0`, built by `setup_evil_mana.sh`), cloning the real AP's BSSID.
- Each attack run: 120 s capture (live demo: 100 s, `long_hostapd`: 480 s), then the Evil Twin is switched off for
  15 s.
- **Ground truth:** the transmitter still heard after the switch-off is the real AP. This label does not use any
  feature that either method decides with.

## How a suspect is named

Transmitters are first separated by their own clocks (timestamp inside the frame minus receive time). A suspect is
named only if exactly one transmitter:

1. sends beacons more than 0.5 % off the interval it announces,
2. sends at least 3 probe responses again with the same sequence number, within 0.1 s, **without** the 802.11
   retry flag,
3. answers probes under two or more network names (each with at least 3 answers), or
4. sends at least 3 deauthentication or disassociation frames as the access point. These frames have no timestamp,
   so each is given to the transmitter with the nearest signal strength, and only if the two transmitters' signals
   differ by at least 4 dB.

Observed: `hostapd` transmitters kept the announced 102.4 ms (one had a median of 102.3 ms, within tolerance).
`airbase-ng` with default settings sent every 100.3-100.7 ms. In probing runs it also repeated its answers to
wildcard probes, 1-5 ms apart. With `-P` it also answered the made-up network name the prober asked for, 20 times
per run; `hostapd` never did. `hostapd-mana` kept the announced 102.4 ms and never repeated an answer, so only
rule 3 fired on it. Rule 4 never decided a run (see `disconnect_check` below).

## Runs

Node roles are real AP / Evil Twin / detector. "Probing" means a fourth node (`fit05`, or `fit09` with `fit12` as the
detector) sent probe requests.

| Folder | Nodes | Probing | Valid attacks | Named right | `hostapd` cannot tell | Controls (alarms) | Older ranking right |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `first_run` | fit01/fit03/fit02 | no | 1 | - | 1 of 1 | - | 0 of 1 |
| `pilot` | fit01/fit03/fit02 | no | 6 | 3 of 3 | 3 of 3 | 1 (0) | 2 of 6 |
| `pilot_swap` | fit03/fit01/fit02 | no | 5 | 3 of 3 | 2 of 2 | 1 (0) | 0 of 5 |
| `pilot_probe` | fit01/fit03/fit02 | yes | 6 | 3 of 3 | 3 of 3 | 1 (0) | 2 of 6 |
| `probe_swap` | fit03/fit01/fit02 | yes | 12 | 6 of 6 | 6 of 6 | 2 (0) | 4 of 12 |
| `tuned` (`airbase-ng -I 102`) | fit01/fit03/fit02 | yes | 6 | 6 of 6 | - | - | 2 of 6 |
| `live_demo` | fit01/fit03/fit02 | yes | 1 | 1 of 1 | - | - | 0 of 1 |
| `newplace` | fit07/fit22/fit12 | yes | 12 | 6 of 6 | 6 of 6 | 3 (0) | 4 of 12 |
| `karma` (`airbase-ng -P`) | fit01/fit03/fit02 | yes | 6 | 6 of 6 | - | - | 0 of 6 |
| `quiet` (2 x 20 min) | fit01/-/fit02 | yes | - | - | - | 2 (0) | - |
| `karma_fresh` (`airbase-ng -P`) | fit01/fit03/fit02 | yes | 12 | 6 of 6 | 6 of 6 | - | 3 of 12 |
| `long_hostapd` (8 min) | fit01/fit03/fit02 | yes | 1 | - | 1 of 1 | - | 0 of 1 |
| `disconnect_check` | fit01/fit03/fit02 | yes | 3 | - | 3 of 3 | 1 (0) | 2 of 3 |
| `quiet_disconnect` (20 min) | fit01/-/fit02 | yes | - | - | - | 1 (0) | - |
| `karma_newplace` (`airbase-ng -P`) | fit07/fit22/fit12 | yes | 12 | 6 of 6 | 6 of 6 | 2 (0) | 3 of 12 |
| `karma_newswap` (`airbase-ng -P`) | fit22/fit07/fit12 | yes | 6 | 3 of 3 | 3 of 3 | - | 1 of 6 |
| `mana_test` (`hostapd-mana`) | fit01/fit03/fit02 | yes | 10 | 4 of 4 | 6 of 6 | 1 (0) | 2 of 10 |
| `quiet_newplace` (25 min) | fit07/-/fit12 | yes | - | - | - | 1 (0) | - |
| `mana_newplace` (`hostapd-mana`) | fit07/fit22/fit12 | yes | 11 | 5 of 5 | 6 of 6 | 1 (0) | 5 of 11 |
| `mana_more` (`hostapd-mana`) | fit01/fit03/fit02 | yes | 4 | 4 of 4 | - | 1 (0) | 1 of 4 |
| `quiet_40min` (40 min) | fit07/-/fit12 | yes | - | - | - | 1 (0) | - |

Attack runs cover three start orders (real AP first, Evil Twin first, together). Four runs failed on the testbed
and are listed only in each campaign's `runs.tsv`: two setup steps on a node, and the prober `fit05` stopping to
respond in `mana_more`. No failed run is counted above.

**Live demo.** With the Evil Twin started first, the running detector printed a `[suspect]` line naming it, from the
first report until the end. See `live_demo/detector.log`.

**New positions (`newplace`).** Four other nodes elsewhere in the room. Every live `[suspect]` line in the
`airbase-ng` runs named the Evil Twin.

**Network names (`karma`, `karma_fresh`, `karma_newplace`, `karma_newswap`).** Rule 3 fired on the Evil Twin in all
21 `airbase-ng -P` runs and on no other transmitter. In these runs `airbase-ng` also broke rules 1 and 2, so they do
not show that rule 3 works on its own.

**An attacker with correct timing (`mana_test`, `mana_newplace`, `mana_more`).** `hostapd-mana` uses the same beacon
code as `hostapd`, so rules 1 and 2 never fired on it. It answered the prober's made-up network name, so rule 3 named
it in 13 of 13 runs, on both node sets, with the live `[suspect]` line giving that reason. Rule 3 never fired on the
real AP or on a plain `hostapd` Evil Twin.

**Swapped roles (`karma_newswap`).** The real AP and Evil Twin nodes of `karma_newplace` were exchanged. The results
did not change, so they are not tied to one node's hardware.

**Long runs (`quiet`, `long_hostapd`).** `quiet` found a fault: 802.11 sequence numbers start over after 4096
frames, about every 6 minutes here, and rule 2 counted the reused numbers as repeats (318 and 489 for the real AP).
Rule 2 now counts a repeat only within 0.1 s. With this change no earlier result changed, and in the 8-minute
`long_hostapd` attack neither transmitter had a repeat.

**Disconnect frames (`disconnect_check`).** Runs with the driver that also records deauthentication and
disassociation frames. Each attack run had exactly one: a broadcast deauthentication sent under the shared BSSID
about 1.3 s before the end-of-run stop was recorded, which is when `hostapd` on the Evil Twin was shut down. The
control run had none. One frame is below rule 4's minimum of 3. The two transmitters' signals were only 1-4 dB apart,
so rule 4 would often not attribute frames on these nodes. Rule 4 has not been tested against an attacker that
disconnects clients.

## How the rules were chosen

They were **not** fixed in advance of all data.

1. The timing rule and its threshold were chosen after looking at `pilot`.
2. The repeated-response rule was chosen after looking at the first three runs of `pilot_probe`.
3. An earlier "the one running for less time is the suspect" hint was removed after `pilot`, `pilot_swap` and
   `pilot_probe`: on identical `hostapd` copies it is wrong whenever the Evil Twin starts first. On `probe_swap`
   the earlier version, run unchanged, got 2 right and 2 wrong with that hint.
4. The network-name rule was chosen after looking at `karma`, and tested on `karma_fresh`, `karma_newplace`,
   `karma_newswap` and the three `hostapd-mana` campaigns.
5. The 0.1 s limit in rule 2 was added after `quiet`.
6. Rule 4 and its thresholds were set before any attack that disconnects clients was run.

`probe_swap`, `tuned`, `live_demo`, `newplace`, `karma`, `karma_fresh`, `karma_newplace` and `karma_newswap` had not
been examined when rules 1 and 2 were fixed: 40 `airbase-ng` runs, all named correctly.

For `tuned`, the prediction beforehand was that the timing rule might fail. It did not: with `-I 102`, `airbase-ng`
announced an interval of 102 time units (104.4 ms) but sent about every 102.2-102.4 ms.

## Excluded run

`pilot_swap` run `r001` is invalid: the two APs used different BSSIDs. The script had read an address left on the
interface from the node's earlier role as Evil Twin. `master.sh` now reads the card's permanent address and checks
the real AP uses it.

## Limits

- One testbed, a shielded room without outside interference, one channel, an open network, almost no client traffic.
- Three attack tools. An attacker that keeps its announced beacon interval, sets the retry flag correctly and
  answers only its own network name would not be identified by these rules. Other tools and real hardware access
  points are untested.
- The good-AP-only runs total about two and a half hours (longest 40 minutes), so the false alarm rate is still
  poorly measured.
- Small samples; runs from one session on neighbouring nodes are not fully independent.
- Naming a suspect is separate from the alarm: the older ranking in the detector output is unreliable.

## Reproduce

From the repository root (Python 3, no packages needed):

```bash
base=evidence/r2lab_2026_11_29
python3 suspect.py --score $base/pilot $base/pilot_swap $base/pilot_probe $base/probe_swap $base/tuned \
    $base/newplace $base/karma $base/karma_fresh $base/long_hostapd $base/disconnect_check \
    $base/karma_newplace $base/karma_newswap $base/mana_test $base/mana_newplace $base/mana_more
python3 label_runs.py $base/probe_swap          # alarm and older ranking, per campaign
python3 suspect.py $base/live_demo/detector.csv.gz 7c:c3:a1:a2:67:f5
python3 suspect.py $base/first_run/detector.csv.gz 7c:c3:a1:a2:67:f5
```

`SHA256SUMS.txt` lists the checksum of every data file.

## Acknowledgment

We would like to thank the FIT R2lab team from Inria, Sophia Antipolis, for their help in using the FIT-R2lab
testbed (https://fit-r2lab.inria.fr/).
