# Evil Twin Detector

**Zero-day Evil Twin detection on Wi-Fi hardware, from a modified Linux driver.**

An Evil Twin is a rogue access point that copies a real network's name *and* address (SSID and BSSID), so a device
cannot tell them apart. This project watches the air with a modified `ath9k` driver and answers two questions with
**no baseline**, the first time it ever sees either access point:

1. **Is there an Evil Twin?** Two transmitters are using one identity.
2. **Which one is it?** If exactly one of them behaves like attack software, name it. Otherwise say *"can't tell"*
   rather than guess.

It is meant as one layer of a larger protection system, not a stand-alone guarantee.

## Results

Tested on the [R2lab](https://r2lab.inria.fr) wireless testbed (Inria, shielded room, Atheros AR93xx cards),
28-29 November 2026. Full data, method and limits: [evidence/r2lab_2026_11_29](evidence/r2lab_2026_11_29/README.md).

| | Result |
| --- | --- |
| Attack noticed | **114 of 114** attack runs |
| `airbase-ng` Evil Twin named correctly | **49 of 49** (40 of 40 on runs not examined when the rules were set) |
| `hostapd-mana` Evil Twin (correct timing, answers any name) named correctly | **13 of 13**, on two sets of nodes |
| Identical `hostapd` copy | **"can't tell" in 52 of 52**: never a wrong accusation |
| Real access point accused | **never**, including 19 runs (about 2½ hours, longest 40 minutes) with only the real access point |
| Time to name the attacker | enough data after **6 s** in every `airbase-ng` run; the live detector names it in its first report |

For comparison, the detector's older sequence-number ranking named the right transmitter in only 31 of 114 runs.

### Which rule catches what

A suspect is named only when **exactly one** transmitter breaks one of these rules:

| Rule | What it looks for | Why an honest access point passes |
| --- | --- | --- |
| 1. Timing | beacons more than 0.5 % off the interval the transmitter announces | `hostapd` keeps the announced 102.4 ms |
| 2. Repeats | the same probe answer sent again within 0.1 s **without** the 802.11 retry flag | a real retransmission sets the retry flag |
| 3. Names | answers to probes under two or more network names | one BSSID has one network name |
| 4. Disconnects | 3+ deauthentication/disassociation frames sent as the access point | normal access points rarely send them |

Rules that fired on the Evil Twin, per attacker, in the evidence runs:

| Attacker | Runs | Timing | Repeats | Names | Disconnects |
| --- | --- | --- | --- | --- | --- |
| `airbase-ng` (default) | 22 | 22 | 16 | 0 | 0 |
| `airbase-ng -I 102` (tuned interval) | 6 | 6 | 6 | 0 | 0 |
| `airbase-ng -P` (answers any name) | 21 | 21 | 21 | 21 | 0 |
| `hostapd-mana` (correct timing, answers any name) | 13 | 0 | 0 | **13** | 0 |
| Identical `hostapd` | 52 | 0 | 0 | 0 | 0 |
| **Real access point, all runs** | | **0** | **0** | **0** | **0** |

`hostapd-mana` passes the timing and repeat rules, so the name rule alone caught it: a rule only pays off against an
attacker the others miss. Repeats and names only show when a fourth node probes the network, which is why probing
helps. Rule 4 is new and has not yet met an attacker that disconnects clients.

## How it works

```mermaid
flowchart LR
    A["Wi-Fi frames<br/>(beacons, probe answers,<br/>disconnects)"] --> B["Modified ath9k driver<br/>recv.c"]
    B -- "Netlink" --> C["Live_Detector.py<br/>alarm: two transmitters,<br/>one identity"]
    C --> D["suspect.py<br/>separate transmitters by clock,<br/>apply rules 1-4"]
    D --> E["[suspect] line:<br/>names one, or<br/>'can't tell'"]
```

- **Driver** (`recv.c`, `init.c`): for every beacon, probe request/response and disconnect frame, exports the
  sender's own timestamp, receive time, sequence number, retry flag, rate, signal strength and network name to
  user space over Netlink.
- **Separating transmitters:** both twins use the same address, but each has its own clock. The difference between
  the timestamp a transmitter writes into a frame and the moment it is received stays constant per transmitter, so
  frames are grouped by that offset.
- **Live detector** (`Live_Detector.py`): raises the alarm and, every 10 s, prints a `[suspect]` line with its
  reason.
- **Probing** (`active_probe_challenge.sh`): a fourth node asks for the real name, for any network, and for a
  made-up name. An honest access point ignores the made-up name.

## Try it

On R2lab (gateway `faraday.inria.fr`, image `u20.04-quectel`):

```bash
rload -i u20.04-quectel 1,2,3,5 && rwait 1,2,3,5
git clone https://github.com/Schmebuloc/Evil-Twin-Detector.git && cd Evil-Twin-Detector
# see the plan without touching any node
DRY_RUN=1 TOOLS="hostapd airbase" REPEATS=1 CONTROLS=1 LONG_CONTROLS=0 SHORT_SECONDS=120 ./campaign.sh plan
# real run: real AP fit01, Evil Twin fit03, detector fit02, prober fit05
GOOD=fit01 EVIL=fit03 USER1=fit02 PROBER=fit05 WIFI_IFACE=atheros TOOLS="hostapd airbase" \
  REPEATS=1 CONTROLS=1 LONG_CONTROLS=0 SHORT_SECONDS=120 ./campaign.sh demo
python3 suspect.py --score campaigns/demo
```

Re-score the published evidence on any machine with Python 3 (no packages needed):

```bash
python3 suspect.py --score evidence/r2lab_2026_11_29/karma_fresh
python3 suspect.py --self-test && python3 label_runs.py --self-test
```

## Repository

| Part | Files |
| --- | --- |
| Driver | `recv.c`, `init.c` (patched `ath9k`, Linux 5.4; build checked by GitHub Actions) |
| Detection | `Live_Detector.py` (live alarm and `[suspect]` line), `suspect.py` (naming rules) |
| Experiments | `master.sh` (one run), `campaign.sh` (many runs, block-randomized, resumable), `setup_*.sh` (access points, detector; Evil Twin as `hostapd`, `airbase-ng` or `hostapd-mana`), `active_probe_challenge.sh` |
| Analysis | `label_runs.py` (ground truth and alarm scoring), `probe_profile.py` (per-transmitter profile), `replay_counter_order.py`, `analyze_detector_csv.py`, `evaluate_runs.py` |
| Evidence | [`evidence/r2lab_2026_11_29`](evidence/r2lab_2026_11_29/README.md) (current), older June NITOS recordings in `evidence/` |
| Older docs | [`docs/`](docs/): the June 2026 NITOS guide, runbook, demo script and progress report |

**Ground truth:** at the end of each attack run the Evil Twin is switched off while the detector keeps recording.
The transmitter still heard afterwards is the real access point. This label uses none of the features the rules
decide with.

## Scope and next steps

- **Controlled lab testing.** All runs were in a shielded room on one channel with an open network, which keeps the
  results clean and repeatable. Next: busy real-world networks, encrypted Wi-Fi and client traffic.
- **Perfect copies are handled honestly.** When both twins run identical software on identical hardware, nothing in
  their behaviour differs, so the system says "can't tell" instead of guessing: no wrong call in 52 such runs.
  Telling them apart needs history over time, which the larger protection system this is built for can provide.
- **Growing attacker coverage.** Three tools so far (`airbase-ng`, `hostapd-mana`, `hostapd`). Any attacker that gives
  itself away through timing, repeated answers, network names or disconnects is named; one that avoids all four is
  still detected, just not named. Next: more tools and hardware access points.
- **Rules confirmed on unseen data.** The rules were set on early runs and confirmed on later runs not examined
  beforehand; the evidence page lists which runs came when.
- **Longer false-alarm testing is under way**, beyond the 2½ hours of real-AP-only runs measured so far.

**Technical notes.** The older detector output shows that two transmitters share one identity, but its ranking
depends on sequence counters and does not reliably show which one is the rogue (reproduce with
`python3 replay_counter_order.py evidence/active_180_r1/active_attack_180_r1_node072_node088.csv`); `suspect.py`
replaces it. `TSF` is the detector's receive time, not the transmitter's own timestamp (`beacon_ts`), so the older
timing features (`TSF_JUMP`, `CLOCK_*`) describe reception at the detector.

## Authors

[Schmebuloc](https://github.com/Schmebuloc) and [StathisIl](https://github.com/StathisIl).

Released under the [MIT License](LICENSE).

## Acknowledgment

We would like to thank the FIT R2lab team from Inria, Sophia Antipolis, for their help in using the FIT-R2lab
testbed (https://fit-r2lab.inria.fr/). The project began on the NITOS testbed at the University of Thessaly.
