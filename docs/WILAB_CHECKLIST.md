# w-iLab.1 test campaign: checklist and context

Written 2026-11-26. A new assistant session on another computer can start by reading this file.

## State

- imec Testbed Portal account and project `evil-twin-detector` are approved. jFed login works on the home PC.
- The June results were measured on NITOS. NITOS reservations are no longer usable, so new runs go to w-iLab.1 (Ghent).
- Code changes for w-iLab.1 pass `bash -n` only. **Nothing has run on a real node yet.**
- The home connection is IPv4-only and cannot open the w-iLab.1 inventory page (DNS "refused"). The university VPN gave no IPv6.

## Rules (from imec, by email, 2026-11-24)

- Use w-iLab.1 nodes **nuc0-1 to nuc0-44** (datacenter): Wi-Fi experiments allowed 24/7. Other nodes: Wi-Fi only at night.
- One ath9k card (AR9462) per NUC. w-iLab.2 no longer has usable ath9k nodes.
- No custom OS image: start from Ubuntu 20.04 and build the driver on the node.
- The same-BSSID evil-twin experiment is allowed.

## At home

- [ ] Keep the certificate (`.p12`, and `.pem` if jFed can export it) outside this folder. Never commit or share it.
- [ ] Laptop: install Git (`winget install Git.Git`), PuTTY (`winget install PuTTY.PuTTY`) and jFed (from the imec portal).
- [ ] Laptop: import the `.p12` (double-click), log in to jFed once.
- [ ] Laptop: `git clone https://github.com/Schmebuloc/Evil-Twin-Detector.git`
- [ ] Pack laptop, charger, USB stick, network cable.

## At the university

1. [ ] Open https://test-ipv6.com on campus Wi-Fi and on cable. No IPv6 on both: stop and send the email below.
2. [ ] jFed: Preferences, Proxy, **Run Proxy Test**. Then proxy "Always" and "Always use Testbed Proxy".
3. [ ] https://www.wilab1.ilabt.iminds.be/inventory : log in (Fed4FIRE OAuth), Reservation, choose 3 nuc0 nodes, project `evil-twin-detector`, 4 hours.
4. [ ] jFed: New, 3 wireless nodes on Wilab1, pinned to the reserved nodes, named `good`, `evil`, `detector`, Run.
5. [ ] On `detector`: `uname -r` and `lspci | grep -i atheros`.
6. [ ] Note the SSH hostname/command jFed shows and your testbed username.
7. [ ] On a shared computer: remove the certificate and sign out afterwards.

## After the nodes are up (Git Bash, in the repo folder)

Hostnames, username and `SSH_EXTRA` come from jFed. They are not known yet.

```bash
WILAB_USER=<user> SSH_EXTRA="<ssh options>" ./prep_wilab1.sh <good-host> <evil-host> <detector-host>
```

Expected: every node shows `wlan0 -> ath9k` (or `ath9k_pci`) and a `5.4.x` kernel. If the kernel is not 5.4, stop: the driver patch will not build as it is.

Smoke test (go / no-go):

```bash
GOOD=<good-host> EVIL=<evil-host> USER1=<detector-host> USER2= SSH_EXTRA="<ssh options>" ZERO_DAY=1 CAPTURE_SECONDS=120 ./master.sh
```

Check that the detector CSV has beacon rows and that TSF and RSSI values look sensible (the AR9462 is untested with this patch).

## Plan

| When | What |
|---|---|
| Bring-up day | Reserve, build driver, smoke test |
| Next 2 days | About 5 pilot runs, driver build cache, campaign runner script |
| Week 1 | Campaign A: 3 `START_ORDER` values x hostapd/airbase x 8 repeats, about 20 short controls, 3 controls of 45 min, randomized order |
| Week 2 | Campaign B: identical information elements, matched TX power, other node pairs, client traffic, other channel, takeover |
| Week 3 | Confidence intervals, threshold sweep, feature ablation, sequence-only baseline, figures |
| Week 4 | README, one-page summary, demo video |

Not built yet: build cache, campaign runner, ground-truth labelling, analysis additions.

Key open question: in `evidence/active_180_r1` the "rogue" ranking appears to follow AP start order. Campaign A tests this with `START_ORDER`. Report the outcome either way.

## Email if there is no IPv6 (to Pieter and Brecht, same thread)

> My account and project (evil-twin-detector) are approved and jFed is set up. However, my connections are IPv4-only, and I cannot open the w-iLab.1 inventory page to make a reservation: the name wilab1.ilabt.iminds.be does not resolve for me (DNS "refused").
>
> Is there a way to reserve nodes over IPv4? If not, could you reserve three nodes between nuc0-1 and nuc0-44 for me on [DAY], [START]-[END] CET?

## Docs

- https://doc.ilabt.imec.be/ilabt/wilab/getting_started.html
- https://doc.ilabt.imec.be/ilabt/wilab/tutorials/reservation.html
- https://doc.ilabt.imec.be/ilabt/wilab/tutorials/update_ath9k.html
