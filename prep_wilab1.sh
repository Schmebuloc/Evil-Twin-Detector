#!/bin/bash
# One-time prep of w-iLab.1 nodes so master.sh works unchanged (it logs in as root and expects wlan0 = ath9k).
# Usage: WILAB_USER=youruser [SSH_EXTRA="-J user@gateway"] ./prep_wilab1.sh nuc0-5.<domain> nuc0-6.<domain> nuc0-7.<domain>
# Use hostnames exactly as jFed shows them for the nodes you swapped in, and only nuc0-1..nuc0-44 (datacenter, Wi-Fi allowed 24/7).
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: WILAB_USER=user $0 node1 [node2 ...]"; exit 1; }
WILAB_USER="${WILAB_USER:?set WILAB_USER to your jFed/testbed username}"
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
if [ -n "${SSH_EXTRA:-}" ]; then
    read -ra _extra <<< "$SSH_EXTRA"
    SSH_OPTS+=("${_extra[@]}")
fi

for NODE in "$@"; do
    echo "[*] Preparing $NODE ..."
    ssh "${SSH_OPTS[@]}" "$WILAB_USER@$NODE" 'sudo bash -s' <<'EOF'
set -e
# 1. let master.sh ssh in as root with the same key
mkdir -p /root/.ssh
cp "$(getent passwd "$SUDO_USER" | cut -d: -f6)/.ssh/authorized_keys" /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
systemctl restart ssh 2>/dev/null || systemctl restart sshd

# 2. the NUC also has an ath10k 802.11ac card; keep it out so the ath9k card is always wlan0
echo "blacklist ath10k_pci" > /etc/modprobe.d/no-ath10k.conf
rmmod ath10k_pci 2>/dev/null || true

# 3. what we are actually running on
echo "kernel: $(uname -r)"
for d in /sys/class/net/*/device/driver; do [ -e "$d" ] && echo "$(basename "$(dirname "$(dirname "$d")")") -> $(basename "$(readlink "$d")")"; done
lspci 2>/dev/null | grep -i -E 'atheros|qualcomm' || true
EOF
done
echo "[+] Done. Check that each node shows wlan0 -> ath9k_pci (or ath9k) and a 5.4 kernel."
echo "[+] Then: GOOD=<node> EVIL=<node> USER1=<node> USER2= SSH_EXTRA=\"...\" ZERO_DAY=1 CAPTURE_SECONDS=180 ./master.sh"
