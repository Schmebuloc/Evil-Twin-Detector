#!/bin/bash
set -e # Stop if any command fails.

TARGET_IP=$1
if [ -z "$TARGET_IP" ]; then
    TARGET_IP="192.168.1.2"
fi
MODE=${2:-station}
CHANNEL=${CHANNEL:-6}

WIFI_IFACE="${WIFI_IFACE:-wlan0}"
echo "[*] Fixing Ubuntu package manager frontend..."
export DEBIAN_FRONTEND=noninteractive

for APT_LIST in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
    if [ -f "$APT_LIST" ]; then
        sed -i.bak "/apt.kubernetes.io/s/^/# disabled by Evil-Twin-Detector setup /" "$APT_LIST"
    fi
done

BACKPORTS_DIR="${BACKPORTS_DIR:-/root/backports-5.4.56-1}"
USE_BACKPORTS=0
if [ -d "$BACKPORTS_DIR/drivers/net/wireless/ath/ath9k" ] && [ -f "/lib/modules/$(uname -r)/updates/compat/compat.ko" ]; then
    USE_BACKPORTS=1
fi

echo "[*] Installing build prerequisites..."
apt-get update > /dev/null 2>&1
if [ "$USE_BACKPORTS" -eq 1 ]; then
    apt-get install -yq build-essential linux-headers-$(uname -r) > /dev/null 2>&1

    ATH9K_DIR="$BACKPORTS_DIR/drivers/net/wireless/ath/ath9k"
    echo "[*] Using NITOS backports wireless tree: $BACKPORTS_DIR"
    echo "[*] Injecting custom C files into the backports ath9k tree..."
    [ -f "$ATH9K_DIR/init.c.nitlab-orig" ] || cp "$ATH9K_DIR/init.c" "$ATH9K_DIR/init.c.nitlab-orig"
    [ -f "$ATH9K_DIR/recv.c.nitlab-orig" ] || cp "$ATH9K_DIR/recv.c" "$ATH9K_DIR/recv.c.nitlab-orig"
    cp /root/Evil-Twin-Detector/init.c "$ATH9K_DIR/"
    cp /root/Evil-Twin-Detector/recv.c "$ATH9K_DIR/"
    sed -i 's/CONFIG_ATH9K_CHANNEL_CONTEXT/CPTCFG_ATH9K_CHANNEL_CONTEXT/g' "$ATH9K_DIR/recv.c"

    echo "[*] Compiling custom ath9k backports modules..."
    make -C "$BACKPORTS_DIR" modules -j$(nproc) KCFLAGS='-Wno-error=incompatible-pointer-types'
else
    case "$(uname -r)" in
        5.4.*) ;;
        *) echo "[-] Kernel $(uname -r): init.c/recv.c are written for 5.4 ath9k. Use a 5.4 kernel or the backports-5.4.56-1 tree."; exit 1 ;;
    esac
    echo "[*] Downloading missing kernel source code (5.4.0)..."
    apt-get install -yq build-essential linux-headers-$(uname -r) > /dev/null 2>&1
    # The source should match the running kernel: only ath9k.ko is replaced, and it has to load next to the
    # stock ath9k_hw and ath9k_common modules.
    KVER="$(dpkg-query -W -f='${Version}' "linux-headers-$(uname -r)")"
    if ! apt-get install -yq --allow-downgrades "linux-source-5.4.0=$KVER" > /dev/null 2>&1; then
        echo "[!] linux-source-5.4.0=$KVER is not available; using the newest 5.4 source instead."
        apt-get install -yq linux-source-5.4.0 > /dev/null 2>&1
    fi

    echo "[*] Extracting source code to root directory..."
    tar -xjf /usr/src/linux-source-5.4.0.tar.bz2 -C /root/

    ATH9K_DIR="/root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k"
    echo "[*] Injecting custom C files into the kernel tree..."
    cp /root/Evil-Twin-Detector/init.c "$ATH9K_DIR/"
    cp /root/Evil-Twin-Detector/recv.c "$ATH9K_DIR/"

    echo "[*] Compiling the custom ath9k driver..."
    make -C /lib/modules/$(uname -r)/build M="$ATH9K_DIR" modules -j$(nproc)
fi

echo "[*] Tearing down default interfaces..."
pkill -f Live_Detector.py 2>/dev/null || true
killall wpa_supplicant 2>/dev/null || true
rfkill unblock all 2>/dev/null || true
for IFACE in $(iw dev 2>/dev/null | awk '/Interface/ {print $2}'); do
    ip link set "$IFACE" down 2>/dev/null || true
done
ifconfig "$WIFI_IFACE" down 2>/dev/null || true

echo "[*] Unloading default ath9k driver..."
modprobe -r ath9k ath9k_common ath9k_hw ath mac80211 cfg80211 compat 2>/dev/null || true
rmmod ath9k 2>/dev/null || true
rmmod ath9k_common 2>/dev/null || true
rmmod ath9k_hw 2>/dev/null || true
rmmod ath 2>/dev/null || true
rmmod mac80211 2>/dev/null || true
rmmod cfg80211 2>/dev/null || true
rmmod compat 2>/dev/null || true

echo "[*] Loading custom hardware module..."
if [ "$USE_BACKPORTS" -eq 1 ]; then
    modprobe libarc4 2>/dev/null || true
    insmod "$BACKPORTS_DIR/compat/compat.ko"
    insmod "$BACKPORTS_DIR/net/wireless/cfg80211.ko"
    insmod "$BACKPORTS_DIR/net/mac80211/mac80211.ko"
    insmod "$BACKPORTS_DIR/drivers/net/wireless/ath/ath.ko"
    insmod "$BACKPORTS_DIR/drivers/net/wireless/ath/ath9k/ath9k_hw.ko"
    insmod "$BACKPORTS_DIR/drivers/net/wireless/ath/ath9k/ath9k_common.ko"
    insmod "$BACKPORTS_DIR/drivers/net/wireless/ath/ath9k/ath9k.ko"
else
    modprobe cfg80211 2>/dev/null || true
    modprobe mac80211 2>/dev/null || true
    modprobe ath 2>/dev/null || true
    modprobe ath9k_hw 2>/dev/null || true
    modprobe ath9k_common 2>/dev/null || true
    insmod "$ATH9K_DIR/ath9k.ko"
fi
sleep 2

if [ "$MODE" = "monitor" ]; then
    echo "[*] Setting detector node to passive monitor mode on channel $CHANNEL..."
    ifconfig "$WIFI_IFACE" down || true
    iw dev "$WIFI_IFACE" set type monitor
    ifconfig "$WIFI_IFACE" up
    iw dev "$WIFI_IFACE" set channel "$CHANNEL"
    echo "[+] Detector armed in monitor mode."
elif [ "$MODE" = "station" ]; then
    echo "[*] Connecting to target AP with IP $TARGET_IP..."
    ifconfig "$WIFI_IFACE" down || true
    iw dev "$WIFI_IFACE" set type managed 2>/dev/null || true
    ifconfig "$WIFI_IFACE" $TARGET_IP up
    iw dev "$WIFI_IFACE" connect "Iliadis"
    echo "[+] Node armed and connected."
else
    echo "[-] Unknown mode: $MODE (expected station or monitor)"
    exit 1
fi
