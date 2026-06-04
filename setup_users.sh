#!/bin/bash
set -e # Σταμάτα το script αν αποτύχει οποιαδήποτε εντολή

TARGET_IP=$1
if [ -z "$TARGET_IP" ]; then
    TARGET_IP="192.168.1.2"
fi
MODE=${2:-station}
CHANNEL=${CHANNEL:-6}

echo "[*] Fixing Ubuntu package manager frontend..."
export DEBIAN_FRONTEND=noninteractive

echo "[*] Downloading missing kernel source code (5.4.0)..."
apt-get update > /dev/null 2>&1
apt-get install -yq build-essential linux-headers-$(uname -r) linux-source-5.4.0 > /dev/null 2>&1

echo "[*] Extracting source code to root directory..."
tar -xjf /usr/src/linux-source-5.4.0.tar.bz2 -C /root/

echo "[*] Injecting custom C files into the kernel tree..."
cp /root/Evil-Twin-Detector/init.c /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/
cp /root/Evil-Twin-Detector/recv.c /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/

echo "[*] Compiling the custom ath9k driver..."
make -C /lib/modules/$(uname -r)/build M=/root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k modules -j$(nproc)

echo "[*] Tearing down default interfaces..."
pkill -f Live_Detector.py 2>/dev/null || true
killall wpa_supplicant 2>/dev/null || true
rfkill unblock all 2>/dev/null || true
for IFACE in $(iw dev 2>/dev/null | awk '/Interface/ {print $2}'); do
    ip link set "$IFACE" down 2>/dev/null || true
done
ifconfig wlan0 down 2>/dev/null || true

echo "[*] Unloading default ath9k driver..."
modprobe -r ath9k 2>/dev/null || rmmod ath9k 2>/dev/null || true
modprobe cfg80211 2>/dev/null || true
modprobe mac80211 2>/dev/null || true
modprobe ath 2>/dev/null || true
modprobe ath9k_hw 2>/dev/null || true
modprobe ath9k_common 2>/dev/null || true

echo "[*] Loading custom hardware module..."
if lsmod | grep -q '^ath9k '; then
    echo "[!] ath9k is already loaded; continuing with the loaded driver."
else
    insmod /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/ath9k.ko
fi
sleep 2

if [ "$MODE" = "monitor" ]; then
    echo "[*] Setting detector node to passive monitor mode on channel $CHANNEL..."
    ifconfig wlan0 down || true
    iw dev wlan0 set type monitor
    ifconfig wlan0 up
    iw dev wlan0 set channel "$CHANNEL"
    echo "[+] Detector armed in monitor mode."
elif [ "$MODE" = "station" ]; then
    echo "[*] Connecting to target AP with IP $TARGET_IP..."
    ifconfig wlan0 down || true
    iw dev wlan0 set type managed 2>/dev/null || true
    ifconfig wlan0 $TARGET_IP up
    iw dev wlan0 connect "Iliadis"
    echo "[+] Node armed and connected."
else
    echo "[-] Unknown mode: $MODE (expected station or monitor)"
    exit 1
fi
