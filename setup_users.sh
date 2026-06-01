#!/bin/bash
set -e # Σταμάτα το script αν αποτύχει οποιαδήποτε εντολή

# Λήψη της IP ως όρισμα. Αν δεν δοθεί, παίρνει προεπιλογή την .2
TARGET_IP=$1
if [ -z "$TARGET_IP" ]; then
    TARGET_IP="192.168.1.2"
fi

echo "[*] Fixing Ubuntu package manager frontend..."
export DEBIAN_FRONTEND=noninteractive

echo "[*] Downloading missing kernel source code (5.4.0)..."
apt-get update > /dev/null 2>&1
apt-get install -yq linux-source-5.4.0 > /dev/null 2>&1

echo "[*] Extracting source code to root directory..."
tar -xjf /usr/src/linux-source-5.4.0.tar.bz2 -C /root/

echo "[*] Injecting custom C files into the kernel tree..."
cp /root/Evil-Twin-Detector/init.c /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/
cp /root/Evil-Twin-Detector/recv.c /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/

echo "[*] Compiling the custom ath9k driver..."
make -C /lib/modules/$(uname -r)/build M=/root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k modules -j$(nproc)

echo "[*] Tearing down default interfaces..."
killall wpa_supplicant 2>/dev/null || true
rfkill unblock all 2>/dev/null || true
ifconfig wlan0 down || true

echo "[*] Unloading default default drivers..."
rmmod ath9k 2>/dev/null || true
rmmod mac80211 2>/dev/null || true

echo "[*] Loading custom hardware module..."
insmod /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/ath9k.ko
sleep 2

echo "[*] Connecting to target AP with IP $TARGET_IP..."
ifconfig wlan0 $TARGET_IP up
iw dev wlan0 connect "Iliadis"

echo "[+] Node armed and connected."
