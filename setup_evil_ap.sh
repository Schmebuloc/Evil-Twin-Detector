#!/bin/bash
set -euo pipefail

EVIL_BSSID=${1:-7c:c3:a1:a8:0b:60}
WIFI_IFACE="${WIFI_IFACE:-wlan0}"
export DEBIAN_FRONTEND=noninteractive

if ! command -v hostapd >/dev/null 2>&1; then
    echo "[*] hostapd is missing; installing it..."
    apt-get update >/dev/null 2>&1
    apt-get install -yq hostapd >/dev/null 2>&1
fi

echo "[*] Tearing down interfaces..."
killall hostapd wpa_supplicant 2>/dev/null || true
rfkill unblock all 2>/dev/null || true
ifconfig "$WIFI_IFACE" down || true

echo "[*] Resetting kernel drivers..."
rmmod ath9k 2>/dev/null || true
modprobe ath9k
sleep 2

echo "[*] Bringing up Evil AP interface..."
ifconfig "$WIFI_IFACE" 192.168.1.1 up

echo -e "interface=$WIFI_IFACE\ndriver=nl80211\nssid=Iliadis\nhw_mode=g\nchannel=6\nbssid=$EVIL_BSSID" > /root/Evil-Twin-Detector/hostapd_evil.conf
hostapd -B /root/Evil-Twin-Detector/hostapd_evil.conf

echo "[+] Evil Twin AP is broadcasting as $EVIL_BSSID."
