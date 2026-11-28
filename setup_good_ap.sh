#!/bin/bash
set -euo pipefail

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

echo "[*] Bringing up Good AP interface..."
ifconfig "$WIFI_IFACE" 192.168.1.1 up

echo -e "interface=$WIFI_IFACE\ndriver=nl80211\nssid=Iliadis\nhw_mode=g\nchannel=6" > /root/Evil-Twin-Detector/hostapd.conf
hostapd -B /root/Evil-Twin-Detector/hostapd.conf

echo "[+] Good AP is broadcasting."
