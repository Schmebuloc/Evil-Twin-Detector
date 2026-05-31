#!/bin/bash

echo "[*] Tearing down interfaces..."
killall hostapd wpa_supplicant 2>/dev/null
rfkill unblock all
ifconfig wlan0 down

echo "[*] Resetting kernel drivers..."
rmmod ath9k 2>/dev/null
modprobe ath9k
sleep 2

echo "[*] Bringing up Good AP interface..."
ifconfig wlan0 192.168.1.1 up

echo -e "interface=wlan0\ndriver=nl80211\nssid=Iliadis\nhw_mode=g\nchannel=6" > /root/Evil-Twin-Detector/hostapd.conf
hostapd -B /root/Evil-Twin-Detector/hostapd.conf

echo "[+] Good AP is broadcasting."