#!/bin/bash

# Ensure the script is run with root privileges
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo ./deploy.sh)"
  exit
fi

echo "[*] Unloading active ath9k and mac80211 modules..."
rmmod ath9k
rmmod mac80211

echo "[*] Loading custom Evil Twin mac80211 module..."
insmod net/mac80211/mac80211.ko

echo "[*] Reloading ath9k hardware driver..."
modprobe ath9k

echo "[+] Kernel bridge deployed successfully! Ready for Python engine."
