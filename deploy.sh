#!/bin/bash

echo "[*] Compiling bare-metal ath9k driver..."
# Compile ONLY the ath9k folder
make -C ~/linux-6.8.12 M=drivers/net/wireless/ath/ath9k -j$(nproc)

echo "[*] Tearing down active connections..."
killall wpa_supplicant 2>/dev/null
ifconfig wlan0 down

echo "[*] Unloading standard hardware driver..."
rmmod ath9k 2>/dev/null
rmmod mac80211 2>/dev/null

echo "[*] Injecting custom WIDS hardware module..."
insmod ~/linux-6.8.12/drivers/net/wireless/ath/ath9k/ath9k.ko

# Give the kernel a second to map the new memory rings
sleep 2 

echo "[*] Re-establishing Victim Connection..."
ifconfig wlan0 192.168.1.2 up
iw dev wlan0 connect "Iliadis"

echo "[+] Bare-metal bridge online. Run Python script to begin detection."
