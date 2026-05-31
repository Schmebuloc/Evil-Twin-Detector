#!/bin/bash

echo "[*] Downloading missing kernel source code (5.4.0)..."
apt-get update > /dev/null
apt-get install -y linux-source-5.4.0 > /dev/null

echo "[*] Extracting source code to root directory..."
tar -xjf /usr/src/linux-source-5.4.0.tar.bz2 -C /root/

echo "[*] Injecting custom C files into the kernel tree..."
cp /root/Evil-Twin-Detector/init.c /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/
cp /root/Evil-Twin-Detector/recv.c /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/

echo "[*] Compiling the custom ath9k driver..."
make -C /lib/modules/$(uname -r)/build M=/root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k modules -j$(nproc)

echo "[*] Tearing down default interfaces..."
killall wpa_supplicant 2>/dev/null
rfkill unblock all
ifconfig wlan0 down

echo "[*] Unloading default default drivers..."
rmmod ath9k 2>/dev/null
rmmod mac80211 2>/dev/null

echo "[*] Loading custom hardware module..."
insmod /root/linux-source-5.4.0/drivers/net/wireless/ath/ath9k/ath9k.ko
sleep 2

echo "[*] Connecting to target AP..."
ifconfig wlan0 192.168.1.2 up
iw dev wlan0 connect "Iliadis"

echo "[+] Node armed and connected."