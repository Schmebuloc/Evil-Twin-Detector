#!/bin/bash

# --- 1. Define Your Lab Nodes ---
GOOD="node084"
EVIL="node086"
USER1="node079" # The Detector
USER2="node080" # The Traffic Generator

echo "[*] Preparing local scripts..."
chmod +x Evil-Twin-Detector/*.sh

# --- 2. Teleport Files to All Nodes Simultaneously ---
echo "[*] Teleporting project files to all nodes..."
scp -r Evil-Twin-Detector root@$GOOD:/root/ &
scp -r Evil-Twin-Detector root@$EVIL:/root/ &
scp -r Evil-Twin-Detector root@$USER1:/root/ &
scp -r Evil-Twin-Detector root@$USER2:/root/ &
wait
echo "[+] Teleport complete!"

# --- 3. Ignite the Access Points ---
echo "[*] Starting Legitimate AP on $GOOD..."
ssh root@$GOOD "cd /root/Evil-Twin-Detector && ./setup_good_ap.sh"

echo "[*] Starting Evil Twin AP on $EVIL..."
ssh root@$EVIL "cd /root/Evil-Twin-Detector && ./setup_evil_ap.sh"

# --- 4. Arm the Client Nodes ---
echo "[*] Compiling bare-metal driver and arming Detector Node ($USER1)..."
ssh root@$USER1 "cd /root/Evil-Twin-Detector && ./setup_users.sh"

echo "[*] Compiling driver and connecting Traffic Generator Node ($USER2)..."
ssh root@$USER2 "cd /root/Evil-Twin-Detector && sed -i 's/192.168.1.2/192.168.1.3/g' setup_users.sh && ./setup_users.sh"

echo ""
echo "================================================="
echo "[+] DEPLOYMENT SUCCESSFUL. THE LAB IS LIVE."
echo "================================================="