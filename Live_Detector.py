import socket
import struct
import os
import sys

NETLINK_USERSOCK = 2
MULTICAST_GROUP = 1

def detect_evil_twin_live():
    ap_data = {}
    
    print("[*] Ενεργοποίηση Live Παρακολούθησης μέσω Netlink Bridge...")
    print("[*] Αναμονή για Beacons (Έλεγχοι TSF, SEQ, IE Length)...")
    
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_USERSOCK)
        sock.bind((os.getpid(), MULTICAST_GROUP))
    except Exception as e:
        print(f"[-] FATAL: Αποτυχία σύνδεσης στο Netlink: {e}")
        print("[-] Πρέπει να εκτελέσετε το script ως root (sudo python3 Live_Detector.py)")
        sys.exit(1)

    try:
        while True:
            data = sock.recv(65535)
            
            nlmsg_len, nlmsg_type, nlmsg_flags, nlmsg_seq, nlmsg_pid = struct.unpack("=LHHLL", data[:16])
            raw_payload = data[16:nlmsg_len]
            payload = raw_payload.decode('utf-8', errors='ignore').strip('\x00')
            
            parts = payload.split(',')
            if len(parts) < 4:
                continue
                
            bssid = parts[0].split(':', 1)[1]
            seq_num = int(parts[1].split(':')[1])
            tsf = int(parts[2].split(':')[1])
            frame_len = int(parts[3].split(':')[1])
            
            if bssid not in ap_data:
                ap_data[bssid] = {
                    'last_seq': seq_num, 
                    'last_tsf': tsf,
                    'baseline_len': frame_len
                }
                print(f"[+] Νέο AP καταγράφηκε: {bssid} | Baseline Size: {frame_len} bytes")
                continue
            
            last_seq = ap_data[bssid]['last_seq']
            last_tsf = ap_data[bssid]['last_tsf']
            baseline_len = ap_data[bssid]['baseline_len']
            
            delta_tsf = abs(tsf - last_tsf)
            
            if seq_num < last_seq and last_seq > 4000:
                delta_seq = (seq_num + 4096) - last_seq
            else:
                delta_seq = seq_num - last_seq
            
            # --- HEURISTIC 1: IE/FRAME LENGTH CONSISTENCY ---
            if frame_len != baseline_len:
                print(f"   [!!!] ΚΡΙΣΙΜΟ (IE MISMATCH): Το μέγεθος του Beacon άλλαξε από {baseline_len} σε {frame_len} bytes στο {bssid}! Πιθανό spoofing.")
            
            # --- HEURISTIC 2: TSF ANOMALY (Ρολόι Υλικού) ---
            if delta_tsf > 1000000:
                print(f"   [!!!] ΚΡΙΣΙΜΟ (TSF JUMP): Ασύγχρονη εκπομπή Beacon (ΔTSF={delta_tsf} μs) στο {bssid}!")
            
            # --- HEURISTIC 3: SEQUENCE ANOMALIES ---
            if delta_seq <= 0 and delta_tsf > 0:
                print(f"   [!!!] ΠΡΟΕΙΔΟΠΟΙΗΣΗ (SEQ): Επανάληψη ή Αναστροφή (ΔSeq={delta_seq}) στο {bssid}")
            elif delta_seq > 50:
                print(f"   [!] ΠΡΟΕΙΔΟΠΟΙΗΣΗ (SEQ): Μεγάλο άλμα (ΔSeq={delta_seq}) στο {bssid}")
                
            ap_data[bssid]['last_seq'] = seq_num
            ap_data[bssid]['last_tsf'] = tsf
            ap_data[bssid]['baseline_len'] = frame_len

    except KeyboardInterrupt:
        print("\n[*] Τερματισμός ανιχνευτή.")
        sys.exit(0)
    except struct.error:
        pass

if __name__ == "__main__":
    detect_evil_twin_live()
