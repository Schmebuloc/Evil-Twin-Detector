import re
import subprocess
import sys

def detect_evil_twin_live():
    # Regex updated to capture IELen at the end
    log_pattern = re.compile(r"EVIL_AP_DETECT: BSSID: ([\w:]+), Seq: (\d+), TSF: (\d+), IELen: (\d+)")
    ap_data = {}
    
    # 1 Beacon = 100 TU (Time Units) = 102.4 ms = 102400 μs
    expected_interval = 102400 

    print("[*] Ενεργοποίηση Live Παρακολούθησης (dmesg -w)...")
    print("[*] Αναμονή για Beacons...")
    
    try:
        # Opens a live stream of the kernel ring buffer
        process = subprocess.Popen(['dmesg', '-w'], stdout=subprocess.PIPE, text=True)

        for line in process.stdout:
            # Filter only our custom kernel logs
            if "EVIL_AP_DETECT" not in line:
                continue

            match = log_pattern.search(line)
            if match:
                bssid = match.group(1)
                seq_num = int(match.group(2))
                tsf = int(match.group(3))
                ie_len = int(match.group(4)) # New IELen variable
                
                # Initialize new AP and lock in the baseline IE length
                if bssid not in ap_data:
                    ap_data[bssid] = {
                        'last_seq': seq_num, 
                        'last_tsf': tsf,
                        'baseline_ie_len': ie_len
                    }
                    print(f"[+] Νέο AP καταγράφηκε: {bssid} | Baseline IE Size: {ie_len} bytes")
                    continue
                
                # Fetch previous values
                last_seq = ap_data[bssid]['last_seq']
                last_tsf = ap_data[bssid]['last_tsf']
                baseline_ie_len = ap_data[bssid]['baseline_ie_len']
                
                # Calculate Deltas
                delta_tsf = tsf - last_tsf
                delta_seq = seq_num - last_seq
                
                # --- HEURISTIC 1: IE CONSISTENCY CHECK ---
                if ie_len != baseline_ie_len:
                    print(f"   [!!!] ΚΡΙΣΙΜΟ (IE MISMATCH): Το μέγεθος των Information Elements άλλαξε από {baseline_ie_len} σε {ie_len} στο {bssid}! Πιθανό spoofing.")
                
                # --- HEURISTIC 2: TSF ANOMALY ---
                if delta_tsf < (expected_interval * 0.9):
                    print(f"   [!!!] ΠΡΟΕΙΔΟΠΟΙΗΣΗ (TSF): Ασύγχρονη εκπομπή Beacon (ΔTSF={delta_tsf}) στο {bssid}")
                
                # --- HEURISTIC 3: SEQUENCE ANOMALIES ---
                if delta_seq <= 0:
                    print(f"   [!!!] ΠΡΟΕΙΔΟΠΟΙΗΣΗ (SEQ): Επανάληψη ή Αναστροφή (ΔSeq={delta_seq}) στο {bssid}")
                elif delta_seq > 50:
                     print(f"   [!] ΠΡΟΕΙΔΟΠΟΙΗΣΗ (SEQ): Μεγάλο άλμα (ΔSeq={delta_seq}) στο {bssid}")
                    
                # Update state for the next loop
                ap_data[bssid]['last_seq'] = seq_num
                ap_data[bssid]['last_tsf'] = tsf

    except KeyboardInterrupt:
        print("\n[*] Τερματισμός ανιχνευτή.")
        sys.exit(0)

if __name__ == "__main__":
    detect_evil_twin_live()
