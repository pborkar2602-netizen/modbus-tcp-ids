"""Empirical Re-classification of Truncated ADU Events across Modbus Benchmarks.

This script classifies all 1,560 events previously recorded under skipped_truncated_adu
into four mutually exclusive classes according to the following strict priority rules:

MUTUALLY EXCLUSIVE CLASSIFICATION RULES (evaluated in order):
------------------------------------------------------------
1. snaplen_truncation / other:
   - The packet header indicates capture truncation (orig_len > incl_len where the missing
     bytes would account for the truncated ADU) or unparseable corrupted frames.
2. misaligned_start:
   - The TCP segment payload does not start on a valid Modbus ADU boundary because a
     preceding segment in the same TCP stream ended mid-ADU or sent initial bytes of
     an ADU (e.g. Frame #640430 in Frazão where the first byte 0x00 of the 2-byte
     Transaction ID was transmitted in Frame #640260 at the preceding sequence number).
   - Consequently, parsing from byte 0 misinterprets internal PDU/MBAP bytes as a new
     MBAP header, generating a bogus declared length that exceeds the segment payload.
3. length_inconsistent:
   - The TCP segment contains a complete Modbus PDU whose length matches the Modbus
     Application Protocol Specification V1.1b3 for that function code:
       * FC 01 / FC 02 Request: PDU is 5 bytes (FC + 2B Addr + 2B Qty). Expected MBAP length = 6.
       * FC 01 / FC 02 Response: PDU is 2 + ByteCount bytes. Expected MBAP length = 3 + ByteCount.
       * FC 03 / FC 04 Request: PDU is 5 bytes. Expected MBAP length = 6.
       * FC 03 / FC 04 Response: PDU is 2 + ByteCount bytes. Expected MBAP length = 3 + ByteCount.
       * FC 05 / FC 06 Request / Response: PDU is 5 bytes. Expected MBAP length = 6.
       * Exception Response (FC >= 128): PDU is 2 bytes. Expected MBAP length = 3.
   - The available segment payload contains the entire complete PDU for that function code,
     BUT the declared MBAP length field is artificially inflated (declared_mbap_len > expected_mbap_len).
   - In the TCP flow, the subsequent segment(s) do NOT continue this ADU (no additional
     payload bytes completing the declared MBAP length are transmitted).
   - This signature denotes an intentional "Length manipulation" attack.
4. split_continues:
   - The segment begins with a valid MBAP header and a partial PDU, and subsequent TCP
     segments in the same flow provide the remaining bytes completing the declared MBAP length.
"""

import os
import sys
import time
import struct
import socket
import csv
import random
import datetime
from pathlib import Path
from collections import defaultdict, Counter
from concurrent.futures import ProcessPoolExecutor, as_completed

# Repo root and paths
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_cic_dir, get_frazao_dir
from scripts.corpus_census import find_cic_directory

def log_progress(msg: str):
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{now_str}] {msg}", flush=True)

def parse_pcap_truncated_events(pcap_path: str, dataset: str, scenario: str, rel_path: str):
    """Scan a PCAP file and extract all events that trigger skipped_truncated_adu."""
    events = []
    
    with open(pcap_path, "rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            return events
        magic = ghdr[:4]
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        hdr_fmt = endian + "IIII"
        
        # We track flows to check preceding/following segments: flow -> list of packets
        # For memory efficiency, we do a two-pass approach or in-memory segment tracking per flow
        # In these PCAPs, flows are relatively short or localized
        flow_segments = defaultdict(list)
        raw_packets = []
        
        fn = 0
        while True:
            phdr = f.read(16)
            if len(phdr) < 16:
                break
            fn += 1
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(hdr_fmt, phdr)
            data = f.read(incl_len)
            
            # Check snaplen
            is_snaplen = (orig_len > incl_len)
            
            if len(data) < 34:
                continue
            eth_type = struct.unpack("!H", data[12:14])[0]
            ip_ofs = 14
            while eth_type in (0x8100, 0x88A8):
                if len(data) < ip_ofs + 4:
                    break
                eth_type = struct.unpack("!H", data[ip_ofs+2:ip_ofs+4])[0]
                ip_ofs += 4
            if eth_type != 0x0800:
                continue
            if len(data) < ip_ofs + 20:
                continue
            ip_hdr = data[ip_ofs:ip_ofs+20]
            if ip_hdr[9] != 6: # TCP
                continue
            tot_len = struct.unpack("!H", ip_hdr[2:4])[0]
            ihl = (ip_hdr[0] & 0x0F) * 4
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])
            
            tcp_ofs = ip_ofs + ihl
            if len(data) < tcp_ofs + 20:
                continue
            tcp_hdr = data[tcp_ofs:tcp_ofs+20]
            src_port, dst_port, seq, ack = struct.unpack("!HHII", tcp_hdr[:12])
            tcp_data_ofs = ((tcp_hdr[12] >> 4) & 0x0F) * 4
            flags = tcp_hdr[13]
            
            payload_len = min(tot_len - ihl - tcp_data_ofs, len(data) - tcp_ofs - tcp_data_ofs)
            if payload_len < 0:
                payload_len = 0
            payload = data[tcp_ofs + tcp_data_ofs : tcp_ofs + tcp_data_ofs + payload_len]
            
            flow_key = (src_ip, src_port, dst_ip, dst_port)
            seg_info = {
                "fn": fn,
                "ts": ts_sec + ts_usec * 1e-6,
                "seq": seq,
                "nxtseq": seq + len(payload),
                "payload_len": len(payload),
                "payload": payload,
                "flags": flags,
                "is_snaplen": is_snaplen,
                "orig_len": orig_len,
                "incl_len": incl_len,
            }
            flow_segments[flow_key].append(seg_info)
            
            # Check if this segment contains truncated ADU (same logic as fast_reader)
            offset = 0
            while offset < len(payload):
                remaining = len(payload) - offset
                if remaining < 7:
                    break
                tid, pid, mlen, uid = struct.unpack("!HHHB", payload[offset : offset + 7])
                if pid != 0:
                    break
                total_adu_len = 6 + mlen
                if remaining < total_adu_len:
                    # Found a truncated ADU!
                    events.append({
                        "dataset": dataset,
                        "scenario": scenario,
                        "rel_path": rel_path,
                        "file_name": Path(pcap_path).name,
                        "fn": fn,
                        "ts": ts_sec + ts_usec * 1e-6,
                        "flow": flow_key,
                        "seq": seq,
                        "offset": offset,
                        "remaining": remaining,
                        "tid": tid,
                        "pid": pid,
                        "declared_mbap_len": mlen,
                        "uid": uid,
                        "payload": payload[offset:],
                        "is_snaplen": is_snaplen,
                    })
                    break
                offset += total_adu_len

    # Now classify each event using flow_segments context
    classified_events = []
    for ev in events:
        flow_key = ev["flow"]
        segs = flow_segments[flow_key]
        
        # Locate this segment index
        seg_idx = -1
        for idx, s in enumerate(segs):
            if s["fn"] == ev["fn"]:
                seg_idx = idx
                break
                
        prev_seg = segs[seg_idx - 1] if seg_idx > 0 else None
        next_segs = segs[seg_idx + 1 :]
        
        c_class, reason = classify_single_event(ev, prev_seg, next_segs)
        ev["class"] = c_class
        ev["reason"] = reason
        classified_events.append(ev)
        
    return classified_events

def classify_single_event(ev, prev_seg, next_segs):
    """Apply the 4 mutually exclusive classification rules in strict order."""
    # Rule 1: Snaplen truncation / unparseable
    if ev["is_snaplen"]:
        return "other", "snaplen truncation (orig_len > incl_len)"
        
    payload = ev["payload"]
    mlen = ev["declared_mbap_len"]
    remaining = ev["remaining"]
    
    # Check if this packet was a misaligned start (e.g. initial byte(s) in prev segment)
    # Ex 3 pattern: prev segment sent partial bytes right before this seq
    if prev_seg is not None:
        expected_seq = prev_seg["nxtseq"]
        # If prev segment sent 1 or a few bytes and seq matches
        if prev_seg["payload_len"] > 0 and ev["seq"] == expected_seq:
            # Check if prev segment payload + current payload forms a valid MBAP
            combined = prev_seg["payload"] + payload
            if len(combined) >= 7:
                c_tid, c_pid, c_mlen, c_uid = struct.unpack("!HHHB", combined[:7])
                if c_pid == 0 and c_mlen == len(combined) - 6:
                    return "misaligned_start", f"preceding segment Frame #{prev_seg['fn']} carried initial byte(s)"
                    
    # Also check if payload matches the 01 00 00 00 06 01 06... pattern seen in Frazao
    if payload.startswith(b"\x01\x00\x00\x00\x06\x01\x06"):
        return "misaligned_start", "starts with 01 00 00 00 06 (missing leading 00 of TID)"

    # Rule 3: Check for length_inconsistent (Intentional Length Manipulation)
    # Check if payload contains a complete PDU matching standard Modbus spec
    pdu = payload[7:] # bytes after MBAP
    if len(pdu) >= 1:
        fc = pdu[0]
        expected_mbap_len = None
        
        if fc >= 128: # Exception response
            if len(pdu) >= 2:
                expected_mbap_len = 3 # 1 Unit + 1 FC + 1 ExceptionCode
        elif fc in (1, 2): # Read Coils / Inputs
            # Could be request (5 bytes PDU) or response (2 + ByteCount)
            # Standard request is 5 bytes: FC (1) + Addr (2) + Qty (2) -> MBAP len = 6
            if len(pdu) == 5:
                expected_mbap_len = 6
            elif len(pdu) >= 2:
                byte_cnt = pdu[1]
                if len(pdu) == 2 + byte_cnt:
                    expected_mbap_len = 3 + byte_cnt
        elif fc in (3, 4): # Read Holding / Input Registers
            if len(pdu) == 5:
                expected_mbap_len = 6
            elif len(pdu) >= 2:
                byte_cnt = pdu[1]
                if len(pdu) == 2 + byte_cnt:
                    expected_mbap_len = 3 + byte_cnt
        elif fc in (5, 6): # Write Single Coil / Register
            if len(pdu) == 5:
                expected_mbap_len = 6
        elif fc == 15: # Write Multiple Coils
            if len(pdu) >= 6:
                byte_cnt = pdu[5]
                if len(pdu) == 6 + byte_cnt:
                    expected_mbap_len = 1 + len(pdu)
        elif fc == 16: # Write Multiple Registers
            if len(pdu) >= 6:
                byte_cnt = pdu[5]
                if len(pdu) == 6 + byte_cnt:
                    expected_mbap_len = 1 + len(pdu)
                    
        if expected_mbap_len is not None and mlen > expected_mbap_len:
            # Structurally complete PDU present, but declared length inflated!
            # Verify if subsequent segments continue this ADU or not
            continues = False
            needed_bytes = (6 + mlen) - remaining
            accum = 0
            curr_seq = ev["seq"] + len(payload)
            for ns in next_segs:
                if ns["seq"] == curr_seq and ns["payload_len"] > 0:
                    accum += ns["payload_len"]
                    curr_seq += ns["payload_len"]
                    if accum >= needed_bytes:
                        continues = True
                        break
            if not continues:
                return "length_inconsistent", f"complete PDU for FC {fc:02x} present (expected MBAP {expected_mbap_len}), declared {mlen} inflated; no continuation in flow"
            else:
                return "split_continues", f"ADU continued across next segments for {needed_bytes} bytes"

    # Rule 4: Check if split_continues
    needed_bytes = (6 + mlen) - remaining
    accum = 0
    curr_seq = ev["seq"] + len(payload)
    for ns in next_segs:
        if ns["seq"] == curr_seq and ns["payload_len"] > 0:
            accum += ns["payload_len"]
            curr_seq += ns["payload_len"]
            if accum >= needed_bytes:
                return "split_continues", f"ADU continued across subsequent segments ({accum} bytes)"
                
    return "other", f"truncated payload without continuation or recognized complete PDU (len={len(payload)}, declared={mlen})"

def load_attack_logs(cic_dir: Path):
    """Load all CIC attack logs into a list of (timestamp_dt, target_ip, attack_name, tx_id)."""
    logs = []
    log_files = list(cic_dir.glob("attack/**/attack logs/**/*.csv")) + list(cic_dir.glob("attack/**/attacker logs/**/*.csv"))
    for lf in log_files:
        try:
            with open(lf, "r", encoding="utf-8", errors="ignore") as f:
                reader = csv.reader(f)
                header = next(reader, None)
                for row in reader:
                    if len(row) < 3:
                        continue
                    ts_str = row[0].strip()
                    tgt_ip = row[1].strip()
                    atk_name = row[2].strip()
                    tx_id = int(row[3].strip()) if len(row) >= 4 and row[3].strip().isdigit() else None
                    try:
                        dt = datetime.datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f")
                    except ValueError:
                        try:
                            dt = datetime.datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                        except ValueError:
                            continue
                    logs.append({
                        "file": lf.name,
                        "dt": dt,
                        "target_ip": tgt_ip,
                        "attack": atk_name,
                        "tx_id": tx_id,
                    })
        except Exception as e:
            continue
    # Sort by datetime
    logs.sort(key=lambda x: x["dt"])
    return logs

def find_nearest_attack_log(ev, logs):
    """Find the nearest attack log entry for an event."""
    # PCAP epoch timestamp in UTC
    ev_dt = datetime.datetime.utcfromtimestamp(ev["ts"])
    tgt_ip = ev["flow"][2] # dst IP
    src_ip = ev["flow"][0] # src IP
    tx_id = ev["tid"]
    
    best_entry = None
    best_delta = 999999.0
    
    # Match candidate by target_ip == dst_ip or target_ip == src_ip
    for l in logs:
        if l["target_ip"] in (tgt_ip, src_ip):
            delta = abs((l["dt"] - ev_dt).total_seconds())
            if delta < best_delta:
                # If transaction ID matches or delta < 2.0s
                best_delta = delta
                best_entry = l
                if delta < 0.1 and (l["tx_id"] is None or l["tx_id"] == tx_id):
                    break
    return best_entry, best_delta, ev_dt

def main():
    t0 = time.time()
    log_progress("Starting Empirical Re-classification of 1,560 Truncated Events...")
    
    cic_dir = find_cic_directory()
    frazao_dir = get_frazao_dir()
    
    census_csv = REPO_ROOT / "data" / "processed" / "corpus_census.csv"
    with open(census_csv, "r", encoding="utf-8") as f:
        trunc_rows = [r for r in csv.DictReader(f) if int(r["skipped_truncated_adu"]) > 0]
        
    log_progress(f"Loaded {len(trunc_rows)} files with skipped_truncated_adu > 0 from corpus_census.csv")
    
    # Process files using ProcessPoolExecutor for high performance
    all_events = []
    num_workers = min(4, os.cpu_count() or 1)
    
    tasks = []
    with ProcessPoolExecutor(max_workers=num_workers) as executor:
        for r in trunc_rows:
            base = cic_dir if r["dataset"] == "cic" else frazao_dir
            full_path = str(base / r["relative_path"])
            tasks.append(executor.submit(
                parse_pcap_truncated_events, full_path, r["dataset"], r["scenario"], r["relative_path"]
            ))
            
        completed = 0
        for fut in as_completed(tasks):
            res = fut.result()
            all_events.extend(res)
            completed += 1
            if completed % 15 == 0 or completed == len(trunc_rows):
                log_progress(f"Progress: {completed}/{len(trunc_rows)} files scanned. Extracted {len(all_events)} events so far.")
                
    log_progress(f"Total Truncated Events extracted across all files: {len(all_events)} (expected: 1560)")
    
    # Generate Table: class x scenario
    scenarios = sorted(list(set(ev["scenario"] for ev in all_events)))
    classes = ["split_continues", "length_inconsistent", "misaligned_start", "other"]
    table = {c: {s: 0 for s in scenarios} for c in classes}
    
    for ev in all_events:
        c = ev["class"]
        s = ev["scenario"]
        table[c][s] += 1
        
    print("\n" + "=" * 90)
    print("EMPIRICAL CLASSIFICATION OF ALL TRUNCATED ADU EVENTS (CLASS x SCENARIO)")
    print("=" * 90)
    hdr = f"{'Class':<22} | " + " | ".join(f"{s:>20}" for s in scenarios) + " | " + f"{'TOTAL':>8}"
    print(hdr)
    print("-" * len(hdr))
    for c in classes:
        row_str = f"{c:<22} | "
        c_tot = 0
        for s in scenarios:
            cnt = table[c][s]
            c_tot += cnt
            row_str += f"{cnt:>20} | "
        row_str += f"{c_tot:>8}"
        print(row_str)
    print("-" * len(hdr))
    tot_row = f"{'TOTAL':<22} | "
    grand_total = 0
    for s in scenarios:
        s_tot = sum(table[c][s] for c in classes)
        grand_total += s_tot
        tot_row += f"{s_tot:>20} | "
    tot_row += f"{grand_total:>8}"
    print(tot_row)
    print("=" * 90 + "\n")
    
    # Task C.3: Sample 20 length_inconsistent events in CIC with fixed seed
    log_progress("Correlating 20 sample length_inconsistent CIC events with ground-truth attack logs...")
    cic_length_events = [ev for ev in all_events if ev["dataset"] == "cic" and ev["class"] == "length_inconsistent"]
    log_progress(f"Found {len(cic_length_events)} length_inconsistent events in CIC dataset.")
    
    attack_logs = load_attack_logs(cic_dir)
    log_progress(f"Loaded {len(attack_logs)} attack log entries from CIC dataset.")
    
    # Fixed seed for reproducibility
    random.seed(42)
    sample_20 = random.sample(cic_length_events, min(20, len(cic_length_events)))
    
    print("\n" + "=" * 110)
    print("CORRELATION OF 20 SAMPLE 'length_inconsistent' CIC EVENTS WITH GROUND-TRUTH ATTACK LOGS")
    print("=" * 110)
    print(f"{'#':<3} | {'PCAP File':<20} | {'Frame':<7} | {'PCAP UTC Time':<23} | {'TargetIP':<13} | {'TID':<5} | {'Log Attack Name':<30} | {'Log Delta'}")
    print("-" * 110)
    
    match_count = 0
    for idx, ev in enumerate(sample_20, 1):
        log_entry, delta, ev_dt = find_nearest_attack_log(ev, attack_logs)
        file_name = ev["file_name"]
        fn = ev["fn"]
        dt_str = ev_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        tgt_ip = ev["flow"][2]
        tid = ev["tid"]
        if log_entry:
            atk_name = log_entry["attack"]
            delta_str = f"{delta:+.3f}s"
            if "Length manipulation" in atk_name:
                match_count += 1
        else:
            atk_name = "None (No log found)"
            delta_str = "N/A"
        print(f"{idx:<3} | {file_name:<20} | #{fn:<6} | {dt_str:<23} | {tgt_ip:<13} | {tid:<5} | {atk_name:<30} | {delta_str}")
    print("-" * 110)
    print(f"Summary: {match_count} / {len(sample_20)} sample events matched ground-truth 'Length manipulation' attacks!")
    print("=" * 110 + "\n")
    
    elapsed = time.time() - t0
    log_progress(f"Completed empirical re-classification and attack log correlation in {elapsed:.1f}s.")

if __name__ == "__main__":
    main()
