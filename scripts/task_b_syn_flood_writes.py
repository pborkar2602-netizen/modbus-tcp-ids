"""
Task B: Testing the SYN-Flood Writes Hypothesis
Analyzes:
1. eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap (referenced as 4h in prompt; 6h on disk)
2. eth2dump-tcpSYNFloodDDoS5m-6h_1.pcap  (referenced as 4h in prompt; 6h on disk)
3. eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap (1h file)

Prints per 10-minute bin:
- TCP SYNs to 502 (raw packets)
- RST/FIN packets from 502 (raw packets)
- FC 06 requests (assembler)
- FC 06 responses (assembler)
- FC 03 requests (assembler)
- FC 03 responses (assembler)
- First 20 writes with whether each has a response (same tx_id) within 1 s.
"""

import os
import sys
import struct
import socket
from pathlib import Path
from collections import defaultdict
from typing import List, Dict, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.parser.assembler import stream_pcap as stream_assembler
from backend.parser.fast_reader import _parse_global_header

OUTPUT_PATH = REPO_ROOT / "data/processed/task_b_syn_flood_report.txt"

TARGET_FILES = [
    ("30m-1h", REPO_ROOT / "data/raw/frazao/captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap"),
    ("5m-6h", REPO_ROOT / "data/raw/frazao/captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS5m-6h_1.pcap"),
    ("30m-6h", REPO_ROOT / "data/raw/frazao/captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap"),
]


def parse_raw_tcp_stats(pcap_path: Path):
    """Fast raw parser to count TCP SYNs and RST/FIN packets."""
    syn_bins = defaultdict(int)
    rst_fin_bins = defaultdict(int)
    t0 = None

    with open(pcap_path, "rb") as f:
        global_hdr = f.read(24)
        endian_char, time_divisor = _parse_global_header(global_hdr)
        rec_hdr_fmt = f"{endian_char}IIII"

        while True:
            rec_hdr = f.read(16)
            if len(rec_hdr) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(rec_hdr_fmt, rec_hdr)
            pkt_time = ts_sec + (ts_usec / time_divisor)
            pkt_data = f.read(incl_len)

            if t0 is None:
                t0 = pkt_time
            bin_idx = int((pkt_time - t0) // 600)

            # Parse Ethernet
            if len(pkt_data) < 14:
                continue
            eth_type = struct.unpack(">H", pkt_data[12:14])[0]
            offset = 14
            if eth_type == 0x8100:  # 802.1Q VLAN
                eth_type = struct.unpack(">H", pkt_data[16:18])[0]
                offset = 18

            if eth_type != 0x0800:  # IPv4 only
                continue

            # Parse IPv4
            if len(pkt_data) < offset + 20:
                continue
            ver_ihl = pkt_data[offset]
            ihl = (ver_ihl & 0x0F) * 4
            protocol = pkt_data[offset + 9]

            if protocol != 6:  # TCP only
                continue

            tcp_offset = offset + ihl
            if len(pkt_data) < tcp_offset + 14:
                continue

            src_port, dst_port = struct.unpack(">HH", pkt_data[tcp_offset : tcp_offset + 4])
            flags = pkt_data[tcp_offset + 13]

            # TCP SYNs to port 502: SYN set (0x02) and ACK not set (0x10)
            if dst_port == 502 and (flags & 0x02) and not (flags & 0x10):
                syn_bins[bin_idx] += 1

            # RST or FIN from port 502: RST (0x04) or FIN (0x01)
            if src_port == 502 and ((flags & 0x04) or (flags & 0x01)):
                rst_fin_bins[bin_idx] += 1

    return t0, syn_bins, rst_fin_bins


def analyze_file(label: str, pcap_path: Path):
    print(f"\nAnalyzing {label}: {pcap_path.name}...", flush=True)
    t0, syn_bins, rst_fin_bins = parse_raw_tcp_stats(pcap_path)

    # Assembler packets
    fc06_req_bins = defaultdict(int)
    fc06_resp_bins = defaultdict(int)
    fc03_req_bins = defaultdict(int)
    fc03_resp_bins = defaultdict(int)

    all_fc06_writes = []
    all_fc06_resps = []

    for pkt in stream_assembler(str(pcap_path)):
        bin_idx = int((pkt.timestamp - t0) // 600)
        if pkt.function_code == 6:
            if pkt.is_request:
                fc06_req_bins[bin_idx] += 1
                all_fc06_writes.append(pkt)
            else:
                fc06_resp_bins[bin_idx] += 1
                all_fc06_resps.append(pkt)
        elif pkt.function_code == 3:
            if pkt.is_request:
                fc03_req_bins[bin_idx] += 1
            else:
                fc03_resp_bins[bin_idx] += 1

    max_bin = max(
        max(syn_bins.keys(), default=0),
        max(rst_fin_bins.keys(), default=0),
        max(fc06_req_bins.keys(), default=0),
        max(fc03_req_bins.keys(), default=0),
    )

    lines = []
    lines.append("=" * 110)
    lines.append(f"CAPTURE: {pcap_path.name} ({label})")
    lines.append("=" * 110)
    lines.append(f"{'Bin (10m)':<10} | {'SYNs to 502':<12} | {'RST/FIN from 502':<16} | {'FC06 Req':<10} | {'FC06 Resp':<10} | {'FC03 Req':<10} | {'FC03 Resp':<10}")
    lines.append("-" * 110)

    for b in range(max_bin + 1):
        bin_label = f"[{b*10:>2}-{(b+1)*10:>2}m]"
        s_cnt = syn_bins.get(b, 0)
        rf_cnt = rst_fin_bins.get(b, 0)
        w_req = fc06_req_bins.get(b, 0)
        w_resp = fc06_resp_bins.get(b, 0)
        r_req = fc03_req_bins.get(b, 0)
        r_resp = fc03_resp_bins.get(b, 0)
        lines.append(f"{bin_label:<10} | {s_cnt:<12} | {rf_cnt:<16} | {w_req:<10} | {w_resp:<10} | {r_req:<10} | {r_resp:<10}")

    lines.append("-" * 110)
    tot_syn = sum(syn_bins.values())
    tot_rf = sum(rst_fin_bins.values())
    tot_w_req = sum(fc06_req_bins.values())
    tot_w_resp = sum(fc06_resp_bins.values())
    tot_r_req = sum(fc03_req_bins.values())
    tot_r_resp = sum(fc03_resp_bins.values())
    lines.append(f"{'TOTAL':<10} | {tot_syn:<12} | {tot_rf:<16} | {tot_w_req:<10} | {tot_w_resp:<10} | {tot_r_req:<10} | {tot_r_resp:<10}")
    lines.append("=" * 110)

    # First 20 writes check
    lines.append("\nFIRST 20 FC 06 WRITES AND 1-SECOND RESPONSE PAIRING CHECK:")
    lines.append(f"{'#':<3} | {'Timestamp':<17} | {'TID':>5} | {'Client Port':>11} | {'Reg Addr':>8} | {'Value':>6} | {'Has Resp <= 1s?':>15}")
    lines.append("-" * 80)

    # Index responses by tx_id and timestamp for pairing
    resp_by_tx = defaultdict(list)
    for r in all_fc06_resps:
        resp_by_tx[r.transaction_id].append(r)

    paired_count = 0
    for idx, w in enumerate(all_fc06_writes[:20], 1):
        # Find response with same TID within 1.0s
        has_resp = False
        candidates = resp_by_tx.get(w.transaction_id, [])
        for c in candidates:
            if 0.0 <= (c.timestamp - w.timestamp) <= 1.0:
                has_resp = True
                break
        if has_resp:
            paired_count += 1
        lines.append(f"{idx:<3} | {w.timestamp:<17.6f} | {w.transaction_id:>5} | {w.src_port:>11} | {w.start_address:>8} | {w.quantity:>6} | {str(has_resp):>15}")

    lines.append("-" * 80)
    lines.append(f"First 20 writes paired: {paired_count} / {min(20, len(all_fc06_writes))}")
    lines.append("\n")

    return "\n".join(lines)


def main():
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    report_parts = []
    for label, pcap_path in TARGET_FILES:
        if not pcap_path.exists():
            report_parts.append(f"MISSING FILE: {pcap_path}")
            continue
        report_parts.append(analyze_file(label, pcap_path))

    full_report = "\n".join(report_parts)
    print(full_report)
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        f.write(full_report)
    print(f"\nWritten Task B report to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
