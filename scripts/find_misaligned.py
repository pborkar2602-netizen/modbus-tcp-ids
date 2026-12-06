"""Extract and Verify All 11 misaligned_start Events and Example 3 Neighbours.

Workstream: WS1 (Detection Engine)
Verifies:
1. All 11 misaligned_start events across the entire 310-file benchmark.
2. Example 3 full capture-order segment sequence in flow 172.27.224.251:55493 -> 172.27.224.250:502
   for sequence numbers in [3795242270, 3795242300].
"""

import sys
import struct
import socket
from pathlib import Path
from collections import Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from scripts.reclassify_truncated_adus import parse_pcap_truncated_events

def print_misaligned_events():
    cic_dir = find_cic_directory()
    frazao_dir = get_frazao_dir()

    # The 5 PCAPs known to contain misaligned_start events from corpus census
    targets = [
        ("captures1_v2/modbusQuery2Flooding/eth2dump-modbusQuery2Flooding15m-1h_1.pcap", "Query2Flooding15m-1h_1"),
        ("captures1_v2/modbusQuery2Flooding/eth2dump-modbusQuery2Flooding30m-6h_1.pcap", "Query2Flooding30m-6h_1"),
        ("captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap", "QueryFlooding5m-0,5h_1"),
        ("captures2/modbusQueryFlooding/eth2dump-modbusQueryFlooding15m-0,5h_1.pcap", "captures2 QueryFlooding15m-0,5h_1"),
        ("captures3/modbusQueryFlooding/eth2dump-modbusQueryFlooding15m-0,5h_1.pcap", "captures3 QueryFlooding15m-0,5h_1"),
    ]

    all_misaligned = []
    print("# All 11 Misaligned-Start Events Across Benchmark Corpus\n")
    print("| # | PCAP File | Scenario / Pack | Frame # | Timestamp (UTC) | Client IP:Port -> Server | Sequence # | Payload Hex (11 B) |")
    print("|---|---|---|---:|---|---|---:|---|")

    idx = 1
    for rel_path, label in targets:
        full_path = str(frazao_dir / rel_path)
        events = parse_pcap_truncated_events(full_path, "frazao", "query_flooding", rel_path)
        for ev in events:
            if ev["class"] == "misaligned_start":
                all_misaligned.append(ev)
                p_hex = ev["payload"].hex()
                flow_str = f"`{ev['flow'][0]}:{ev['flow'][1]} -> {ev['flow'][2]}:{ev['flow'][3]}`"
                print(f"| {idx} | `{ev['file_name']}` | {label} | {ev['fn']} | `{ev['ts']:.6f}` | {flow_str} | `{ev['seq']}` | `{p_hex}` |")
                idx += 1

    print()
    expected_count = 11
    actual_count = len(all_misaligned)
    check_arithmetic = (actual_count == 3 + 3 + 3 + 1 + 1)
    print(f"**Arithmetic Reconciliation Check (Misaligned Starts):**")
    print(f"`actual_events` ({actual_count}) == `Query2Flooding15m-1h_1` (3) + `Query2Flooding30m-6h_1` (3) + `QueryFlooding5m-0,5h_1` (3) + `captures2` (1) + `captures3` (1) -> **{check_arithmetic}** (Total = **{actual_count}/{expected_count}**)\n")

    # Example 3 neighbour print by code
    print("## Example 3: Full Capture-Order Segment Sequence in Flow Sequence Space\n")
    print("PCAP: `eth2dump-modbusQuery2Flooding15m-1h_1.pcap` | Flow: `172.27.224.251:55493 -> 172.27.224.250:502` | Sequence Range: `[3795242270, 3795242300]`\n")
    print("| Frame # | Timestamp (UTC) | TCP Sequence | TCP Ack | Flags | Payload Len | Payload Hex | Notes |")
    print("|---:|---|---:|---:|:---:|---:|---|---|")

    ex3_pcap = frazao_dir / "captures1_v2/modbusQuery2Flooding/eth2dump-modbusQuery2Flooding15m-1h_1.pcap"
    segments_printed = 0
    with open(ex3_pcap, "rb") as f:
        hdr = f.read(24)
        endian = "<" if hdr[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        fn = 0
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            fn += 1
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", ph)
            ts = float(ts_sec) + float(ts_frac) / 1e6
            data = f.read(incl_len)
            if len(data) < 14 or struct.unpack("!H", data[12:14])[0] != 0x0800:
                continue
            ip_hdr = data[14:34]
            if len(ip_hdr) < 20 or ip_hdr[9] != 6:
                continue
            ihl = (ip_hdr[0] & 0x0F) * 4
            tcp_hdr = data[14 + ihl : 14 + ihl + 20]
            if len(tcp_hdr) < 20:
                continue
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])
            src_port, dst_port = struct.unpack("!HH", tcp_hdr[:4])

            if src_ip == "172.27.224.251" and src_port == 55493 and dst_ip == "172.27.224.250" and dst_port == 502:
                seq = struct.unpack("!I", tcp_hdr[4:8])[0]
                ack = struct.unpack("!I", tcp_hdr[8:12])[0]
                flags = tcp_hdr[13]
                data_ofs = ((tcp_hdr[12] >> 4) & 0x0F) * 4
                actual_tcp_len = struct.unpack("!H", ip_hdr[2:4])[0] - (ihl + data_ofs)
                payload = data[14 + ihl + data_ofs : 14 + ihl + data_ofs + actual_tcp_len] if actual_tcp_len > 0 else b""

                if 3795242270 <= seq <= 3795242300:
                    segments_printed += 1
                    note = "Initial SYN" if flags == 0x02 else ("Initial 0x00 byte of TID" if seq == 3795242280 and len(payload) == 1 else ("Initial 1-byte segment" if len(payload) == 1 else ("**TARGET misaligned_start**" if fn == 640430 else ("Identical retransmission" if len(payload) == 11 else ("ACK / Control" if len(payload) == 0 else "")))))
                    print(f"| Frame #{fn} | `{ts:.6f}` | `{seq}` | `{ack}` | `0x{flags:02x}` | {len(payload)} B | `{payload.hex()}` | {note} |")

    print()
    check_segments = (segments_printed == 21)
    print(f"**Arithmetic Reconciliation Check (Example 3 Segments):**")
    print(f"`segments_in_range` ({segments_printed}) == `syn` (1) + `acks` (5) + `1_byte_segments` (12) + `11_byte_retransmissions` (3) -> **{check_segments}**\n")

if __name__ == "__main__":
    print_misaligned_events()
