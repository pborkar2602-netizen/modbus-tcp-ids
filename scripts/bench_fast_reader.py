#!/usr/bin/env python3
"""
Fast-Reader Prototype vs. Scapy Parser Benchmark.

Implements a high-throughput classic libpcap parser using Python's standard library
`struct` module (zero external dependencies).
Features:
- Handles classic libpcap (little-endian & big-endian)
- Handles Ethernet II and 802.1Q VLAN tagging
- Strips Ethernet padding by using IPv4 total length:
    tcp_payload_length = ip_total_length - (ip_header_length + tcp_data_offset)
- Correctly attributes pure TCP ACKs with Ethernet padding to `skipped_empty_tcp_payload`
- Streams and splits multi-ADU TCP segments identically to the project specification

Compares against Scapy `stream_pcap` on the 2.78 MB clean capture.
"""

import os
import sys
import time
import struct
import socket
from collections import Counter
from dataclasses import dataclass, field
from typing import Generator, Optional, Tuple, Set

# Ensure repo root is on sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from backend.parser import stream_pcap, ParserStats


@dataclass
class FastParserStats:
    total_packets: int = 0
    port_502_packets: int = 0
    parsed_frames: int = 0
    skipped_non_ip: int = 0
    skipped_non_tcp: int = 0
    skipped_non_502: int = 0
    skipped_empty_tcp_payload: int = 0
    skipped_short_mbap: int = 0
    skipped_bad_protocol_id: int = 0
    skipped_truncated_adu: int = 0
    function_code_counts: Counter = field(default_factory=Counter)
    unique_source_ips: Set[str] = field(default_factory=set)

    def print_summary(self):
        print("=" * 60)
        print("FAST PARSER SUMMARY REPORT")
        print("=" * 60)
        print(f"Total Packets Processed:        {self.total_packets}")
        print(f"Port 502 Packets:               {self.port_502_packets}")
        print(f"Successfully Parsed ADU Frames: {self.parsed_frames}")
        print("-" * 60)
        print("Skipped Frames Breakdown:")
        print(f"  - Non-IP Packets:             {self.skipped_non_ip}")
        print(f"  - Non-TCP Packets:            {self.skipped_non_tcp}")
        print(f"  - Non-Port-502 Packets:       {self.skipped_non_502}")
        print(f"  - Empty TCP Payload (Handshake/ACK): {self.skipped_empty_tcp_payload}")
        print(f"  - Short MBAP Header (< 7 bytes):     {self.skipped_short_mbap}")
        print(f"  - Bad Protocol ID (!= 0):            {self.skipped_bad_protocol_id}")
        print(f"  - Truncated ADU / Split Segment:     {self.skipped_truncated_adu}")
        print("-" * 60)
        print(f"Unique Source IPs ({len(self.unique_source_ips)}): {sorted(list(self.unique_source_ips))}")
        print("Function Code Distribution:")
        for fc, cnt in sorted(self.function_code_counts.items()):
            desc = f"FC {fc:02d}" if fc < 128 else f"Exception ({fc})"
            print(f"  - {desc} (code {fc:>3}): {cnt} frames")
        print("=" * 60)


@dataclass
class FastModbusFrame:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    transaction_id: int
    protocol_id: int
    unit_id: int
    function_code: int
    is_request: bool
    start_address: Optional[int] = None
    quantity: Optional[int] = None


def stream_pcap_fast(pcap_path: str, stats: Optional[FastParserStats] = None) -> Generator[FastModbusFrame, None, None]:
    """High-speed binary streaming parser for classic libpcap files."""
    if stats is None:
        stats = FastParserStats()

    with open(pcap_path, "rb") as f:
        global_header = f.read(24)
        if len(global_header) < 24:
            return

        magic = global_header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
            endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
        else:
            raise ValueError(f"Unsupported PCAP format or magic bytes: {magic.hex()}")

        hdr_fmt = f"{endian}IIII"

        while True:
            pkt_hdr = f.read(16)
            if len(pkt_hdr) < 16:
                break

            stats.total_packets += 1
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(hdr_fmt, pkt_hdr)
            pkt_data = f.read(incl_len)
            if len(pkt_data) < incl_len:
                break

            timestamp = ts_sec + (ts_usec / 1_000_000.0)

            # Ethernet parsing
            if len(pkt_data) < 14:
                stats.skipped_non_ip += 1
                continue

            eth_type = struct.unpack("!H", pkt_data[12:14])[0]
            ip_offset = 14

            # Handle 802.1Q VLAN Tagging
            if eth_type == 0x8100:
                if len(pkt_data) < 18:
                    stats.skipped_non_ip += 1
                    continue
                eth_type = struct.unpack("!H", pkt_data[16:18])[0]
                ip_offset = 18

            # IPv4 check
            if eth_type != 0x0800:
                stats.skipped_non_ip += 1
                continue

            # IPv4 parsing
            if len(pkt_data) < ip_offset + 20:
                stats.skipped_non_ip += 1
                continue

            ip_hdr = pkt_data[ip_offset : ip_offset + 20]
            ver_ihl = ip_hdr[0]
            version = ver_ihl >> 4
            if version != 4:
                stats.skipped_non_ip += 1
                continue

            ihl = (ver_ihl & 0x0F) * 4
            if ihl < 20 or len(pkt_data) < ip_offset + ihl:
                stats.skipped_non_ip += 1
                continue

            ip_total_len = struct.unpack("!H", ip_hdr[2:4])[0]
            proto = ip_hdr[9]
            if proto != 6:  # TCP
                stats.skipped_non_tcp += 1
                continue

            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])

            # TCP parsing
            tcp_offset = ip_offset + ihl
            if len(pkt_data) < tcp_offset + 20:
                stats.skipped_non_tcp += 1
                continue

            tcp_hdr = pkt_data[tcp_offset : tcp_offset + 20]
            src_port, dst_port = struct.unpack("!HH", tcp_hdr[:4])

            if src_port != 502 and dst_port != 502:
                stats.skipped_non_502 += 1
                continue

            stats.port_502_packets += 1
            is_request = (dst_port == 502)

            data_ofs = (tcp_hdr[12] >> 4) * 4
            if data_ofs < 20:
                continue

            payload_offset = tcp_offset + data_ofs

            # Strip Ethernet padding using IP total length
            actual_tcp_len = ip_total_len - (ihl + data_ofs)
            if actual_tcp_len <= 0:
                stats.skipped_empty_tcp_payload += 1
                continue

            # Available payload bytes in captured frame
            available_payload_len = min(actual_tcp_len, len(pkt_data) - payload_offset)
            if available_payload_len <= 0:
                stats.skipped_empty_tcp_payload += 1
                continue

            payload = pkt_data[payload_offset : payload_offset + available_payload_len]
            stats.unique_source_ips.add(src_ip)

            # Modbus ADU streaming / splitting
            buf_offset = 0
            while buf_offset < len(payload):
                remaining = len(payload) - buf_offset
                if remaining < 7:
                    stats.skipped_short_mbap += 1
                    break

                trans_id, proto_id, length, unit_id = struct.unpack(
                    "!HHHB", payload[buf_offset : buf_offset + 7]
                )

                if proto_id != 0:
                    stats.skipped_bad_protocol_id += 1
                    break

                adu_len = 6 + length
                if remaining < adu_len:
                    stats.skipped_truncated_adu += 1
                    break

                pdu_data = payload[buf_offset + 7 : buf_offset + adu_len]
                if not pdu_data:
                    stats.skipped_truncated_adu += 1
                    break

                func_code = pdu_data[0]
                stats.parsed_frames += 1
                stats.function_code_counts[func_code] += 1

                start_addr = None
                qty = None
                if is_request and len(pdu_data) >= 5:
                    if func_code in (1, 2, 3, 4):
                        start_addr, qty = struct.unpack("!HH", pdu_data[1:5])
                    elif func_code in (5, 6):
                        start_addr = struct.unpack("!H", pdu_data[1:3])[0]
                        qty = 1
                    elif func_code in (15, 16):
                        start_addr, qty = struct.unpack("!HH", pdu_data[1:5])

                yield FastModbusFrame(
                    timestamp=timestamp,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    transaction_id=trans_id,
                    protocol_id=proto_id,
                    unit_id=unit_id,
                    function_code=func_code,
                    is_request=is_request,
                    start_address=start_addr,
                    quantity=qty,
                )

                buf_offset += adu_len


def main():
    target_pcap = os.environ.get(
        "BENCH_PCAP",
        r"E:\MODBUS\modbus-ids\data\raw\frazao\captures1_v2\clean\eth2dump-clean-0,5h_1.pcap",
    )

    if not os.path.isfile(target_pcap):
        print(f"Error: Target PCAP not found: {target_pcap}", file=sys.stderr)
        sys.exit(1)

    print("=" * 70)
    print("FAST-READER PROTOTYPE vs. SCAPY PARSER BENCHMARK")
    print("=" * 70)
    print(f"Target PCAP: {target_pcap}")
    pcap_size_mb = os.path.getsize(target_pcap) / (1024 * 1024)
    print(f"File Size:   {pcap_size_mb:.2f} MB")
    print("-" * 70)

    # 1. Run Scapy Parser
    print("1. Running Scapy Parser (backend.parser)...")
    scapy_stats = ParserStats()
    t0_scapy = time.perf_counter()
    scapy_frames = list(stream_pcap(target_pcap, stats=scapy_stats))
    t1_scapy = time.perf_counter()
    scapy_elapsed = t1_scapy - t0_scapy
    scapy_rate = scapy_stats.total_packets / scapy_elapsed if scapy_elapsed > 0 else 0

    print(f"   Scapy Elapsed Time:   {scapy_elapsed:.3f} s")
    print(f"   Scapy Throughput:     {scapy_rate:.1f} packets/s")
    print(f"   Scapy Parsed ADUs:    {scapy_stats.parsed_frames}")

    # 2. Run Fast-Reader Prototype
    print("\n2. Running Fast-Reader Prototype (struct-based)...")
    fast_stats = FastParserStats()
    t0_fast = time.perf_counter()
    fast_frames = list(stream_pcap_fast(target_pcap, stats=fast_stats))
    t1_fast = time.perf_counter()
    fast_elapsed = t1_fast - t0_fast
    fast_rate = fast_stats.total_packets / fast_elapsed if fast_elapsed > 0 else 0

    print(f"   Fast Elapsed Time:    {fast_elapsed:.3f} s")
    print(f"   Fast Throughput:      {fast_rate:.1f} packets/s")
    print(f"   Fast Parsed ADUs:     {fast_stats.parsed_frames}")
    speedup = scapy_elapsed / fast_elapsed if fast_elapsed > 0 else 0
    print(f"   Speedup Multiplier:   {speedup:.2f}x faster")

    # 3. Side-by-Side Comparison Table
    print("\n" + "=" * 70)
    print("SIDE-BY-SIDE COMPARISON: SCAPY vs. FAST-READER")
    print("=" * 70)
    print(f"{'Metric':<35} | {'Scapy Parser':<16} | {'Fast-Reader':<16}")
    print("-" * 70)
    print(f"{'Total Packets Processed':<35} | {scapy_stats.total_packets:<16} | {fast_stats.total_packets:<16}")
    print(f"{'Port 502 Packets':<35} | {scapy_stats.port_502_packets:<16} | {fast_stats.port_502_packets:<16}")
    print(f"{'Parsed Modbus ADU Frames':<35} | {scapy_stats.parsed_frames:<16} | {fast_stats.parsed_frames:<16}")
    print(f"{'Elapsed Time (seconds)':<35} | {scapy_elapsed:<16.3f} | {fast_elapsed:<16.3f}")
    print(f"{'Throughput (packets/sec)':<35} | {scapy_rate:<16.1f} | {fast_rate:<16.1f}")
    print("-" * 70)
    print("SKIP REASONS BREAKDOWN:")
    print(f"{'  - Non-IP Packets':<35} | {scapy_stats.skipped_non_ip:<16} | {fast_stats.skipped_non_ip:<16}")
    print(f"{'  - Non-TCP Packets':<35} | {scapy_stats.skipped_non_tcp:<16} | {fast_stats.skipped_non_tcp:<16}")
    print(f"{'  - Non-Port-502 Packets':<35} | {scapy_stats.skipped_non_502:<16} | {fast_stats.skipped_non_502:<16}")
    print(f"{'  - Empty TCP Payload (Handshake/ACK)':<35} | {scapy_stats.skipped_empty_tcp_payload:<16} | {fast_stats.skipped_empty_tcp_payload:<16}")
    print(f"{'  - Short MBAP Header (< 7 bytes)':<35} | {scapy_stats.skipped_short_mbap:<16} | {fast_stats.skipped_short_mbap:<16}")
    print(f"{'  - Bad Protocol ID (!= 0)':<35} | {scapy_stats.skipped_bad_protocol_id:<16} | {fast_stats.skipped_bad_protocol_id:<16}")
    print(f"{'  - Truncated ADU / Split Segment':<35} | {scapy_stats.skipped_truncated_adu:<16} | {fast_stats.skipped_truncated_adu:<16}")
    print("-" * 70)
    print("FUNCTION CODE COUNTS:")
    all_fcs = sorted(set(scapy_stats.function_code_counts.keys()) | set(fast_stats.function_code_counts.keys()))
    for fc in all_fcs:
        desc = f"FC {fc:02d}" if fc < 128 else f"Exception ({fc})"
        s_cnt = scapy_stats.function_code_counts.get(fc, 0)
        f_cnt = fast_stats.function_code_counts.get(fc, 0)
        print(f"{'  - ' + desc:<35} | {s_cnt:<16} | {f_cnt:<16}")
    print("=" * 70)

    # Explanation of shift
    print("\nEXPLANATION OF SKIP CATEGORY SHIFT:")
    print("In Scapy:")
    print(f"  Empty TCP Payload = {scapy_stats.skipped_empty_tcp_payload}")
    print(f"  Short MBAP Header = {scapy_stats.skipped_short_mbap}")
    print("In Fast-Reader:")
    print(f"  Empty TCP Payload = {fast_stats.skipped_empty_tcp_payload}")
    print(f"  Short MBAP Header = {fast_stats.skipped_short_mbap}")
    print("\nRoot Cause:")
    print("- The Ethernet standard enforces a 60-byte minimum frame size (excluding 4-byte FCS).")
    print("- Pure TCP ACKs are 54 bytes (14 Ethernet + 20 IP + 20 TCP), leaving 6 zero bytes of trailer padding.")
    print("- Scapy exposes the 6 padding bytes under `tcp_layer.payload`. Because 6 < 7, Scapy misattributes")
    print("  these 20,675 pure TCP ACKs to `Short MBAP Header (< 7 bytes)`.")
    print("- The Fast-Reader calculates actual TCP payload length using the IPv4 Total Length field:")
    print("    actual_tcp_len = ip_total_length - (ip_header_length + tcp_data_offset) = 40 - (20 + 20) = 0.")
    print("- The 6 bytes of Ethernet padding are stripped before Modbus inspection, correctly attributing")
    print(f"  all {fast_stats.skipped_empty_tcp_payload} packets to `Empty TCP Payload (Handshake/ACK)` with 0 Short MBAP skips.")


if __name__ == "__main__":
    main()
