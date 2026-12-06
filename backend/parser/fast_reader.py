"""
High-Performance Struct-Based Modbus PCAP Streaming Parser.
Workstream: Workstream 2 (Ingestion & Testbed)

Production streaming parser implementing zero-copy classic libpcap parsing
using Python's standard library `struct` module (zero external dependencies).

Design & Guarantees:
1. Public Interface:
   `stream_pcap(pcap_path, stats=None, max_tracked_flows=200000)` yields `ModbusPacket` instances
   and updates the standard `ParserStats` object identically to the reference Scapy parser.
2. Timestamps:
   Outputs raw Unix epoch timestamps directly as recorded in packet headers without
   applying any timezone shift.
3. Link-Type Validation:
   Inspects the global header `network` field. Requires `LINKTYPE_ETHERNET` (1).
   Any non-Ethernet link-type raises an explicit ValueError.
4. Magic Numbers & Precision:
   Supports standard microsecond resolution and nanosecond resolution in both
   little-endian and big-endian byte orders:
   - 0xd4c3b2a1: Little-endian, microsecond (1e-6 s)
   - 0xa1b2c3d4: Big-endian, microsecond (1e-6 s)
   - 0x4d3cb2a1: Little-endian, nanosecond (1e-9 s)
   - 0xa1b23c4d: Big-endian, nanosecond (1e-9 s)
5. Robust Packet Boundaries:
   - Handles IEEE 802.1Q (0x8100) and 802.1ad (0x88A8) VLAN tags.
   - Strips Ethernet padding using IPv4 total length:
       actual_tcp_len = ip_total_length - (ip_header_length + tcp_data_offset)
   - Gracefully handles truncated records at EOF and snaplen-truncated payloads.
6. TCP Retransmission Tracking:
   - Directional 4-tuple tracking: `(src_ip, src_port, dst_ip, dst_port)`
   - 32-bit modular sequence arithmetic handling wraparound at 2**32 via 64-bit unwrapping.
   - Retransmission detection: Flags segment as a retransmission (`is_retransmission=True`)
     if and only if ALL of its payload bytes were already covered by previously observed intervals.
   - The first segment of a flow initializes state and is never flagged.
   - Partial overlaps are NOT flagged as retransmissions and increment `stats.partial_overlap_segments`.
   - Out-of-order segments are NOT flagged as retransmissions.
   - ADUs from flagged segments are yielded with `is_retransmission=True`, never dropped.
   - Flow table capacity capped at 200,000 flows (configurable via `max_tracked_flows`);
     oldest flows are evicted via LRU policy and tracked in `stats.flow_table_evictions`.
"""

import os
import socket
import struct
from collections import OrderedDict
from typing import Generator, List, Optional, Tuple

from backend.schemas.contracts import ModbusPacket
from backend.parser.modbus_parser import (
    ParserStats,
    extract_pdu_address_and_quantity,
    extract_pdu_values_and_byte_count,
)

# DLT / LINKTYPE constants from libpcap (pcap-linktype.7)
LINKTYPE_ETHERNET = 1

# Standard libpcap magic numbers (pcap-savefile.5 / pcap/pcap.h)
MAGIC_MICRO_LE = b"\xd4\xc3\xb2\xa1"  # Little-endian microsecond
MAGIC_MICRO_BE = b"\xa1\xb2\xc3\xd4"  # Big-endian microsecond
MAGIC_NANO_LE  = b"\x4d\x3c\xb2\xa1"  # Little-endian nanosecond
MAGIC_NANO_BE  = b"\xa1\xb2\x3c\x4d"  # Big-endian nanosecond


def _parse_global_header(raw_hdr: bytes) -> Tuple[str, float]:
    """
    Parses classic libpcap 24-byte global header.
    Returns (endian_char, time_divisor).
    Raises ValueError on unsupported magic or non-Ethernet linktype.
    """
    if len(raw_hdr) < 24:
        raise ValueError("PCAP global header is truncated (< 24 bytes)")

    magic = raw_hdr[:4]
    if magic == MAGIC_MICRO_LE:
        endian = "<"
        time_divisor = 1_000_000.0
    elif magic == MAGIC_MICRO_BE:
        endian = ">"
        time_divisor = 1_000_000.0
    elif magic == MAGIC_NANO_LE:
        endian = "<"
        time_divisor = 1_000_000_000.0
    elif magic == MAGIC_NANO_BE:
        endian = ">"
        time_divisor = 1_000_000_000.0
    else:
        raise ValueError(
            f"Unsupported PCAP magic number: 0x{magic.hex()} "
            f"(expected classic libpcap 0xd4c3b2a1, 0xa1b2c3d4, 0x4d3cb2a1, or 0xa1b23c4d)"
        )

    # Offset 20 is uint32 network (link-type)
    network = struct.unpack(endian + "I", raw_hdr[20:24])[0]
    if network != LINKTYPE_ETHERNET:
        raise ValueError(
            f"Unsupported pcap link-type {network}: only LINKTYPE_ETHERNET (1) is currently supported"
        )

    return endian, time_divisor


def _merge_intervals(intervals: List[Tuple[int, int]], new_start: int, new_end: int) -> List[Tuple[int, int]]:
    """Merges a new [new_start, new_end) interval into sorted non-overlapping intervals."""
    new_intervals = []
    inserted = False
    for s, e in intervals:
        if new_end < s:
            if not inserted:
                new_intervals.append((new_start, new_end))
                inserted = True
            new_intervals.append((s, e))
        elif new_start > e:
            new_intervals.append((s, e))
        else:
            new_start = min(new_start, s)
            new_end = max(new_end, e)
    if not inserted:
        new_intervals.append((new_start, new_end))
    return new_intervals


def _track_flow_retransmission(
    flow_table: OrderedDict,
    flow_key: Tuple[str, int, str, int],
    seq_num: int,
    payload_len: int,
    max_tracked_flows: int,
    stats: Optional[ParserStats],
) -> bool:
    """
    Tracks TCP sequence space per directed 4-tuple using 32-bit modular arithmetic.
    Flags segment as a retransmission if ALL payload bytes were previously covered.
    Initializes state on first segment of a flow.
    Partial overlaps increment stats.partial_overlap_segments and are NOT flagged as retransmissions.
    Maintains flow table cap with LRU eviction.
    """
    if flow_key in flow_table:
        st = flow_table[flow_key]
        delta = (seq_num - st["last_seq"]) & 0xFFFFFFFF
        if delta < 0x80000000:
            unwrapped = st["last_unwrapped"] + delta
        else:
            unwrapped = st["last_unwrapped"] - ((0x100000000 - delta) & 0xFFFFFFFF)

        start_64 = unwrapped
        end_64 = start_64 + payload_len

        # Check if all payload bytes are covered by an existing interval
        covered = any(s <= start_64 and end_64 <= e for s, e in st["intervals"])
        if covered:
            if stats is not None:
                stats.retransmitted_segments += 1
            flow_table.move_to_end(flow_key)
            return True

        # Check partial overlap: overlaps at least 1 byte but not fully covered
        part = any(max(s, start_64) < min(e, end_64) for s, e in st["intervals"])
        if part and stats is not None:
            stats.partial_overlap_segments += 1

        st["intervals"] = _merge_intervals(st["intervals"], start_64, end_64)
        if unwrapped > st["last_unwrapped"]:
            st["last_seq"] = seq_num
            st["last_unwrapped"] = unwrapped
        flow_table.move_to_end(flow_key)
        return False
    else:
        # First segment of flow: initialize state
        if len(flow_table) >= max_tracked_flows:
            flow_table.popitem(last=False)
            if stats is not None:
                stats.flow_table_evictions += 1

        flow_table[flow_key] = {
            "last_seq": seq_num,
            "last_unwrapped": seq_num,
            "intervals": [(seq_num, seq_num + payload_len)],
        }
        return False


def stream_pcap(
    pcap_path: str,
    stats: Optional[ParserStats] = None,
    max_tracked_flows: int = 200_000,
) -> Generator[ModbusPacket, None, None]:
    """
    High-speed binary streaming parser yielding ModbusPacket objects.
    Maintains 100% public interface parity with Scapy reference parser.
    """
    if stats is None:
        stats = ParserStats()

    flow_table: OrderedDict = OrderedDict()

    with open(pcap_path, "rb") as f:
        raw_global_hdr = f.read(24)
        if len(raw_global_hdr) < 24:
            return

        endian, time_divisor = _parse_global_header(raw_global_hdr)
        hdr_fmt = f"{endian}IIII"

        while True:
            pkt_hdr = f.read(16)
            if len(pkt_hdr) < 16:
                # Normal EOF or truncated trailing record header
                break

            stats.total_packets += 1
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(hdr_fmt, pkt_hdr)

            pkt_data = f.read(incl_len)
            if len(pkt_data) < incl_len:
                # Truncated record at end of file
                break

            timestamp = float(ts_sec) + (float(ts_frac) / time_divisor)

            # --- Ethernet Layer ---
            if len(pkt_data) < 14:
                stats.skipped_non_ip += 1
                continue

            eth_type = struct.unpack("!H", pkt_data[12:14])[0]
            ip_offset = 14

            # Handle 802.1Q (0x8100) or 802.1ad (0x88A8) VLAN Tags
            while eth_type in (0x8100, 0x88A8):
                if len(pkt_data) < ip_offset + 4:
                    stats.skipped_non_ip += 1
                    break
                eth_type = struct.unpack("!H", pkt_data[ip_offset + 2 : ip_offset + 4])[0]
                ip_offset += 4

            if eth_type != 0x0800:  # Require IPv4 (0x0800); safely skip IPv6 (0x86DD), ARP, etc.
                stats.skipped_non_ip += 1
                continue

            # --- IPv4 Layer ---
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
            if proto != 6:  # Require TCP (6)
                stats.skipped_non_tcp += 1
                continue

            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])

            # --- TCP Layer ---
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

            data_ofs = ((tcp_hdr[12] >> 4) & 0x0F) * 4
            if data_ofs < 20:
                continue

            payload_offset = tcp_offset + data_ofs

            # Calculate actual TCP payload length from IPv4 total length,
            # completely stripping Ethernet trailer zero-padding.
            actual_tcp_len = ip_total_len - (ihl + data_ofs)
            if actual_tcp_len <= 0:
                stats.skipped_empty_tcp_payload += 1
                continue

            # Available bytes in captured buffer (handles snaplen truncation)
            available_payload_len = min(actual_tcp_len, max(0, len(pkt_data) - payload_offset))
            if available_payload_len <= 0:
                stats.skipped_empty_tcp_payload += 1
                continue

            # --- TCP Retransmission Tracking ---
            seq_num = struct.unpack("!I", tcp_hdr[4:8])[0]
            flow_key = (src_ip, src_port, dst_ip, dst_port)
            is_segment_retx = _track_flow_retransmission(
                flow_table, flow_key, seq_num, actual_tcp_len, max_tracked_flows, stats
            )

            payload = pkt_data[payload_offset : payload_offset + available_payload_len]
            payload_len = len(payload)

            # --- Modbus TCP / MBAP Processing ---
            offset = 0
            while offset < payload_len:
                remaining = payload_len - offset
                if remaining < 7:
                    stats.skipped_short_mbap += 1
                    break

                trans_id, proto_id, mbap_len, unit_id = struct.unpack(
                    "!HHHB", payload[offset : offset + 7]
                )

                if proto_id != 0:
                    stats.skipped_bad_protocol_id += 1
                    break

                total_adu_len = 6 + mbap_len
                if remaining < total_adu_len:
                    # Truncated ADU or split across segments
                    stats.skipped_truncated_adu += 1
                    break

                pdu = payload[offset + 7 : offset + total_adu_len]
                if not pdu:
                    stats.skipped_short_mbap += 1
                    break

                func_code = pdu[0]
                is_exception = (func_code >= 128)

                start_addr, qty = extract_pdu_address_and_quantity(
                    func_code, is_request, pdu
                )
                values, bc_inconsistent = extract_pdu_values_and_byte_count(
                    func_code, is_request, pdu
                )

                stats.parsed_frames += 1
                if is_segment_retx:
                    stats.retransmitted_adus += 1
                stats.function_code_counts[func_code] += 1
                stats.unique_source_ips.add(src_ip)

                yield ModbusPacket(
                    timestamp=timestamp,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    transaction_id=trans_id,
                    unit_id=unit_id,
                    function_code=func_code,
                    is_request=is_request,
                    is_exception=is_exception,
                    payload_len=len(pdu),
                    start_address=start_addr,
                    quantity=qty,
                    is_mock=False,
                    is_retransmission=is_segment_retx,
                    decoded_values=values,
                    adus_per_segment=1,
                    byte_count_inconsistent=bc_inconsistent,
                )

                offset += total_adu_len
