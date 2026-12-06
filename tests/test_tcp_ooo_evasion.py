"""
Unit Tests for Out-of-Order (OOO) TCP Reassembly Hardening.
Addresses the Ptacek-Newsham (1998) TCP evasion vulnerability.

Verifies:
1. Two-segment split arriving in reverse order (Seg 2 before Seg 1) is cleanly reassembled.
2. Three-segment out-of-order arrival (Seg 3, Seg 2, then Seg 1) reassembles in sequence.
3. Correct parser stats accounting (ooo_segments_queued, ooo_segments_reassembled).
4. Full ModbusPacket validation: FC 06 (Write Single Register) start_address and decoded_values.
5. Max lookahead bound enforcement (queue overflow triggers graceful resynchronization).
"""

import os
import struct
import tempfile
from pathlib import Path
import pytest

from backend.parser.assembler import stream_pcap_with_bytes, MAX_OOO_SEGMENTS
from backend.parser.modbus_parser import ParserStats


def _build_pcap(packets: list[tuple[float, bytes, int, int, int]]) -> bytes:
    gh = struct.pack("<4sHHiIII", b"\xd4\xc3\xb2\xa1", 2, 4, 0, 0, 65535, 1)
    records = bytearray(gh)

    src_ip_b = bytes([192, 168, 1, 50])
    dst_ip_b = bytes([192, 168, 1, 10])

    for ts, payload, seq, dst_port, flags in packets:
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)

        eth = bytes(6) + bytes(6) + b"\x08\x00"
        ip_total = 40 + len(payload)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 6, 0, src_ip_b, dst_ip_b)
        tcp_hdr = struct.pack("!HHIIBBHHH", 54321, dst_port, seq, 0, 0x50, flags, 65535, 0, 0)

        raw_frame = eth + ip_hdr + tcp_hdr + payload
        rec_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(raw_frame), len(raw_frame))
        records.extend(rec_hdr)
        records.extend(raw_frame)

    return bytes(records)


def _write_temp_pcap(raw_bytes: bytes) -> str:
    fd, path = tempfile.mkstemp(suffix=".pcap")
    os.write(fd, raw_bytes)
    os.close(fd)
    return path


def test_two_segment_out_of_order_reassembly():
    """
    Ptacek-Newsham evasion scenario:
    An attacker splits a Modbus Write Single Register (FC 06) command across two segments:
      Seg 1: MBAP header (7 bytes) at seq=1000
      Seg 2: PDU body (5 bytes) at seq=1007
    The segments arrive out-of-order: Seg 2 arrives BEFORE Seg 1.
    """
    # FC 06: Tx=0x0042, Proto=0, Len=6, Unit=1, FC=6, Addr=100, Val=54321
    # Full ADU: 00 42 00 00 00 06 01 06 00 64 d4 31 (12 bytes)
    adu = struct.pack("!HHHBBHH", 0x0042, 0, 6, 1, 6, 100, 54321)
    assert len(adu) == 12

    seg1_payload = adu[:7]   # MBAP
    seg2_payload = adu[7:]   # PDU

    # Connection handshake sets flow ISN at seq=999 (next_seq = 1000)
    # Then Seg 2 arrives first (ts=1.0, seq=1007), followed by Seg 1 (ts=1.1, seq=1000)
    pkts = [
        (0.9, b"", 999, 502, 0x02),           # SYN (ISN=999, exp data seq=1000)
        (1.0, seg2_payload, 1007, 502, 0x18), # Seg 2 arrives out-of-order
        (1.1, seg1_payload, 1000, 502, 0x18), # Seg 1 arrives, triggers reassembly
    ]

    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))

        assert len(parsed) == 1, f"Expected exactly 1 reassembled packet, got {len(parsed)}"
        pkt, raw_bytes = parsed[0]

        assert raw_bytes == adu
        assert pkt.transaction_id == 0x0042
        assert pkt.unit_id == 1
        assert pkt.function_code == 6
        assert pkt.start_address == 100
        assert pkt.decoded_values == [54321]
        assert not pkt.length_inconsistent

        assert stats.ooo_segments_queued == 1
        assert stats.ooo_segments_reassembled == 1
        assert stats.parsed_frames == 1
        assert stats.discarded_partial_adus == 0
    finally:
        os.unlink(pcap_path)


def test_three_segment_out_of_order_reassembly():
    """
    Three segments arriving in reverse order:
      Seg 3 (seq=1008, 4 bytes) -> arrives at ts=1.0
      Seg 2 (seq=1004, 4 bytes) -> arrives at ts=1.05
      Seg 1 (seq=1000, 4 bytes) -> arrives at ts=1.10
    """
    adu = struct.pack("!HHHBBHH", 0x00A1, 0, 6, 1, 6, 200, 12345)
    assert len(adu) == 12

    seg1 = adu[0:4]
    seg2 = adu[4:8]
    seg3 = adu[8:12]

    pkts = [
        (0.90, b"", 999, 502, 0x02),      # SYN establishing exp seq=1000
        (1.00, seg3, 1008, 502, 0x18),
        (1.05, seg2, 1004, 502, 0x18),
        (1.10, seg1, 1000, 502, 0x18),
    ]

    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))

        assert len(parsed) == 1
        pkt, raw_bytes = parsed[0]
        assert raw_bytes == adu
        assert pkt.function_code == 6
        assert pkt.start_address == 200
        assert pkt.decoded_values == [12345]

        assert stats.ooo_segments_queued == 2
        assert stats.ooo_segments_reassembled == 2
    finally:
        os.unlink(pcap_path)


def test_ooo_queue_overflow_graceful_handling():
    """
    Exceeding MAX_OOO_SEGMENTS lookahead limit must not crash and triggers
    graceful resynchronization.
    """
    pkts = [
        (0.9, b"", 1999, 502, 0x02), # SYN establishing exp seq=2000
    ]
    base_seq = 2000
    for i in range(MAX_OOO_SEGMENTS + 2):
        future_seq = base_seq + 10 * (i + 1)
        payload = b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x01\x00\x01"
        pkts.append((1.0 + i * 0.01, payload, future_seq, 502, 0x18))

    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert stats.ooo_segments_queued >= 1
    finally:
        os.unlink(pcap_path)


def test_overlapping_out_of_order_segment_reassembly():
    """
    Overlapping Ptacek-Newsham evasion scenario:
      Seg 2 (seq=1006, len=6) arrives BEFORE
      Seg 1 (seq=1000, len=8), which advances next_seq to 1008 (overlapping 2 bytes of Seg 2).
    The assembler must trim the 2 overlapping bytes from Seg 2 and emit 1 clean ADU.
    """
    adu = struct.pack("!HHHBBHH", 0x0055, 0, 6, 1, 6, 300, 9876)
    assert len(adu) == 12

    seg2 = adu[6:12]  # seq=1006, len=6 (bytes 6..11)
    seg1 = adu[0:8]   # seq=1000, len=8 (bytes 0..7, overlaps bytes 6..7)

    pkts = [
        (0.90, b"", 999, 502, 0x02),      # SYN establishing next_seq=1000
        (1.00, seg2, 1006, 502, 0x18),    # Future overlapping segment queued
        (1.10, seg1, 1000, 502, 0x18),    # Earlier segment advances next_seq to 1008
    ]

    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))

        assert len(parsed) == 1
        pkt, raw_bytes = parsed[0]
        assert raw_bytes == adu
        assert pkt.transaction_id == 0x0055
        assert pkt.function_code == 6
        assert pkt.start_address == 300
        assert pkt.decoded_values == [9876]
        assert stats.ooo_segments_queued == 1
        assert stats.ooo_segments_reassembled == 1
    finally:
        os.unlink(pcap_path)
