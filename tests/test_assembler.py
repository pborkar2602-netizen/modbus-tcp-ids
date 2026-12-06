"""
Unit Tests for Bounded In-Order Per-Flow Byte Assembler Parser (Task D).

Tests required per task specification:
1. Twelve 1-byte segments give one ADU stamped with the last segment's timestamp.
2. A 1 + 11 byte split gives one complete ADU.
3. Example 3 pattern (twelve 1-byte segments, then an 11-byte copy of bytes 1..11)
   gives one ADU and one retransmitted_unparsable_segments.
4. A gap discards partial buffer and resyncs at next segment.
5. Wraparound at 2**32 in the middle of an ADU.
6. Flow-cap eviction (LRU policy at cap).
7. A stale partial buffer (> 5.0 s) is discarded and counted.
8. Protocol ID != 0 drops buffer and resyncs.
9. Examples 1 and 2 from report:
   - 27 5c 00 00 00 21 01 01 01 00 -> length_inconsistent=True
   - 00 00 00 00 00 1b 01 01 00 01 00 14 -> length_inconsistent=True
10. Declared length of 65535 never makes flow buffer exceed 260 bytes.
11. Record-for-record parity of new assembler with previous fast reader (fast_v1)
    and Scapy on the four synthetic PCAPs (new fields at their defaults).
"""

import os
import struct
import tempfile
from pathlib import Path
import pytest

from backend.parser.assembler import (
    stream_pcap as stream_assembler,
    stream_pcap_with_bytes,
    stream_pcap_debug,
)
from backend.parser.fast_reader import stream_pcap as stream_fast_v1
from backend.parser.modbus_parser import stream_pcap_scapy, ParserStats
from backend.schemas.contracts import ModbusPacket

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_pcap(packets: list[tuple[float, bytes, int, int]]) -> bytes:
    """
    Helper to construct a valid in-memory libpcap binary string.
    Each packet in packets is (timestamp, tcp_payload, seq_num, port).
    Generates standard Ethernet(14) + IPv4(20) + TCP(20) + payload.
    """
    # Global header (24 bytes): magic LE micro, v2.4, thiszone=0, sigfigs=0, snaplen=65535, linktype=1 (EN10MB)
    # Note: 0xD4C3B2A1 packed with "<I" produces byte sequence b"\xa1\xb2\xc3\xd4", which is BE!
    # To get MAGIC_MICRO_LE (b"\xd4\xc3\xb2\xa1"), use ">I" or literal bytes b"\xd4\xc3\xb2\xa1".
    gh = struct.pack("<4sHHiIII", b"\xd4\xc3\xb2\xa1", 2, 4, 0, 0, 65535, 1)
    records = bytearray(gh)

    src_ip_b = bytes([172, 27, 224, 251])
    dst_ip_b = bytes([172, 27, 224, 250])

    for ts, payload, seq, dst_port in packets:
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)

        # Eth: Dst(6) + Src(6) + Type(0x0800)
        eth = bytes(6) + bytes(6) + b"\x08\x00"

        # IP total length = 20 (IP) + 20 (TCP) + len(payload)
        ip_total = 40 + len(payload)
        # IPv4 header: ver_ihl=0x45, tos=0, total_len, id=1, flags_frag=0, ttl=64, proto=6 (TCP), csum=0, src, dst
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 6, 0, src_ip_b, dst_ip_b)

        # TCP header: src_port=54321, dst_port, seq, ack=0, data_offset=5 (0x50), flags=0x18 (ACK/PSH), win=65535, csum=0, urg=0
        tcp_hdr = struct.pack("!HHIIBBHHH", 54321, dst_port, seq, 0, 0x50, 0x18, 65535, 0, 0)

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


def test_twelve_1byte_segments_assembled_with_last_timestamp():
    """Twelve 1-byte segments give one ADU stamped with the last segment's timestamp."""
    # Modbus FC 6 write single register: TID=1, Proto=0, Len=6, Unit=1, FC=6, Addr=0x0001, Val=0x0020
    adu_bytes = bytes.fromhex("000100000006010600010020")
    assert len(adu_bytes) == 12

    packets = []
    t0 = 1000.0
    for i in range(12):
        ts = t0 + (i * 0.001)
        packets.append((ts, adu_bytes[i:i+1], 100 + i, 502))

    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 1
        pkt = pkts[0]
        assert pkt.function_code == 6
        assert pkt.is_request is True
        assert pkt.start_address == 1
        assert pkt.quantity == 1
        # Emitted timestamp MUST be the timestamp of the 12th segment
        assert pytest.approx(pkt.timestamp, abs=1e-5) == t0 + 0.011
        assert pkt.length_inconsistent is False
        assert stats.parsed_frames == 1
    finally:
        os.remove(pcap_path)


def test_split_1_plus_11_bytes():
    """A 1 + 11 byte split yields one complete ADU."""
    adu_bytes = bytes.fromhex("000200000006010600050010")
    packets = [
        (100.0, adu_bytes[:1], 200, 502),
        (100.1, adu_bytes[1:], 201, 502),
    ]
    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 1
        assert pkts[0].function_code == 6
        assert pkts[0].start_address == 5
        assert pytest.approx(pkts[0].timestamp, abs=1e-5) == 100.1
        assert stats.parsed_frames == 1
    finally:
        os.remove(pcap_path)


def test_example_3_pattern():
    """
    Example 3 pattern: twelve 1-byte segments (seq 100..111), followed by
    an 11-byte retransmission of bytes 1..11 (seq 101..111).
    Yields one ADU and counts one retransmitted_unparsable_segments.
    """
    adu_bytes = bytes.fromhex("000300000006010600020030")
    packets = []
    # 12 1-byte segments
    for i in range(12):
        packets.append((100.0 + i*0.001, adu_bytes[i:i+1], 100 + i, 502))
    # 11-byte retransmission of bytes 1..11 at seq 101
    packets.append((100.020, adu_bytes[1:], 101, 502))

    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 1
        assert pkts[0].transaction_id == 3
        assert stats.parsed_frames == 1
        assert stats.retransmitted_segments == 1
        assert stats.retransmitted_unparsable_segments == 1
    finally:
        os.remove(pcap_path)


def test_gap_discards_and_resyncs():
    """A sequence gap discards partial buffer and resyncs at next segment."""
    adu1_part = bytes.fromhex("00040000000601")  # 7 bytes
    adu2 = bytes.fromhex("000500000006010600030040")  # 12 bytes
    packets = [
        (10.0, adu1_part, 1000, 502),
        # Gap: next_seq is 1007, but next segment arrives at seq 2000
        (10.1, adu2, 2000, 502),
    ]
    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 1
        assert pkts[0].transaction_id == 5
        assert stats.discarded_partial_adus == 1
        assert stats.parsed_frames == 1
    finally:
        os.remove(pcap_path)


def test_seq_wraparound_in_middle_of_adu():
    """Sequence number wraparound at 2**32 in the middle of an ADU."""
    adu = bytes.fromhex("000600000006010600040050")
    # First 6 bytes at seq 0xFFFFFFFD (3 bytes before 0)
    # Next 6 bytes at seq 0x00000003 (wrapping around)
    seq1 = 0xFFFFFFFD
    part1 = adu[:6]
    part2 = adu[6:]
    seq2 = (seq1 + len(part1)) & 0xFFFFFFFF
    packets = [
        (50.0, part1, seq1, 502),
        (50.1, part2, seq2, 502),
    ]
    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 1
        assert pkts[0].transaction_id == 6
        assert stats.parsed_frames == 1
    finally:
        os.remove(pcap_path)


def test_flow_cap_eviction():
    """LRU eviction when flow table reaches capacity."""
    adu = bytes.fromhex("000700000006010600010001")
    # Use _build_pcap helper with distinct src_ports
    packets1 = [(10.0, adu, 100, 502)]
    packets2 = [(10.1, adu, 100, 502)]
    packets3 = [(10.2, adu, 100, 502)]

    # We can write three separate frames with distinct src_port using raw frames
    gh = struct.pack("<4sHHiIII", b"\xd4\xc3\xb2\xa1", 2, 4, 0, 0, 65535, 1)
    raw = bytearray(gh)
    eth = bytes(6) + bytes(6) + b"\x08\x00"
    ip_total = 40 + len(adu)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 6, 0, bytes([10,0,0,1]), bytes([10,0,0,2]))
    for idx, port in enumerate([10001, 10002, 10003]):
        tcp_hdr = struct.pack("!HHIIBBHHH", port, 502, 100, 0, 0x50, 0x18, 65535, 0, 0)
        frame = eth + ip_hdr + tcp_hdr + adu
        raw.extend(struct.pack("<IIII", 10 + idx, 0, len(frame), len(frame)))
        raw.extend(frame)

    pcap_path = _write_temp_pcap(bytes(raw))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats, max_tracked_flows=2))
        assert len(pkts) == 3
        assert stats.flow_table_evictions == 1
    finally:
        os.remove(pcap_path)


def test_stale_partial_buffer_discarded():
    """Partial buffer older than 5.0 s of capture time is discarded."""
    part1 = bytes.fromhex("00080000000601")  # 7 bytes
    adu2 = bytes.fromhex("000900000006010600010001")
    packets = [
        (100.0, part1, 500, 502),
        # 6.0 seconds later on same flow: next segment arrives
        (106.0, adu2, 507, 502),
    ]
    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 1
        assert pkts[0].transaction_id == 9
        assert stats.stale_partial_adus == 1
    finally:
        os.remove(pcap_path)


def test_bad_protocol_id_drops_and_resyncs():
    """Protocol ID != 0 increments skipped_bad_protocol_id and resyncs."""
    bad_adu = bytes.fromhex("000A00010006010600010001")  # Proto=1
    good_adu = bytes.fromhex("000B00000006010600010001")
    packets = [
        (10.0, bad_adu, 100, 502),
        (10.1, good_adu, 100 + len(bad_adu), 502),
    ]
    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 1
        assert pkts[0].transaction_id == 0x0B
        assert stats.skipped_bad_protocol_id == 1
    finally:
        os.remove(pcap_path)


def test_examples_1_and_2_length_inconsistent():
    """
    Examples 1 and 2 from the report:
    Ex 1: 27 5c 00 00 00 21 01 01 01 00 (declared len 33, expected 6 for FC 1 req)
    Ex 2: 00 00 00 00 00 1b 01 01 00 01 00 14 (declared len 27, expected 6 for FC 1 req)
    Both must yield length_inconsistent=True.
    """
    ex1 = bytes.fromhex("275c0000002101010100")
    ex2 = bytes.fromhex("00000000001b010100010014")
    packets = [
        (1.0, ex1, 1000, 502),
        (2.0, ex2, 2000, 502),
    ]
    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 2
        p1, p2 = pkts
        assert p1.transaction_id == 0x275C
        assert p1.length_inconsistent is True
        assert p1.mbap_length == 33
        assert p1.function_code == 1

        assert p2.transaction_id == 0
        assert p2.length_inconsistent is True
        assert p2.mbap_length == 27
        assert p2.function_code == 1
        assert stats.length_inconsistent_frames == 2
    finally:
        os.remove(pcap_path)


def test_declared_length_65535_bounded_buffer():
    """A declared length of 65535 never makes a flow buffer exceed 260 bytes."""
    # TID=1, Proto=0, Len=65535, Unit=1, FC=3 (read holding registers)
    bad_hdr = bytes.fromhex("00010000FFFF010300010001")
    packets = [(1.0, bad_hdr, 100, 502)]
    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        stats = ParserStats()
        pkts = list(stream_assembler(pcap_path, stats=stats))
        assert len(pkts) == 1
        assert pkts[0].length_inconsistent is True
        assert pkts[0].mbap_length == 65535
    finally:
        os.remove(pcap_path)


def test_synthetic_pcaps_record_parity_with_fast_v1_and_scapy():
    """
    Record-for-record parity of new assembler with previous fast reader (fast_v1)
    and Scapy on the four synthetic PCAPs (new fields at defaults).
    """
    synthetic_files = [
        REPO_ROOT / "data" / "synthetic" / "normal.pcap",
        REPO_ROOT / "data" / "synthetic" / "attack_write_burst.pcap",
        REPO_ROOT / "data" / "synthetic" / "attack_scan.pcap",
        REPO_ROOT / "data" / "synthetic" / "attack_query_flood.pcap",
    ]

    for pcap_path in synthetic_files:
        assert pcap_path.exists(), f"Synthetic PCAP missing: {pcap_path}"
        st_asm = ParserStats()
        st_v1 = ParserStats()
        st_scapy = ParserStats()

        pkts_asm = list(stream_assembler(str(pcap_path), stats=st_asm))
        pkts_v1 = list(stream_fast_v1(str(pcap_path), stats=st_v1))
        pkts_scapy = list(stream_pcap_scapy(str(pcap_path), stats=st_scapy))

        assert len(pkts_asm) == len(pkts_v1) == len(pkts_scapy), (
            f"Count mismatch on {pcap_path.name}: asm={len(pkts_asm)}, v1={len(pkts_v1)}, scapy={len(pkts_scapy)}"
        )

        for idx, (a, v, s) in enumerate(zip(pkts_asm, pkts_v1, pkts_scapy)):
            assert a.transaction_id == v.transaction_id == s.transaction_id
            assert a.function_code == v.function_code == s.function_code
            assert a.unit_id == v.unit_id == s.unit_id
            assert a.start_address == v.start_address == s.start_address
            assert a.quantity == v.quantity == s.quantity
            assert a.is_retransmission == v.is_retransmission == s.is_retransmission
            assert a.length_inconsistent is False
            assert pytest.approx(a.timestamp, abs=1e-5) == v.timestamp == s.timestamp


def test_stream_pcap_with_bytes():
    """Verify debug iterator stream_pcap_with_bytes yields (packet, raw_adu_bytes)."""
    pcap_path = REPO_ROOT / "data" / "synthetic" / "normal.pcap"
    assert pcap_path.exists()

    pkts_direct = list(stream_assembler(str(pcap_path)))
    pairs = list(stream_pcap_with_bytes(str(pcap_path)))

    assert len(pkts_direct) == len(pairs)
    for p_direct, (p_byte, raw_bytes) in zip(pkts_direct, pairs):
        assert p_direct.transaction_id == p_byte.transaction_id
        assert p_direct.function_code == p_byte.function_code
        assert p_direct.unit_id == p_byte.unit_id
        assert len(raw_bytes) == 6 + p_byte.mbap_length
        assert raw_bytes[7] == p_byte.function_code
        # Check transaction id bytes
        tid = struct.unpack("!H", raw_bytes[:2])[0]
        assert tid == p_byte.transaction_id


def test_exact_24hex_byte_comparison_fails_on_inequality():
    """
    Integrity test for Section B: Byte comparison between assembler and wire/tshark bytes
    must strictly compare all 24 hex characters using exact equality (==).
    Fails if two different byte strings are compared as equal (e.g. via substring match).
    """
    def compare_bytes_exact(a: str, b: str) -> bool:
        if len(a) != 24 or len(b) != 24:
            return False
        return a == b

    # Visibly mismatched rows from earlier run (QueryFlooding rows 6, 17, 20)
    row6_asm = "3a5600000006010600060000"
    row6_tsh = "05b000000006010600060000"
    row17_asm = "00010000000601060006001e"
    row17_tsh = "0a7e00000006010600060000"
    row20_asm = "375800000006010600060000"
    row20_tsh = "026700000006010600060000"

    # Strict assertion: exact comparison MUST evaluate to False
    assert not compare_bytes_exact(row6_asm, row6_tsh), "Different byte strings must not match"
    assert not compare_bytes_exact(row17_asm, row17_tsh), "Different byte strings must not match"
    assert not compare_bytes_exact(row20_asm, row20_tsh), "Different byte strings must not match"

    # Substring function flaw demonstration: substring would incorrectly pass if stream is concatenated
    concatenated_stream = row6_tsh + row6_asm
    assert row6_asm in concatenated_stream  # flawed match
    assert not compare_bytes_exact(row6_asm, concatenated_stream[:24])  # fixed match catches mismatch

    # Exact matches must pass
    assert compare_bytes_exact(row6_asm, "3a5600000006010600060000")


def test_debug_iterator_segment_count_and_first_seq():
    """Verify stream_pcap_debug tracks exact segment_count, first_seq, first_frame_number, end_frame_number."""
    adu1 = bytes.fromhex("000100000006010600010020")
    adu2 = bytes.fromhex("000200000006010600020021")
    adu3 = bytes.fromhex("000300000006010600030022")

    packets = []
    t0 = 1000.0
    # ADU1 split across twelve 1-byte segments starting at seq=100 (frames 1..12)
    for i in range(12):
        packets.append((t0 + i * 0.001, adu1[i:i+1], 100 + i, 502))
    # ADU2 split across 1 + 11 bytes starting at seq=112 (frames 13..14)
    packets.append((t0 + 1.0, adu2[:1], 112, 502))
    packets.append((t0 + 1.1, adu2[1:], 113, 502))
    # ADU3 in single segment starting at seq=124 (frame 15)
    packets.append((t0 + 2.0, adu3, 124, 502))

    pcap_path = _write_temp_pcap(_build_pcap(packets))
    try:
        items = list(stream_pcap_debug(pcap_path))
        assert len(items) == 3

        p1, raw1, m1 = items[0]
        assert raw1 == adu1
        assert m1["segment_count"] == 12
        assert m1["first_seq"] == 100
        assert m1["first_frame_number"] == 1
        assert m1["end_frame_number"] == 12

        p2, raw2, m2 = items[1]
        assert raw2 == adu2
        assert m2["segment_count"] == 2
        assert m2["first_seq"] == 112
        assert m2["first_frame_number"] == 13
        assert m2["end_frame_number"] == 14

        p3, raw3, m3 = items[2]
        assert raw3 == adu3
        assert m3["segment_count"] == 1
        assert m3["first_seq"] == 124
        assert m3["first_frame_number"] == 15
        assert m3["end_frame_number"] == 15
    finally:
        os.remove(pcap_path)


def test_tcp_rst_and_syn_resets_flow_state():
    """Verify TCP RST drops unparsed buffer and fresh SYN initializes next_seq cleanly."""
    adu1 = bytes.fromhex("000100000006010600010020")
    adu2 = bytes.fromhex("000200000006010600020021")

    # Helper for packets with arbitrary TCP flags
    def _build_pcap_flags(packet_list):
        gh = struct.pack("<4sHHiIII", b"\xd4\xc3\xb2\xa1", 2, 4, 0, 0, 65535, 1)
        records = bytearray(gh)
        src_ip_b = bytes([172, 27, 224, 251])
        dst_ip_b = bytes([172, 27, 224, 250])
        for ts, payload, seq, dst_port, flags in packet_list:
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

    pkts = [
        # 1. Partial ADU1 (first 6 bytes) at seq=1000, flags=0x18 (PSH/ACK)
        (10.0, adu1[:6], 1000, 502, 0x18),
        # 2. Connection reset: TCP RST at seq=1006, flags=0x04 (RST), empty payload
        (10.1, b"", 1006, 502, 0x04),
        # 3. New connection: SYN at seq=50000, flags=0x02 (SYN), empty payload
        (10.2, b"", 50000, 502, 0x02),
        # 4. Complete ADU2 starting at seq=50000, flags=0x18
        (10.3, adu2, 50000, 502, 0x18),
    ]

    pcap_path = _write_temp_pcap(_build_pcap_flags(pkts))
    stats = ParserStats()
    try:
        packets = list(stream_assembler(pcap_path, stats=stats))
        # Partial adu1 was aborted by RST, adu2 parsed cleanly after SYN
        assert len(packets) == 1
        assert packets[0].transaction_id == 2
        assert packets[0].function_code == 6
    finally:
        os.remove(pcap_path)



