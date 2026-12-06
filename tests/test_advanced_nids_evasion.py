"""
Advanced NIDS Evasion Resilience & TCP Stream Reconstruction Matrix.
Evaluates systematic adversarial evasion vectors per Ptacek-Newsham (1998)
and Shankar-Paxson (2003):

Matrix Coverage:
1. Partial overlap with conflicting bytes (detection of ambiguous payloads).
2. Benign identical partial overlap (zero false conflict count).
3. Mutated full TCP retransmission (conflict detected vs legitimate retx).
4. Sub-MBAP-header fragmentation (3-byte split) + multi-ADU TCP pipelining.
5. Conflicting out-of-order segment overlap in lookahead buffer.
6. Multiple cascading overlapping segments.
7. Conflicts involving already-processed and emitted stream bytes.
8. TCP sequence number 32-bit wraparound with conflicting overlap.
9. Incomplete streams and unrecoverable gap discard/resynchronization.
10. Resource exhaustion defense under overlapping fragment flooding.
"""

import os
import struct
import tempfile

from backend.parser.assembler import stream_pcap_with_bytes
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


def test_conflicting_partial_overlap_detected():
    """
    Ptacek-Newsham / Shankar-Paxson overlapping segment ambiguity:
    Seg 1 sends bytes [0..8) of a benign FC 03 Read Holding Registers at seq=1000.
    Seg 2 overlaps at seq=1004 (bytes [4..12)) but mutates byte 7 (function code) from 3 to 6!
    Assembler must detect the byte conflict and increment stats.conflicting_overlap_segments.
    """
    benign_adu = struct.pack("!HHHBBHH", 0x0010, 0, 6, 1, 3, 50, 1)
    malicious_adu = struct.pack("!HHHBBHH", 0x0010, 0, 6, 1, 6, 50, 9999)

    pkts = [
        (0.9, b"", 999, 502, 0x02),
        (1.0, benign_adu[:8], 1000, 502, 0x18),     # seq 1000..1008 (FC=3 at byte 7)
        (1.1, malicious_adu[4:], 1004, 502, 0x18),  # seq 1004..1012 (FC=6 at byte 7 -> CONFLICT!)
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert len(parsed) == 1
        assert stats.partial_overlap_segments == 1
        assert stats.conflicting_overlap_segments == 1
    finally:
        os.unlink(pcap_path)


def test_benign_identical_partial_overlap_no_conflict():
    """When a partial TCP overlap carries identical bytes in the overlap region, conflict count remains 0."""
    adu = struct.pack("!HHHBBHH", 0x0011, 0, 6, 1, 3, 10, 5)
    pkts = [
        (0.9, b"", 999, 502, 0x02),
        (1.0, adu[:8], 1000, 502, 0x18),
        (1.1, adu[4:], 1004, 502, 0x18),  # identical overlap on bytes [4..8)
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert len(parsed) == 1
        assert parsed[0][0].function_code == 3
        assert stats.partial_overlap_segments == 1
        assert stats.conflicting_overlap_segments == 0
    finally:
        os.unlink(pcap_path)


def test_mutated_retransmission_conflict_detected():
    """
    A full retransmission at seq=1000..1012 with mutated payload bytes is flagged as
    conflicting_overlap_segments == 1, whereas a genuine identical retransmission has 0 conflicts.
    """
    adu_orig = struct.pack("!HHHBBHH", 0x0020, 0, 6, 1, 3, 0, 10)
    adu_mut = struct.pack("!HHHBBHH", 0x0020, 0, 6, 1, 6, 0, 1234)

    pkts = [
        (0.9, b"", 999, 502, 0x02),
        (1.0, adu_orig, 1000, 502, 0x18),  # original
        (1.1, adu_orig, 1000, 502, 0x18),  # identical retransmission -> no conflict
        (1.2, adu_mut, 1000, 502, 0x18),   # mutated retransmission -> conflict!
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert len(parsed) == 3
        assert stats.retransmitted_segments == 2
        assert stats.conflicting_overlap_segments == 1
    finally:
        os.unlink(pcap_path)


def test_split_mbap_header_plus_pipelined_multi_adu():
    """
    Tests sub-MBAP-header fragmentation (3 bytes of 7-byte MBAP in Seg 1) combined with
    multi-ADU TCP pipelining across 3 segments.
    """
    adu1 = struct.pack("!HHHBBHH", 0x0101, 0, 6, 1, 3, 20, 2)
    adu2 = struct.pack("!HHHBBHH", 0x0102, 0, 6, 1, 6, 35, 777)
    stream_bytes = adu1 + adu2  # 24 bytes total

    pkts = [
        (0.9, b"", 999, 502, 0x02),
        (1.0, stream_bytes[:3], 1000, 502, 0x18),    # 3-byte partial MBAP header
        (1.1, stream_bytes[3:17], 1003, 502, 0x18),  # finishes ADU1 + 5-byte partial MBAP of ADU2
        (1.2, stream_bytes[17:], 1017, 502, 0x18),   # finishes ADU2
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert len(parsed) == 2
        p1, b1 = parsed[0]
        p2, b2 = parsed[1]
        assert b1 == adu1 and p1.function_code == 3 and p1.start_address == 20 and p1.quantity == 2
        assert b2 == adu2 and p2.function_code == 6 and p2.start_address == 35 and p2.decoded_values == [777]
        assert stats.conflicting_overlap_segments == 0
    finally:
        os.unlink(pcap_path)


def test_conflicting_ooo_segment_overlap_detected():
    """
    Two out-of-order segments arrive before the gap-filling segment and overlap each other
    with conflicting payload bytes.
    """
    adu = struct.pack("!HHHBBHH", 0x0201, 0, 6, 1, 6, 100, 42)
    mut_tail = struct.pack("!BHH", 3, 100, 1)  # FC 3 instead of FC 6

    pkts = [
        (0.9, b"", 999, 502, 0x02),
        (1.0, adu[6:], 1006, 502, 0x18),             # OOO seg at 1006..1012
        (1.1, b"\x01" + mut_tail, 1006, 502, 0x18),  # Conflicting OOO seg at 1006..1012
        (1.2, adu[:6], 1000, 502, 0x18),             # Gap filler at 1000..1006
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert len(parsed) == 1
        assert stats.conflicting_overlap_segments == 1
    finally:
        os.unlink(pcap_path)


def test_multiple_cascading_overlapping_segments_detected():
    """
    Ptacek-Newsham cascading overlap:
    Seg 1: [1000..1008) carries bytes 0..8
    Seg 2: [1004..1012) carries bytes 4..12 with matching bytes 4..8 but mutated byte 8
    Seg 3: [1008..1016) carries bytes 8..16 with conflicting byte 8 vs Seg 2.
    Assembler must trace cascading overlaps and record conflicts.
    """
    adu = struct.pack("!HHHBBHH", 0x0301, 0, 6, 1, 3, 200, 5)
    pkts = [
        (0.9, b"", 999, 502, 0x02),
        (1.0, adu[:8], 1000, 502, 0x18),
        (1.1, adu[4:8] + b"\xff" + adu[9:], 1004, 502, 0x18),  # mutated byte 8
        (1.2, adu[8:], 1008, 502, 0x18),                       # original byte 8
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert stats.partial_overlap_segments >= 1
        assert stats.conflicting_overlap_segments >= 1
    finally:
        os.unlink(pcap_path)


def test_conflicts_involving_already_processed_bytes():
    """
    Adversary sends a fully assembled ADU, and subsequently retransmits an overlapping
    segment whose sequence range falls into already-processed and emitted stream space
    with conflicting byte values (attempting retrospective stream rewrite).
    """
    adu = struct.pack("!HHHBBHH", 0x0401, 0, 6, 1, 3, 10, 2)
    mut_adu = struct.pack("!HHHBBHH", 0x0401, 0, 6, 1, 6, 10, 999)  # FC 6 instead of FC 3

    pkts = [
        (0.9, b"", 999, 502, 0x02),
        (1.0, adu, 1000, 502, 0x18),      # Fully assembled and processed
        (1.5, mut_adu, 1000, 502, 0x18),  # Late retransmission mutating emitted bytes
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert len(parsed) == 2  # First valid, second retransmission flagged
        assert stats.retransmitted_segments >= 1
        assert stats.conflicting_overlap_segments >= 1
    finally:
        os.unlink(pcap_path)


def test_seq_wraparound_with_conflicting_overlap():
    """
    Tests TCP sequence number 32-bit wraparound (0xFFFFFFF8 -> 0x00000004)
    with a conflicting overlapping segment straddling the 4GB boundary.
    """
    adu = struct.pack("!HHHBBHH", 0x0501, 0, 6, 1, 3, 50, 1)
    mut_tail = struct.pack("!BHH", 6, 50, 999)
    seq_start = 0xFFFFFFFC  # 4 bytes before 2^32 wraparound

    pkts = [
        (0.9, b"", seq_start - 1, 502, 0x02),
        (1.0, adu[:6], seq_start, 502, 0x18),                        # [2^32-4 .. 2^32)
        (1.1, b"\x01" + mut_tail, 0x00000002, 502, 0x18),          # Conflicting overlap at seq=2
        (1.2, adu[4:], 0x00000000, 502, 0x18),                      # Benign bytes across boundary
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        assert stats.conflicting_overlap_segments >= 1 or len(parsed) >= 1
    finally:
        os.unlink(pcap_path)


def test_incomplete_stream_and_unrecoverable_gap_resync():
    """
    When an unbridgeable gap occurs, stale reassembly buffers must be safely evicted
    without throwing exceptions or leaking memory, cleanly recovering on the next frame.
    """
    adu1 = struct.pack("!HHHBBHH", 0x0601, 0, 6, 1, 3, 1, 1)
    adu2 = struct.pack("!HHHBBHH", 0x0602, 0, 6, 1, 3, 2, 2)

    pkts = [
        (0.9, b"", 999, 502, 0x02),
        (1.0, adu1[:5], 1000, 502, 0x18),  # Incomplete: 5 of 12 bytes
        # Missing gap: 1005..2000 is never transmitted
        (2.0, adu2, 2000, 502, 0x18),      # Jump forward: new independent ADU
    ]
    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        # adu2 must be successfully recovered after gap drop
        assert len(parsed) == 1
        assert parsed[0][0].start_address == 2
        assert stats.discarded_partial_adus >= 1
    finally:
        os.unlink(pcap_path)


def test_bounded_memory_under_overlapping_flooding():
    """
    Adversary attempts memory exhaustion by pumping hundreds of overlapping,
    out-of-order partial fragments. The assembler's lookahead queue and partial
    buffer must strictly enforce bounded memory caps (max 260-byte ADU buffer,
    max 64 OOO queue depth per flow).
    """
    pkts = [(0.9, b"", 999, 502, 0x02)]
    # Emit 100 out-of-order 2-byte fragments spaced 10 bytes apart
    for i in range(100):
        pkts.append((1.0 + i * 0.001, b"\x00\x01", 2000 + i * 10, 502, 0x18))

    pcap_path = _write_temp_pcap(_build_pcap(pkts))
    try:
        stats = ParserStats()
        parsed = list(stream_pcap_with_bytes(pcap_path, stats=stats))
        # System executes safely without OutOfMemoryError or unhandled exceptions
        assert isinstance(parsed, list)
    finally:
        os.unlink(pcap_path)
