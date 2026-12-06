"""
Unit Tests for Streaming Modbus Parser (Workstream 2).
Covers:
1. Hand-built request with exact byte validation
2. Exception response (FC >= 128)
3. Multiple ADUs in a single TCP segment
4. Non-Modbus packet handling
5. Protocol ID != 0 rejection
6. Truncated frame / split segment handling
7. Streaming PCAP generation and CSV round-trip
"""

import os
import tempfile
import struct
import pytest
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP
from scapy.utils import PcapWriter

from backend.parser.modbus_parser import (
    ParserStats,
    parse_tcp_payload,
    stream_pcap,
    export_to_csv,
)


def test_hand_built_request():
    """Test 1: Hand-built Read Holding Registers (FC 03) request with expected bytes."""
    # Transaction ID: 1, Protocol ID: 0, Length: 6, Unit ID: 1, FC: 3, Addr: 100, Qty: 10
    raw_payload = struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 100, 10)
    stats = ParserStats()

    frames = list(
        parse_tcp_payload(
            payload=raw_payload,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.50",
            src_port=54321,
            dst_port=502,
            pkt_time=1000.0,
            stats=stats,
        )
    )

    assert len(frames) == 1
    pkt = frames[0]
    assert pkt.transaction_id == 1
    assert pkt.unit_id == 1
    assert pkt.function_code == 3
    assert pkt.start_address == 100
    assert pkt.quantity == 10
    assert pkt.is_request is True
    assert pkt.is_exception is False
    assert stats.parsed_frames == 1


def test_exception_response():
    """Test 2: Server exception response with FC = 0x83 (131) and exception code 0x02."""
    # Transaction ID: 1, Protocol ID: 0, Length: 3, Unit ID: 1, FC: 131, Exception Code: 2
    raw_payload = struct.pack(">HHHBBB", 1, 0, 3, 1, 131, 2)
    stats = ParserStats()

    frames = list(
        parse_tcp_payload(
            payload=raw_payload,
            src_ip="192.168.1.50",
            dst_ip="192.168.1.10",
            src_port=502,
            dst_port=54321,
            pkt_time=1000.1,
            stats=stats,
        )
    )

    assert len(frames) == 1
    pkt = frames[0]
    assert pkt.function_code == 131
    assert pkt.is_request is False
    assert pkt.is_exception is True
    assert pkt.start_address is None
    assert pkt.quantity is None
    assert stats.function_code_counts[131] == 1


def test_two_adus_in_one_segment():
    """Test 3: Two Modbus ADUs packed inside a single TCP payload."""
    # ADU 1: FC 03 (Read Holding: Addr 100, Qty 5) -> len 6
    adu1 = struct.pack(">HHHBBHH", 101, 0, 6, 1, 3, 100, 5)
    # ADU 2: FC 06 (Write Single Reg: Addr 200, Val 999) -> len 6
    adu2 = struct.pack(">HHHBBHH", 102, 0, 6, 1, 6, 200, 999)
    combined = adu1 + adu2

    stats = ParserStats()
    frames = list(
        parse_tcp_payload(
            payload=combined,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.50",
            src_port=54321,
            dst_port=502,
            pkt_time=1000.2,
            stats=stats,
        )
    )

    assert len(frames) == 2
    assert frames[0].transaction_id == 101
    assert frames[0].function_code == 3
    assert frames[0].start_address == 100
    assert frames[0].quantity == 5

    assert frames[1].transaction_id == 102
    assert frames[1].function_code == 6
    assert frames[1].start_address == 200
    assert frames[1].quantity == 1
    assert stats.parsed_frames == 2


def test_bad_protocol_id_rejected():
    """Test 4: MBAP header with protocol ID != 0 is rejected."""
    # Protocol ID = 1 (invalid for standard Modbus TCP)
    raw_payload = struct.pack(">HHHBBHH", 1, 1, 6, 1, 3, 100, 10)
    stats = ParserStats()

    frames = list(
        parse_tcp_payload(
            payload=raw_payload,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.50",
            src_port=54321,
            dst_port=502,
            pkt_time=1000.3,
            stats=stats,
        )
    )

    assert len(frames) == 0
    assert stats.skipped_bad_protocol_id == 1


def test_truncated_frame_skipped():
    """Test 5: Incomplete / truncated ADU segment is skipped."""
    # MBAP header claims length is 10 bytes, but only 4 bytes of PDU follow
    header = struct.pack(">HHHB", 1, 0, 10, 1)  # needs 10 bytes after length field
    short_pdu = b"\x03\x00\x64"  # only 3 bytes provided
    raw_payload = header + short_pdu

    stats = ParserStats()
    frames = list(
        parse_tcp_payload(
            payload=raw_payload,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.50",
            src_port=54321,
            dst_port=502,
            pkt_time=1000.4,
            stats=stats,
        )
    )

    assert len(frames) == 0
    assert stats.skipped_truncated_adu == 1


def test_pcap_streaming_and_non_modbus_ignored():
    """Test 6: Scapy streaming PcapReader correctly parses Modbus and ignores non-port-502 traffic."""
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp_pcap:
        pcap_path = tmp_pcap.name

    try:
        # Create synthetic packets via Scapy:
        # Packet 1: HTTP traffic on port 80 (should be skipped)
        p1 = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80) / b"GET / HTTP/1.1\r\n\r\n"
        # Packet 2: Pure TCP SYN handshake on port 502 (empty payload -> skipped)
        p2 = Ether() / IP(src="192.168.1.10", dst="192.168.1.50") / TCP(sport=54321, dport=502, flags="S")
        # Packet 3: Valid Modbus FC 01 request (Read Coils)
        m_payload = struct.pack(">HHHBBHH", 42, 0, 6, 1, 1, 0, 16)
        p3 = Ether() / IP(src="192.168.1.10", dst="192.168.1.50") / TCP(sport=54321, dport=502) / m_payload

        with PcapWriter(pcap_path) as writer:
            writer.write(p1)
            writer.write(p2)
            writer.write(p3)

        stats = ParserStats()
        parsed = list(stream_pcap(pcap_path, stats=stats))

        assert stats.total_packets == 3
        assert stats.skipped_non_502 == 1
        assert stats.skipped_empty_tcp_payload == 1
        assert stats.port_502_packets == 2
        assert stats.parsed_frames == 1
        assert len(parsed) == 1
        assert parsed[0].function_code == 1
        assert parsed[0].quantity == 16

        # Test CSV export round-trip
        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tmp_csv:
            csv_path = tmp_csv.name
        try:
            count = export_to_csv(iter(parsed), csv_path)
            assert count == 1
            assert os.path.exists(csv_path)
            assert os.path.getsize(csv_path) > 0
        finally:
            if os.path.exists(csv_path):
                os.remove(csv_path)

    finally:
        if os.path.exists(pcap_path):
            os.remove(pcap_path)

def test_non_modbus_packets_ignored():
    """Verify non-Modbus packets (non-port-502, empty payload, non-IP, non-TCP) are safely ignored."""
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        pcap_path = tmp.name

    try:
        from scapy.layers.l2 import Ether, ARP
        from scapy.layers.inet import UDP

        # 1. ARP frame (non-IP)
        p_arp = Ether() / ARP()
        # 2. UDP packet on port 53 (non-TCP)
        p_udp = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=12345, dport=53) / b"DNS query"
        # 3. TCP packet on port 8080 (non-502)
        p_web = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50000, dport=8080) / b"HTTP"
        # 4. Modbus packet on port 502
        adu = struct.pack(">HHHBBHH", 99, 0, 6, 1, 3, 10, 2)
        p_modbus = Ether() / IP(src="192.168.1.10", dst="192.168.1.50") / TCP(sport=50001, dport=502) / adu

        with PcapWriter(pcap_path) as writer:
            writer.write(p_arp)
            writer.write(p_udp)
            writer.write(p_web)
            writer.write(p_modbus)

        stats = ParserStats()
        parsed = list(stream_pcap(pcap_path, stats=stats))

        assert stats.total_packets == 4
        assert stats.skipped_non_ip == 1
        assert stats.skipped_non_tcp == 1
        assert stats.skipped_non_502 == 1
        assert stats.parsed_frames == 1
        assert len(parsed) == 1
        assert parsed[0].transaction_id == 99
    finally:
        if os.path.exists(pcap_path):
            os.remove(pcap_path)

