"""
Unit Tests for Synthetic Modbus/TCP Traffic Generator (Workstream 2).

Covers:
1. Seed reproducibility (fixed seed produces byte-identical PCAPs; different seeds differ).
2. Parser round-trip on all synthetic PCAPs verifying expected function codes and IPs.
3. label_packets() precision: marks exclusively attacker requests and server responses.
4. Schema validation: all generated frames conform strictly to ModbusPacket.
"""

import os
import hashlib
import tempfile
import pandas as pd
import pytest

from testbed.generator.generate_traffic import (
    generate_all_synthetic_data,
    generate_normal_traffic,
    label_packets,
)
from backend.parser.modbus_parser import stream_pcap, ParserStats
from backend.schemas.contracts import ModbusPacket


@pytest.fixture(scope="module")
def synthetic_data_dir():
    """Generates synthetic dataset in a temporary directory for test isolation."""
    with tempfile.TemporaryDirectory() as tmpdir:
        pcaps, labels_csv = generate_all_synthetic_data(
            out_dir=tmpdir,
            seed=42,
            base_time=1700000000.0,
            duration_s=60.0,  # 1-minute scaled test run for fast test suite execution
        )
        yield tmpdir, pcaps, labels_csv


def test_seed_reproducibility():
    """Test 1: Same seed produces byte-identical PCAPs; differing seeds produce differing files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        pcap1 = os.path.join(tmpdir, "run1.pcap")
        pcap2 = os.path.join(tmpdir, "run2.pcap")
        pcap3 = os.path.join(tmpdir, "run3_diff_seed.pcap")

        from scapy.utils import wrpcap
        pkts1 = generate_normal_traffic(seed=42, base_time=1700000000.0, duration_s=10.0)
        pkts2 = generate_normal_traffic(seed=42, base_time=1700000000.0, duration_s=10.0)
        pkts3 = generate_normal_traffic(seed=99, base_time=1700000000.0, duration_s=10.0)

        wrpcap(pcap1, pkts1)
        wrpcap(pcap2, pkts2)
        wrpcap(pcap3, pkts3)

        with open(pcap1, "rb") as f1, open(pcap2, "rb") as f2, open(pcap3, "rb") as f3:
            h1 = hashlib.sha256(f1.read()).hexdigest()
            h2 = hashlib.sha256(f2.read()).hexdigest()
            h3 = hashlib.sha256(f3.read()).hexdigest()

        assert h1 == h2, "Same seed must yield byte-identical PCAPs"
        assert h1 != h3, "Differing seeds must yield differing PCAPs"


def test_normal_pcap_parser_round_trip(synthetic_data_dir):
    """Test 2: Normal baseline PCAP decodes expected IPs, function codes, and validates schema."""
    tmpdir, pcaps, labels_csv = synthetic_data_dir
    normal_pcap = os.path.join(tmpdir, "normal.pcap")

    stats = ParserStats()
    parsed_packets = list(stream_pcap(normal_pcap, stats=stats))

    assert len(parsed_packets) > 0
    assert stats.parsed_frames == len(parsed_packets)
    assert stats.unique_source_ips == {"192.168.10.10", "192.168.10.20"}
    assert set(stats.function_code_counts.keys()).issubset({1, 3})

    # Validate that every decoded frame conforms strictly to ModbusPacket schema
    for pkt in parsed_packets:
        assert isinstance(pkt, ModbusPacket)
        assert pkt.unit_id == 1
        assert pkt.is_exception is False


def test_write_burst_round_trip_and_labels(synthetic_data_dir):
    """Test 3: Write burst PCAP decodes FC 16 and label_packets identifies attack frames."""
    tmpdir, pcaps, labels_csv = synthetic_data_dir
    burst_pcap = os.path.join(tmpdir, "attack_write_burst.pcap")

    stats = ParserStats()
    parsed_packets = list(stream_pcap(burst_pcap, stats=stats))

    assert "192.168.10.45" in stats.unique_source_ips
    assert 16 in stats.function_code_counts
    assert stats.function_code_counts[16] == 28  # 14 requests + 14 responses

    # Convert to DataFrame and test label_packets
    df = pd.DataFrame([p.model_dump() for p in parsed_packets])
    labeled_df = label_packets(df, labels_csv)

    assert "is_attack" in labeled_df.columns
    assert "attack_type" in labeled_df.columns

    attack_rows = labeled_df[labeled_df["is_attack"]]
    normal_rows = labeled_df[~labeled_df["is_attack"]]

    # Exactly 28 frames must be marked as attack (14 writes from .45 + 14 replies to .45)
    assert len(attack_rows) == 28
    assert all(attack_rows["attack_type"] == "unauthorized_write_burst")
    assert set(attack_rows["src_ip"]).union(set(attack_rows["dst_ip"])) == {"192.168.10.45", "192.168.10.20"}

    # Master traffic (192.168.10.10) must never be marked as attack
    assert not any(normal_rows["src_ip"] == "192.168.10.45")
    assert all(normal_rows["attack_type"].isna())


def test_scan_round_trip_and_labels(synthetic_data_dir):
    """Test 4: Reconnaissance scan PCAP decodes exceptions (FC 131) and labels attacker correctly."""
    tmpdir, pcaps, labels_csv = synthetic_data_dir
    scan_pcap = os.path.join(tmpdir, "attack_scan.pcap")

    stats = ParserStats()
    parsed_packets = list(stream_pcap(scan_pcap, stats=stats))

    assert "192.168.10.99" in stats.unique_source_ips
    assert 131 in stats.function_code_counts  # Exception responses (FC 03 + 0x80)

    df = pd.DataFrame([p.model_dump() for p in parsed_packets])
    labeled_df = label_packets(df, labels_csv)

    attack_rows = labeled_df[labeled_df["is_attack"]]
    assert len(attack_rows) > 0
    assert all(attack_rows["attack_type"] == "reconnaissance")
    assert all((attack_rows["src_ip"] == "192.168.10.99") | (attack_rows["dst_ip"] == "192.168.10.99"))


def test_query_flood_round_trip_and_labels(synthetic_data_dir):
    """Test 5: Modbus query flood PCAP decodes flood requests and labels them dos_flooding."""
    tmpdir, pcaps, labels_csv = synthetic_data_dir
    flood_pcap = os.path.join(tmpdir, "attack_query_flood.pcap")

    stats = ParserStats()
    parsed_packets = list(stream_pcap(flood_pcap, stats=stats))

    assert "192.168.10.77" in stats.unique_source_ips
    assert stats.function_code_counts[3] > 600  # High-rate surge of FC 03

    df = pd.DataFrame([p.model_dump() for p in parsed_packets])
    labeled_df = label_packets(df, labels_csv)

    attack_rows = labeled_df[labeled_df["is_attack"]]
    assert len(attack_rows) > 0
    assert all(attack_rows["attack_type"] == "dos_flooding")
    assert all((attack_rows["src_ip"] == "192.168.10.77") | (attack_rows["dst_ip"] == "192.168.10.77"))
