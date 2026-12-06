"""
Tests for Baseline Profiler (backend/profiler/profiler.py)

Source Citations:
- Modbus_Project_Synopsis_Set2_Jamila_Papers.docx Table 2 Module 2 & §5.1
- Prajwal_STC_Seminar_Report_Modbus.docx §3.2.2 & Table 3.1
"""

import os
import pytest
from backend.schemas.contracts import DeviceProfile, ModbusPacket
from backend.profiler.profiler import (
    build_device_profiles,
    save_profile,
    load_profile,
)


def test_profiler_round_trip(tmp_path):
    """Verify DeviceProfile serialization to JSON and deserialization matches original."""
    prof = DeviceProfile(
        device_ip="192.168.10.20",
        unit_id=1,
        is_master=False,
        allowed_function_codes=[1, 3],
        function_code_distribution={1: 20, 3: 280},
        known_masters=["192.168.10.10"],
        address_ranges={
            "coils": [0, 15],
            "holding_registers": [0, 9],
        },
        allowed_read_address_min=0,
        allowed_read_address_max=15,
        mean_polling_interval_ms=1000.18,
        std_polling_interval_ms=29.39,
        max_requests_per_second=2.0,
        total_samples_observed=300,
        last_seen_timestamp=1700000300.0,
        is_calibrated=True,
    )
    out_file = str(tmp_path / "test_profile.json")
    save_profile(prof, out_file)
    loaded = load_profile(out_file)
    assert loaded == prof


def test_profiler_known_masters_extraction():
    """Verify build_device_profiles populates known_masters strictly from request packets."""
    pkts = [
        ModbusPacket(
            timestamp=1700000001.0,
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=1,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=0,
            quantity=10,
        ),
        # Response packet: destination is client master, must NOT corrupt profile
        ModbusPacket(
            timestamp=1700000001.01,
            src_ip="192.168.10.20",
            dst_ip="192.168.10.10",
            src_port=502,
            dst_port=50201,
            transaction_id=1,
            unit_id=1,
            function_code=3,
            is_request=False,
            is_exception=False,
            payload_len=23,
        ),
        # Another request from second master
        ModbusPacket(
            timestamp=1700000002.0,
            src_ip="192.168.10.11",
            dst_ip="192.168.10.20",
            src_port=50202,
            dst_port=502,
            transaction_id=2,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=0,
            quantity=10,
        ),
    ]
    profiles = build_device_profiles(pkts)
    assert ("192.168.10.20", 1) in profiles
    prof = profiles[("192.168.10.20", 1)]
    assert prof.known_masters == ["192.168.10.10", "192.168.10.11"]
    assert prof.total_samples_observed == 2  # Only requests counted


def test_profiler_per_family_address_ranges():
    """Verify build_device_profiles computes per-family address ranges correctly."""
    pkts = [
        # FC 01: Read coils 0-15 (span [0, 15])
        ModbusPacket(
            timestamp=1700000001.0,
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=1,
            unit_id=1,
            function_code=1,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=0,
            quantity=16,
        ),
        # FC 03: Read holding registers 100-104 (span [100, 104])
        ModbusPacket(
            timestamp=1700000002.0,
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=2,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=100,
            quantity=5,
        ),
        # FC 06: Write single holding register 120 (span [120, 120])
        ModbusPacket(
            timestamp=1700000003.0,
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=3,
            unit_id=1,
            function_code=6,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=120,
            quantity=None,
        ),
    ]
    profiles = build_device_profiles(pkts)
    prof = profiles[("192.168.10.20", 1)]
    assert prof.address_ranges["coils"] == [0, 15]
    assert prof.address_ranges["holding_registers"] == [100, 120]


def test_profiler_ignores_retransmitted_packets():
    """
    Verify build_device_profiles ignores packets where is_retransmission=True:
    1. Retransmitted requests are NOT counted in total_samples_observed.
    2. Addresses probed ONLY in retransmitted requests are NOT added to address_ranges.
    3. Retransmitted bursts do NOT inflate max_requests_per_second.
    """
    pkts = [
        # 1. Normal request at address 10
        ModbusPacket(
            timestamp=1700000001.0,
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=1,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=10,
            quantity=5,
            is_retransmission=False,
        ),
        # 2. Retransmitted duplicate of request 1
        ModbusPacket(
            timestamp=1700000001.05,
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=1,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=10,
            quantity=5,
            is_retransmission=True,
        ),
        # 3. Retransmitted packet probing address 999 (should be ignored)
        ModbusPacket(
            timestamp=1700000001.10,
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=2,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=999,
            quantity=5,
            is_retransmission=True,
        ),
        # 4. Normal request at address 20 after 2.0 s (at t=3.0)
        ModbusPacket(
            timestamp=1700000003.0,
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=3,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=20,
            quantity=5,
            is_retransmission=False,
        ),
    ]

    profiles = build_device_profiles(pkts)
    prof = profiles[("192.168.10.20", 1)]

    # Exactly 2 non-retransmitted requests
    assert prof.total_samples_observed == 2
    # Holding registers range should cover [10, 24] (address 10+5-1 to 20+5-1), NOT 999
    assert prof.address_ranges["holding_registers"] == [10, 24]
    # Max requests per second over 1s sliding window: 1 req/s (at t=1 and t=3)
    assert prof.max_requests_per_second == 1.0
