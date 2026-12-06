"""
Unit Tests for Process-Value & Physical-State Monitor.
Verifies detection of:
- Out-of-bounds register values (false_data_injection).
- Excessive physical slew-rate / step changes (false_data_injection).
- Mutually exclusive discrete coil states (false_data_injection).
- Nominal steady-state process values producing zero false alarms.
"""

import pytest
from backend.detectors.process_monitor import (
    ProcessMonitor,
    ProcessMonitorConfig,
    RegisterProfile,
)
from backend.schemas.contracts import ModbusPacket


def test_nominal_process_values_zero_alerts():
    """Verify gradual, bounded sensor changes produce zero alerts."""
    monitor = ProcessMonitor()
    monitor.add_register_profile(
        device_ip="192.168.1.50",
        unit_id=1,
        address=100,
        min_value=0.0,
        max_value=100.0,
        max_slew_rate=10.0,  # max 10 units/sec
    )

    # 10 readings increasing by 1 unit every 1 second (slew rate = 1 unit/s < 10)
    for i in range(10):
        pkt = ModbusPacket(
            timestamp=1000.0 + i * 1.0,
            src_ip="192.168.1.50",
            dst_ip="192.168.1.10",
            src_port=502,
            dst_port=50201,
            transaction_id=i + 1,
            unit_id=1,
            function_code=3,
            is_request=False,
            is_exception=False,
            payload_len=5,
            start_address=100,
            decoded_values=[20.0 + i],
        )
        alerts = monitor.evaluate_packet(pkt)
        assert len(alerts) == 0


def test_out_of_bounds_detection():
    """Verify register value exceeding maximum physical bound triggers alert."""
    monitor = ProcessMonitor()
    monitor.add_register_profile(
        device_ip="192.168.1.50",
        unit_id=1,
        address=200,
        min_value=10.0,
        max_value=80.0,
    )

    # Normal reading
    pkt_norm = ModbusPacket(
        timestamp=1000.0,
        src_ip="192.168.1.50",
        dst_ip="192.168.1.10",
        src_port=502,
        dst_port=50201,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=5,
        start_address=200,
        decoded_values=[45.0],
    )
    assert len(monitor.evaluate_packet(pkt_norm)) == 0

    # Injected value 150.0 > 80.0
    pkt_bad = ModbusPacket(
        timestamp=1001.0,
        src_ip="192.168.1.50",
        dst_ip="192.168.1.10",
        src_port=502,
        dst_port=50201,
        transaction_id=2,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=5,
        start_address=200,
        decoded_values=[150.0],
    )
    alerts = monitor.evaluate_packet(pkt_bad)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "false_data_injection"
    assert "value=150.0" in alerts[0].evidence[0]


def test_slew_rate_anomaly_detection():
    """Verify instantaneous step-change exceeding physical inertia triggers alert."""
    monitor = ProcessMonitor(config=ProcessMonitorConfig(default_max_slew_rate=20.0))
    monitor.add_register_profile(
        device_ip="192.168.1.50",
        unit_id=1,
        address=300,
        min_value=0.0,
        max_value=1000.0,
        max_slew_rate=15.0,  # Max 15 units per second
    )

    # Reading 1: 50.0 at t=1000.0
    pkt1 = ModbusPacket(
        timestamp=1000.0,
        src_ip="192.168.1.50",
        dst_ip="192.168.1.10",
        src_port=502,
        dst_port=50201,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=5,
        start_address=300,
        decoded_values=[50.0],
    )
    assert len(monitor.evaluate_packet(pkt1)) == 0

    # Reading 2: 250.0 at t=1000.2 (delta_v = 200, delta_t = 0.2s -> slew = 1000 units/s >> 15)
    pkt2 = ModbusPacket(
        timestamp=1000.2,
        src_ip="192.168.1.50",
        dst_ip="192.168.1.10",
        src_port=502,
        dst_port=50201,
        transaction_id=2,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=5,
        start_address=300,
        decoded_values=[250.0],
    )
    alerts = monitor.evaluate_packet(pkt2)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "false_data_injection"
    assert "slew_rate=" in alerts[0].evidence[0]


def test_mutual_exclusion_coils():
    """Verify mutually exclusive discrete coils active at the same time triggers alert."""
    monitor = ProcessMonitor()
    # Coil 10 (Forward) and Coil 11 (Reverse) cannot both be True
    monitor.add_mutual_exclusion("192.168.1.50", 1, 10, 11)

    # Turn on Coil 10: OK
    pkt1 = ModbusPacket(
        timestamp=1000.0,
        src_ip="192.168.1.50",
        dst_ip="192.168.1.10",
        src_port=502,
        dst_port=50201,
        transaction_id=1,
        unit_id=1,
        function_code=1,
        is_request=False,
        is_exception=False,
        payload_len=3,
        start_address=10,
        decoded_values=[True],
    )
    assert len(monitor.evaluate_packet(pkt1)) == 0

    # Turn on Coil 11 while Coil 10 is still True: VIOLATION
    pkt2 = ModbusPacket(
        timestamp=1001.0,
        src_ip="192.168.1.50",
        dst_ip="192.168.1.10",
        src_port=502,
        dst_port=50201,
        transaction_id=2,
        unit_id=1,
        function_code=1,
        is_request=False,
        is_exception=False,
        payload_len=3,
        start_address=11,
        decoded_values=[True],
    )
    alerts = monitor.evaluate_packet(pkt2)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "false_data_injection"
    assert "MUTUAL_EXCLUSION(10,11)" in alerts[0].evidence[2]
