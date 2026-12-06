"""
Unit Tests for Sub-Second RTT Drift Anomaly Detector.
Verifies detection of:
- Statistical RTT latency inflation / response delay attacks.
- Normal stable round-trip times producing zero alerts.
"""

import pytest
from backend.detectors.rtt_drift_detector import RTTDriftConfig, RTTDriftDetector
from backend.schemas.contracts import ModbusPacket


def test_nominal_rtt_zero_alerts():
    """Verify stable nominal transaction latencies produce zero alerts."""
    detector = RTTDriftDetector(config=RTTDriftConfig(min_samples=5))

    # 15 transactions with 10 ms nominal RTT
    for i in range(15):
        t_req = 1000.0 + i * 1.0
        t_resp = t_req + 0.010  # 10 ms RTT

        req = ModbusPacket(
            timestamp=t_req,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.50",
            src_port=50201,
            dst_port=502,
            transaction_id=i + 1,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
        )
        assert len(detector.process_packet(req)) == 0

        resp = ModbusPacket(
            timestamp=t_resp,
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
        )
        alerts = detector.process_packet(resp)
        assert len(alerts) == 0


def test_delay_response_rtt_drift_detection():
    """Verify sudden multi-second response delay triggers RTT drift alert."""
    detector = RTTDriftDetector(
        config=RTTDriftConfig(
            min_samples=10,
            iqr_multiplier=4.0,
            min_anomaly_rtt_s=0.50,
        )
    )

    # Establish baseline with 12 transactions around 10-15 ms
    for i in range(12):
        t_req = 1000.0 + i * 1.0
        t_resp = t_req + (0.010 if i % 2 == 0 else 0.015)

        req = ModbusPacket(
            timestamp=t_req,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.50",
            src_port=50201,
            dst_port=502,
            transaction_id=i + 1,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
        )
        detector.process_packet(req)

        resp = ModbusPacket(
            timestamp=t_resp,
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
        )
        assert len(detector.process_packet(resp)) == 0

    # Delayed transaction: Request at t=1020.0, response arrives at t=1023.5 (3.5s delay)
    delayed_req = ModbusPacket(
        timestamp=1020.0,
        src_ip="192.168.1.10",
        dst_ip="192.168.1.50",
        src_port=50201,
        dst_port=502,
        transaction_id=99,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
    )
    detector.process_packet(delayed_req)

    delayed_resp = ModbusPacket(
        timestamp=1023.5,
        src_ip="192.168.1.50",
        dst_ip="192.168.1.10",
        src_port=502,
        dst_port=50201,
        transaction_id=99,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=5,
    )
    alerts = detector.process_packet(delayed_resp)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.attack_type == "delay_response"
    assert "rtt_ms=3500.00" in alert.evidence[0]
    assert "anomaly=rtt_drift" in alert.evidence[4]
