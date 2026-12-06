"""
Unit tests for Detection Rule R9: MBAP Length Manipulation.

Covers:
1. Examples 1 and 2 from report flag R9 alert.
2. Normal packet with length_inconsistent=False produces 0 R9 alerts.
3. Alert cooldown suppresses duplicate alerts from same source within alert_cooldown_s.
4. Rules R1-R8 skip length-inconsistent packets (no spurious R1-R8 alerts).
5. R9 Alert JSON serializes and validates cleanly against Alert contract schema.
"""

import json
import pytest
from backend.detectors.rule_engine import ModbusRuleEngine
from backend.detectors.rule_config import RuleEngineConfig
from backend.schemas.contracts import DeviceProfile, ModbusPacket, Alert


@pytest.fixture
def test_profile():
    return DeviceProfile(
        device_ip="185.175.0.2",
        unit_id=1,
        is_master=False,
        allowed_function_codes=[1, 2, 3, 4, 5, 6],
        allowed_master_ips=["185.175.0.5"],
    )


def test_r9_flags_examples_1_and_2(test_profile):
    engine = ModbusRuleEngine(profiles=test_profile)

    # Example 1: declared MBAP length 33 (0x21), FC 1 Read Coils
    pkt1 = ModbusPacket(
        timestamp=1679674234.0,
        src_ip="185.175.0.5",
        dst_ip="185.175.0.2",
        src_port=502,
        dst_port=45448,
        transaction_id=25750,
        unit_id=1,
        function_code=1,
        is_request=False,
        is_exception=False,
        payload_len=4,
        mbap_length=33,
        length_inconsistent=True,
    )
    alerts1 = engine.evaluate_packet(pkt1)
    assert len(alerts1) == 1
    assert alerts1[0].attack_type == "length_manipulation"
    assert alerts1[0].severity == "high"
    assert "R9" in alerts1[0].id.upper()
    assert "33" in alerts1[0].evidence[0]

    # Example 2: declared MBAP length 27 (0x1b)
    pkt2 = ModbusPacket(
        timestamp=1679674240.0,
        src_ip="185.175.0.5",
        dst_ip="185.175.0.2",
        src_port=502,
        dst_port=45450,
        transaction_id=25751,
        unit_id=1,
        function_code=1,
        is_request=False,
        is_exception=False,
        payload_len=4,
        mbap_length=27,
        length_inconsistent=True,
    )
    alerts2 = engine.evaluate_packet(pkt2)
    assert len(alerts2) == 1
    assert alerts2[0].attack_type == "length_manipulation"
    assert "27" in alerts2[0].evidence[0]


def test_r9_normal_frame_produces_no_alert(test_profile):
    engine = ModbusRuleEngine(profiles=test_profile)
    pkt = ModbusPacket(
        timestamp=1679674234.0,
        src_ip="185.175.0.5",
        dst_ip="185.175.0.2",
        src_port=45448,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=1,
        is_request=True,
        is_exception=False,
        payload_len=6,
        mbap_length=6,
        length_inconsistent=False,
    )
    alerts = engine.evaluate_packet(pkt)
    # Should not produce R9 alert
    r9_alerts = [a for a in alerts if a.attack_type == "length_manipulation"]
    assert len(r9_alerts) == 0


def test_r9_cooldown_suppression(test_profile):
    cfg = RuleEngineConfig(alert_cooldown_s=5.0)
    engine = ModbusRuleEngine(profiles=test_profile, config=cfg)

    pkt1 = ModbusPacket(
        timestamp=100.0,
        src_ip="10.0.0.1",
        dst_ip="185.175.0.2",
        src_port=50000,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=1,
        is_request=True,
        is_exception=False,
        payload_len=6,
        mbap_length=33,
        length_inconsistent=True,
    )
    # Immediate successor from same source within cooldown
    pkt2 = ModbusPacket(
        timestamp=102.0,
        src_ip="10.0.0.1",
        dst_ip="185.175.0.2",
        src_port=50000,
        dst_port=502,
        transaction_id=2,
        unit_id=1,
        function_code=1,
        is_request=True,
        is_exception=False,
        payload_len=6,
        mbap_length=35,
        length_inconsistent=True,
    )
    # Packet after cooldown expires
    pkt3 = ModbusPacket(
        timestamp=106.0,
        src_ip="10.0.0.1",
        dst_ip="185.175.0.2",
        src_port=50000,
        dst_port=502,
        transaction_id=3,
        unit_id=1,
        function_code=1,
        is_request=True,
        is_exception=False,
        payload_len=6,
        mbap_length=40,
        length_inconsistent=True,
    )

    a1 = engine.evaluate_packet(pkt1)
    a2 = engine.evaluate_packet(pkt2)
    a3 = engine.evaluate_packet(pkt3)

    assert len(a1) == 1
    assert len(a2) == 0  # Suppressed by cooldown
    assert len(a3) == 1  # Allowed after cooldown


def test_r1_r8_skip_length_inconsistent(test_profile):
    engine = ModbusRuleEngine(profiles=test_profile)

    # An unauthorized write attempt (R2/R8) that ALSO has length_inconsistent=True
    pkt = ModbusPacket(
        timestamp=100.0,
        src_ip="192.168.99.99",  # Unauthorized IP
        dst_ip="185.175.0.2",
        src_port=50000,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=6,        # Write
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=100,
        quantity=1,
        mbap_length=50,         # Inconsistent!
        length_inconsistent=True,
    )

    alerts = engine.evaluate_packet(pkt)
    # Must ONLY produce R9 (length_manipulation), never R1/R2/R8
    rule_ids = [a.id.split("-")[1].upper() for a in alerts]
    assert rule_ids == ["R9"]
    for a in alerts:
        assert a.attack_type == "length_manipulation"


def test_r9_alert_schema_contract(test_profile):
    engine = ModbusRuleEngine(profiles=test_profile)
    pkt = ModbusPacket(
        timestamp=1000.0,
        src_ip="10.0.0.1",
        dst_ip="185.175.0.2",
        src_port=50000,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=1,
        is_request=True,
        is_exception=False,
        payload_len=6,
        mbap_length=99,
        length_inconsistent=True,
    )
    alerts = engine.evaluate_packet(pkt)
    assert len(alerts) == 1
    alert = alerts[0]

    # JSON round trip & validation against schema
    raw_json = alert.model_dump_json()
    reconstructed = Alert.model_validate_json(raw_json)
    assert reconstructed.id == alert.id
    assert reconstructed.attack_type == "length_manipulation"
    assert reconstructed.engines_triggered == ["rule"]
    assert reconstructed.confidence == 0.95
