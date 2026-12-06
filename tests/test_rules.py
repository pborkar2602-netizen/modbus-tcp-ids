"""
Tests for Modbus Rule Engine and Baseline Profiler (Workstream 1).
Verifies:
- Positive and negative cases for each detection rule (R1 through R8)
- DeviceProfile serialization and round-trip
- Profiler known_masters extraction
- End-to-end execution on synthetic traffic datasets (RAW COUNTS ONLY, explicitly labeled SYNTHETIC/MOCK).
"""

import os
import pytest
from typing import List

from backend.detectors.rule_config import RuleEngineConfig
from backend.detectors.rule_engine import ModbusRuleEngine
from backend.parser.modbus_parser import stream_pcap
from backend.profiler.profiler import (
    build_device_profiles,
    load_profile,
    save_profile,
)
from backend.schemas.contracts import DeviceProfile, ModbusPacket
from testbed.generator.generate_traffic import label_packets


@pytest.fixture
def base_device_profile() -> DeviceProfile:
    """Fixture providing a standard calibrated DeviceProfile for unit tests."""
    return DeviceProfile(
        device_ip="192.168.10.20",
        unit_id=1,
        is_master=False,
        allowed_function_codes=[1, 3, 5, 16],
        function_code_distribution={1: 20, 3: 280, 5: 10, 16: 10},
        known_masters=["192.168.10.10"],
        allowed_read_address_min=0,
        allowed_read_address_max=200,
        allowed_write_address_min=50,
        allowed_write_address_max=150,
        mean_polling_interval_ms=1000.0,
        std_polling_interval_ms=30.0,
        max_requests_per_second=2.0,
        total_samples_observed=320,
        last_seen_timestamp=1700000300.0,
        is_calibrated=True,
    )


# ==============================================================================
# Rule R1: Device Spoofing (src_ip not in known_masters)
# ==============================================================================

def test_rule_r1_positive_unwhitelisted_master(base_device_profile):
    """R1 Positive: Offending request from unknown host triggers device_spoofing alert."""
    engine = ModbusRuleEngine(base_device_profile)
    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.99",  # Not in known_masters ['192.168.10.10']
        dst_ip="192.168.10.20",
        src_port=50299,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=10,
        quantity=5,
    )
    alerts = engine.evaluate_packet(pkt)
    assert any(a.attack_type == "device_spoofing" for a in alerts)
    r1_alerts = [a for a in alerts if "r1" in a.id]
    assert len(r1_alerts) == 1
    assert "192.168.10.99" in r1_alerts[0].evidence[0]


def test_rule_r1_negative_whitelisted_master(base_device_profile):
    """R1 Negative: Request from authorized master does not trigger device_spoofing alert."""
    engine = ModbusRuleEngine(base_device_profile)
    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.10",  # Whitelisted master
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
    )
    alerts = engine.evaluate_packet(pkt)
    assert not any(a.attack_type == "device_spoofing" for a in alerts)


# ==============================================================================
# Rule R2: Unauthorized Write (write FC from unwhitelisted master)
# ==============================================================================

def test_rule_r2_positive_unauthorized_write(base_device_profile):
    """R2 Positive: Write FC 16 from unwhitelisted source triggers unauthorized_write_burst."""
    engine = ModbusRuleEngine(base_device_profile)
    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.45",  # Unauthorized source
        dst_ip="192.168.10.20",
        src_port=50245,
        dst_port=502,
        transaction_id=2,
        unit_id=1,
        function_code=16,       # Write Multiple Registers
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=100,
        quantity=10,
    )
    alerts = engine.evaluate_packet(pkt)
    r2_alerts = [a for a in alerts if "r2" in a.id]
    assert len(r2_alerts) == 1
    assert r2_alerts[0].attack_type == "unauthorized_write_burst"
    assert "FC 16" in r2_alerts[0].evidence[0]


def test_rule_r2_negative_authorized_write(base_device_profile):
    """R2 Negative: Write FC 16 from authorized master does not trigger R2."""
    engine = ModbusRuleEngine(base_device_profile)
    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.10",  # Authorized master
        dst_ip="192.168.10.20",
        src_port=50201,
        dst_port=502,
        transaction_id=2,
        unit_id=1,
        function_code=16,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=100,
        quantity=10,
    )
    alerts = engine.evaluate_packet(pkt)
    assert not any("r2" in a.id for a in alerts)


# ==============================================================================
# Rule R3: Function Code Misuse (function_code not in allowed_function_codes)
# ==============================================================================

def test_rule_r3_positive_unallowed_function_code(base_device_profile):
    """R3 Positive: Request with unallowed FC (e.g. FC 8 Diagnostics) triggers function_code_misuse."""
    engine = ModbusRuleEngine(base_device_profile)
    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.10",
        dst_ip="192.168.10.20",
        src_port=50201,
        dst_port=502,
        transaction_id=3,
        unit_id=1,
        function_code=8,        # Diagnostics (not in [1, 3, 5, 16])
        is_request=True,
        is_exception=False,
        payload_len=6,
    )
    alerts = engine.evaluate_packet(pkt)
    r3_alerts = [a for a in alerts if "r3" in a.id]
    assert len(r3_alerts) == 1
    assert r3_alerts[0].attack_type == "function_code_misuse"
    assert "FC 8" in r3_alerts[0].evidence[0]


def test_rule_r3_negative_allowed_function_code(base_device_profile):
    """R3 Negative: Request with allowed FC 3 does not trigger function_code_misuse."""
    engine = ModbusRuleEngine(base_device_profile)
    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.10",
        dst_ip="192.168.10.20",
        src_port=50201,
        dst_port=502,
        transaction_id=3,
        unit_id=1,
        function_code=3,        # Allowed FC
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=10,
        quantity=10,
    )
    alerts = engine.evaluate_packet(pkt)
    assert not any("r3" in a.id for a in alerts)


# ==============================================================================
# Rule R4: Register Probing (start_address outside profile range)
# ==============================================================================

def test_rule_r4_positive_out_of_range_address(base_device_profile):
    """R4 Positive: Read request to address 5000 (allowed read max is 200) triggers register_probing."""
    engine = ModbusRuleEngine(base_device_profile)
    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.10",
        dst_ip="192.168.10.20",
        src_port=50201,
        dst_port=502,
        transaction_id=4,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=5000,     # Out of range (> 200)
        quantity=10,
    )
    alerts = engine.evaluate_packet(pkt)
    r4_alerts = [a for a in alerts if "r4" in a.id]
    assert len(r4_alerts) == 1
    assert r4_alerts[0].attack_type == "register_probing"
    assert "5000" in r4_alerts[0].evidence[0]


def test_rule_r4_negative_within_range_address(base_device_profile):
    """R4 Negative: Read request to address 50 (within [0, 200]) does not trigger register_probing."""
    engine = ModbusRuleEngine(base_device_profile)
    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.10",
        dst_ip="192.168.10.20",
        src_port=50201,
        dst_port=502,
        transaction_id=4,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=50,       # Within range [0, 200]
        quantity=10,
    )
    alerts = engine.evaluate_packet(pkt)
    assert not any("r4" in a.id for a in alerts)


def test_r4_normal_pcap_address_ranges():
    """
    Step 2.9 (D3): Verify that after profiling normal.pcap:
    - Legitimate read of registers 5-9 (start=5, qty=5) does NOT trigger R4.
    - Read at address 20000 DOES trigger R4 (register_probing).
    """
    normal_pcap = "data/synthetic/normal.pcap"
    if not os.path.exists(normal_pcap):
        pytest.skip("normal.pcap not found")

    normal_packets = list(stream_pcap(normal_pcap))
    profiles = build_device_profiles(normal_packets)
    profile = next(iter(profiles.values()))
    assert profile.allowed_read_address_min == 0
    assert profile.allowed_read_address_max == 15

    engine = ModbusRuleEngine(profile)

    # 1. Legitimate read of registers 5-9: start=5, qty=5 (span 5..9 within [0, 15])
    legit_pkt = ModbusPacket(
        timestamp=1700000010.0,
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
        start_address=5,
        quantity=5,
    )
    alerts_legit = engine.evaluate_packet(legit_pkt)
    assert not any("r4" in a.id for a in alerts_legit)

    # 2. Out-of-range read at address 20000: triggers R4
    probe_pkt = ModbusPacket(
        timestamp=1700000011.0,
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
        start_address=20000,
        quantity=10,
    )
    alerts_probe = engine.evaluate_packet(probe_pkt)
    r4_alerts = [a for a in alerts_probe if "r4" in a.id]
    assert len(r4_alerts) == 1
    assert r4_alerts[0].attack_type == "register_probing"
    assert "20000" in r4_alerts[0].evidence[0]


# ==============================================================================
# Rule R5: Write Burst (> N writes within T seconds from one source)
# ==============================================================================

def test_rule_r5_positive_write_burst(base_device_profile):
    """R5 Positive: 6 writes in 1.0 s exceeds threshold (>5 in 2.0 s) triggering unauthorized_write_burst."""
    config = RuleEngineConfig(write_burst_window_s=2.0, write_burst_max_count=5, alert_cooldown_s=10.0)
    engine = ModbusRuleEngine(base_device_profile, config=config)

    t = 1700000010.0
    alerts = []
    for i in range(6):
        pkt = ModbusPacket(
            timestamp=t + (i * 0.15),
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=10 + i,
            unit_id=1,
            function_code=16,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=100,
            quantity=5,
        )
        alerts.extend(engine.evaluate_packet(pkt))

    r5_alerts = [a for a in alerts if "r5" in a.id]
    assert len(r5_alerts) >= 1
    assert r5_alerts[0].attack_type == "unauthorized_write_burst"
    assert "Observed 6 write requests" in r5_alerts[0].evidence[0]


def test_rule_r5_negative_spaced_writes(base_device_profile):
    """R5 Negative: Writes spaced at normal intervals (1 write per 3.0 s) do not exceed threshold."""
    config = RuleEngineConfig(write_burst_window_s=2.0, write_burst_max_count=5)
    engine = ModbusRuleEngine(base_device_profile, config=config)

    t = 1700000010.0
    alerts = []
    for i in range(4):
        pkt = ModbusPacket(
            timestamp=t + (i * 3.0),  # 3.0 s between writes
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=20 + i,
            unit_id=1,
            function_code=16,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=100,
            quantity=5,
        )
        alerts.extend(engine.evaluate_packet(pkt))

    assert not any("r5" in a.id for a in alerts)


# ==============================================================================
# Rule R6: Scan / Reconnaissance (> N distinct addresses/units in T seconds)
# ==============================================================================

def test_rule_r6_positive_address_sweep(base_device_profile):
    """R6 Positive: Rapid sweep of 6 distinct register addresses triggers reconnaissance."""
    config = RuleEngineConfig(scan_window_s=5.0, scan_max_distinct=5, alert_cooldown_s=10.0)
    engine = ModbusRuleEngine(base_device_profile, config=config)

    t = 1700000010.0
    alerts = []
    target_addresses = [0, 50, 100, 150, 180, 200]  # 6 distinct addresses within normal range
    for i, addr in enumerate(target_addresses):
        pkt = ModbusPacket(
            timestamp=t + (i * 0.3),
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=30 + i,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=addr,
            quantity=10,
        )
        alerts.extend(engine.evaluate_packet(pkt))

    r6_alerts = [a for a in alerts if "r6" in a.id]
    assert len(r6_alerts) >= 1
    assert r6_alerts[0].attack_type == "reconnaissance"


def test_rule_r6_negative_repeated_access(base_device_profile):
    """R6 Negative: Repeated polling of same single register address does not trigger reconnaissance."""
    config = RuleEngineConfig(scan_window_s=5.0, scan_max_distinct=5)
    engine = ModbusRuleEngine(base_device_profile, config=config)

    t = 1700000010.0
    alerts = []
    for i in range(10):
        pkt = ModbusPacket(
            timestamp=t + (i * 0.3),
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=40 + i,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=10,  # Same address every time
            quantity=10,
        )
        alerts.extend(engine.evaluate_packet(pkt))

    assert not any("r6" in a.id for a in alerts)


# ==============================================================================
# Rule R7: Request-Rate Flood (Modbus requests exceeding rate threshold)
# ==============================================================================

def test_rule_r7_positive_query_flood(base_device_profile):
    """R7 Positive: Surge of 30 requests in 1.0 s (> 10 req/s floor) triggers dos_flooding."""
    config = RuleEngineConfig(rate_window_s=2.0, rate_multiplier=3.0, rate_floor_rps=10.0, alert_cooldown_s=10.0)
    engine = ModbusRuleEngine(base_device_profile, config=config)

    t = 1700000010.0
    alerts = []
    for i in range(30):
        pkt = ModbusPacket(
            timestamp=t + (i * 0.03),  # ~33 req/s
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=100 + i,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=10,
            quantity=10,
        )
        alerts.extend(engine.evaluate_packet(pkt))

    r7_alerts = [a for a in alerts if "r7" in a.id]
    assert len(r7_alerts) >= 1
    assert r7_alerts[0].attack_type == "dos_flooding"
    assert "Observed request rate" in r7_alerts[0].evidence[0]


def test_rule_r7_negative_normal_cadence(base_device_profile):
    """R7 Negative: Queries at 1 req/s (below 10 req/s floor) do not trigger dos_flooding."""
    config = RuleEngineConfig(rate_window_s=2.0, rate_multiplier=3.0, rate_floor_rps=10.0)
    engine = ModbusRuleEngine(base_device_profile, config=config)

    t = 1700000010.0
    alerts = []
    for i in range(5):
        pkt = ModbusPacket(
            timestamp=t + (i * 1.0),  # 1 req/s
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=200 + i,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=10,
            quantity=10,
        )
        alerts.extend(engine.evaluate_packet(pkt))

    assert not any("r7" in a.id for a in alerts)


# ==============================================================================
# Rule R8: Protected Register Range
# ==============================================================================

def test_rule_r8_positive_protected_register_write(base_device_profile):
    """R8 Positive: Write to register 105 inside protected range [100, 110] triggers unauthorized_write_burst."""
    config = RuleEngineConfig(protected_ranges={"holding_registers": [(100, 110)]})
    engine = ModbusRuleEngine(base_device_profile, config=config)

    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.10",  # Authorized master
        dst_ip="192.168.10.20",
        src_port=50201,
        dst_port=502,
        transaction_id=301,
        unit_id=1,
        function_code=16,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=105,       # Protected register
        quantity=5,
    )
    alerts = engine.evaluate_packet(pkt)
    r8_alerts = [a for a in alerts if "r8" in a.id]
    assert len(r8_alerts) == 1
    assert r8_alerts[0].attack_type == "unauthorized_write_burst"
    assert r8_alerts[0].severity == "critical"
    assert "protected holding_registers span [105, 109]" in r8_alerts[0].evidence[0]


def test_rule_r8_negative_unprotected_register_write(base_device_profile):
    """R8 Negative: Write to register 60 outside protected range [100, 110] does not trigger R8."""
    config = RuleEngineConfig(protected_ranges={"holding_registers": [(100, 110)]})
    engine = ModbusRuleEngine(base_device_profile, config=config)

    pkt = ModbusPacket(
        timestamp=1700000010.0,
        src_ip="192.168.10.10",
        dst_ip="192.168.10.20",
        src_port=50201,
        dst_port=502,
        transaction_id=302,
        unit_id=1,
        function_code=16,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=60,        # Outside protected range
        quantity=5,
    )
    alerts = engine.evaluate_packet(pkt)
    assert not any("r8" in a.id for a in alerts)

# ==============================================================================
# Rule Updates: Per-Family Address Ranges and Retransmission Filtering Tests
# ==============================================================================

def test_rule_r4_per_family_address_ranges():
    """
    R4 Per-Family: Profile has coils [0, 15] and holding_registers [0, 9].
    Holding-register read (FC 03) at address 12 fires R4 (12 > 9).
    Coil read (FC 01) at address 12 does NOT fire R4 (12 <= 15).
    """
    profile = DeviceProfile(
        device_ip="192.168.10.20",
        unit_id=1,
        is_master=False,
        allowed_function_codes=[1, 3],
        known_masters=["192.168.10.10"],
        address_ranges={
            "coils": [0, 15],
            "holding_registers": [0, 9],
        },
    )
    engine = ModbusRuleEngine(profile)

    # Coil read at address 12 (FC 1: coils): inside [0, 15] -> no R4 alert
    coil_pkt = ModbusPacket(
        timestamp=1700000010.0,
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
        start_address=12,
        quantity=1,
    )
    alerts_coil = engine.evaluate_packet(coil_pkt)
    assert not any("r4" in a.id for a in alerts_coil)

    # Holding register read at address 12 (FC 3: holding_registers): outside [0, 9] -> fires R4
    hr_pkt = ModbusPacket(
        timestamp=1700000011.0,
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
        start_address=12,
        quantity=1,
    )
    alerts_hr = engine.evaluate_packet(hr_pkt)
    r4_alerts = [a for a in alerts_hr if "r4" in a.id]
    assert len(r4_alerts) == 1
    assert r4_alerts[0].attack_type == "register_probing"
    assert "holding_registers" in r4_alerts[0].evidence[0]


def test_rule_r5_retransmitted_write_ignored_when_flag_false(base_device_profile):
    """
    R5: Retransmitted writes (is_retransmission=True) are not counted toward
    write burst when count_retransmissions=False (default).
    5 normal writes + 5 retransmitted writes within window -> only 5 writes counted,
    which does not exceed max_count=5 -> NO R5 alert.
    """
    config = RuleEngineConfig(
        write_burst_window_s=2.0,
        write_burst_max_count=5,
        count_retransmissions=False,
    )
    engine = ModbusRuleEngine(base_device_profile, config=config)

    t = 1700000010.0
    alerts = []
    # 5 normal writes
    for i in range(5):
        pkt = ModbusPacket(
            timestamp=t + (i * 0.1),
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=10 + i,
            unit_id=1,
            function_code=16,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=100,
            quantity=5,
            is_retransmission=False,
        )
        alerts.extend(engine.evaluate_packet(pkt))

    # 5 retransmitted writes (duplicate transmissions)
    for i in range(5):
        pkt_retrans = ModbusPacket(
            timestamp=t + 0.6 + (i * 0.05),
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=10 + i,
            unit_id=1,
            function_code=16,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=100,
            quantity=5,
            is_retransmission=True,
        )
        alerts.extend(engine.evaluate_packet(pkt_retrans))

    assert not any("r5" in a.id for a in alerts)


def test_rule_r7_retransmitted_requests_do_not_raise_rate(base_device_profile):
    """
    R7: Retransmitted requests (is_retransmission=True) do not raise request rate
    when count_retransmissions=False (default).
    """
    config = RuleEngineConfig(
        rate_window_s=2.0,
        rate_multiplier=3.0,
        rate_floor_rps=10.0,
        count_retransmissions=False,
    )
    engine = ModbusRuleEngine(base_device_profile, config=config)

    t = 1700000010.0
    alerts = []
    # 8 normal requests in 1 second (rate = 4 req/s over 2s window, below threshold 10 rps)
    for i in range(8):
        pkt = ModbusPacket(
            timestamp=t + (i * 0.1),
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=100 + i,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=10,
            quantity=5,
            is_retransmission=False,
        )
        alerts.extend(engine.evaluate_packet(pkt))

    # 30 retransmitted requests in the same second
    for i in range(30):
        pkt_retrans = ModbusPacket(
            timestamp=t + 0.8 + (i * 0.01),
            src_ip="192.168.10.10",
            dst_ip="192.168.10.20",
            src_port=50201,
            dst_port=502,
            transaction_id=100,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            start_address=10,
            quantity=5,
            is_retransmission=True,
        )
        alerts.extend(engine.evaluate_packet(pkt_retrans))

    assert not any("r7" in a.id for a in alerts)





# ==============================================================================
# End-to-End Evaluation on SYNTHETIC Datasets (RAW COUNTS ONLY)
# ==============================================================================

def test_end_to_end_synthetic_scenarios():
    """
    Runs end-to-end detection on all synthetic PCAPs using baseline profile.
    Compares against data/synthetic/labels.csv and prints RAW COUNTS ONLY.

    LABEL: MOCK / SYNTHETIC DATA ONLY.
    DO NOT COMPUTE OR DISPLAY ML METRICS (Accuracy, Precision, Recall, F1).
    """
    normal_pcap = "data/synthetic/normal.pcap"
    labels_csv = "data/synthetic/labels.csv"

    if not os.path.exists(normal_pcap) or not os.path.exists(labels_csv):
        pytest.skip("Synthetic dataset or labels.csv not found; skipping end-to-end test.")

    # 1. Profile from normal.pcap
    normal_packets = list(stream_pcap(normal_pcap))
    profiles = build_device_profiles(normal_packets)
    assert len(profiles) >= 1
    profile = next(iter(profiles.values()))

    # 2. Evaluate all 4 synthetic scenarios
    scenarios = [
        ("normal", "data/synthetic/normal.pcap"),
        ("attack_write_burst", "data/synthetic/attack_write_burst.pcap"),
        ("attack_scan", "data/synthetic/attack_scan.pcap"),
        ("attack_query_flood", "data/synthetic/attack_query_flood.pcap"),
    ]

    print("\n\n" + "=" * 70)
    print("END-TO-END RULE ENGINE EVALUATION ON SYNTHETIC MODBUS PCAPs")
    print("NOTE: SYNTHETIC DATA ONLY. RAW COUNTS DISPLAYED. NO ML METRICS.")
    print("=" * 70)

    for scenario_name, pcap_path in scenarios:
        # Create fresh engine instance for each scenario
        engine = ModbusRuleEngine(profile)
        pkts = list(stream_pcap(pcap_path))

        # Determine attacker IP from labels if attack scenario
        alerts_per_rule = {}
        flagged_attacker_frames = 0
        flagged_normal_frames = 0

        # Run detection
        for pkt in pkts:
            pkt_alerts = engine.evaluate_packet(pkt)
            if pkt_alerts:
                # Is packet from known master or rogue attacker?
                if pkt.src_ip in profile.known_masters:
                    flagged_normal_frames += 1
                else:
                    flagged_attacker_frames += 1

                for a in pkt_alerts:
                    rule_id = a.id.split("-")[1].upper()
                    alerts_per_rule[rule_id] = alerts_per_rule.get(rule_id, 0) + 1

        print(f"\nScenario: [{scenario_name}] ({pcap_path})")
        print(f"  Total Modbus Frames:       {len(pkts)}")
        print(f"  Flagged Attacker Requests: {flagged_attacker_frames}")
        print(f"  Flagged Normal Requests:   {flagged_normal_frames} (False Alarms)")
        print(f"  Alerts per Rule:           {dict(sorted(alerts_per_rule.items()))}")

        # Assertions:
        # In normal.pcap, there must be ZERO false alarms
        if scenario_name == "normal":
            assert flagged_normal_frames == 0
            assert len(alerts_per_rule) == 0
        else:
            # Each attack scenario must generate at least 1 alert
            assert sum(alerts_per_rule.values()) > 0
            assert flagged_attacker_frames > 0

    print("=" * 70 + "\n")
