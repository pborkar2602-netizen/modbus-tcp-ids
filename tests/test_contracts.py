"""
Tests for Data Contracts (Pydantic V2)
Verifies serialization round-trip, Modbus specification checks, validation boundaries,
and Step 2 amendments.
"""

import pytest
from pydantic import ValidationError

from backend.schemas.contracts import (
    ModbusPacket,
    Alert,
    DeviceProfile,
    StreamMessage,
)


def test_modbus_packet_valid_round_trip():
    """Verify standard Modbus request packet serializes and deserializes cleanly."""
    pkt = ModbusPacket(
        timestamp=1794042800.123,
        src_ip="192.168.10.15",
        dst_ip="192.168.10.100",
        src_port=50201,
        dst_port=502,
        transaction_id=42,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=100,
        quantity=10,
        is_mock=True,
    )
    json_str = pkt.model_dump_json()
    reconstructed = ModbusPacket.model_validate_json(json_str)
    assert pkt == reconstructed
    assert reconstructed.is_mock is True
    assert reconstructed.start_address == 100


def test_modbus_packet_exception_validation():
    """Verify exception function codes (FC >= 128) vs normal codes."""
    # 1. Valid exception response (FC 131)
    exc_pkt = ModbusPacket(
        timestamp=1794042800.150,
        src_ip="192.168.10.100",
        dst_ip="192.168.10.15",
        src_port=502,
        dst_port=50201,
        transaction_id=42,
        unit_id=1,
        function_code=131,
        is_request=False,
        is_exception=True,
        payload_len=2,
    )
    assert exc_pkt.is_exception is True

    # 2. Invalid: Client request cannot carry exception FC
    with pytest.raises(ValidationError):
        ModbusPacket(
            timestamp=1794042800.150,
            src_ip="192.168.10.15",
            dst_ip="192.168.10.100",
            src_port=50201,
            dst_port=502,
            transaction_id=43,
            unit_id=1,
            function_code=131,
            is_request=True,
            is_exception=True,
            payload_len=2,
        )

    # 3. Invalid: FC >= 128 requires is_exception=True
    with pytest.raises(ValidationError):
        ModbusPacket(
            timestamp=1794042800.150,
            src_ip="192.168.10.100",
            dst_ip="192.168.10.15",
            src_port=502,
            dst_port=50201,
            transaction_id=44,
            unit_id=1,
            function_code=131,
            is_request=False,
            is_exception=False,
            payload_len=2,
        )

    # 4. Invalid: FC < 128 with is_exception=True
    with pytest.raises(ValidationError):
        ModbusPacket(
            timestamp=1794042800.150,
            src_ip="192.168.10.100",
            dst_ip="192.168.10.15",
            src_port=502,
            dst_port=50201,
            transaction_id=45,
            unit_id=1,
            function_code=3,
            is_request=False,
            is_exception=True,
            payload_len=2,
        )


def test_alert_valid_round_trip():
    """Verify Alert model round-trips with documented fields, new amendments, and attack types."""
    alert = Alert(
        id="alt-001",
        timestamp=1794042810.5,
        severity="high",
        confidence=0.92,
        risk_score=85.0,
        engines_triggered=["rule", "fsm"],
        src_ip="192.168.10.45",
        dst_ip="192.168.10.100",
        unit_id=1,
        function_code=16,
        attack_type="unauthorized_write_burst",
        explanation="Unauthorized write burst targeting PLC holding registers.",
        evidence=["FC 16 issued 14 times in 3 seconds from unwhitelisted source."],
        recommended_action="Isolate source IP and review PLC register state.",
        engine_scores={"rule": 1.0, "ml": 0.4, "fsm": 0.95},
        status="open",
        is_mock=True,
    )
    json_str = alert.model_dump_json()
    reconstructed = Alert.model_validate_json(json_str)
    assert alert == reconstructed
    assert reconstructed.recommended_action == "Isolate source IP and review PLC register state."
    assert reconstructed.engine_scores["fsm"] == 0.95


def test_alert_unclassified_anomaly():
    """Verify amendment (a): 'unclassified_anomaly' is accepted."""
    alert = Alert(
        id="alt-unseen-01",
        timestamp=1794042812.0,
        severity="medium",
        confidence=0.88,
        risk_score=65.0,
        engines_triggered=["ml"],
        src_ip="192.168.10.50",
        dst_ip="192.168.10.100",
        unit_id=1,
        function_code=3,
        attack_type="unclassified_anomaly",
        explanation="Unseen statistical deviation detected without a specific taxonomy match.",
        evidence=["Extreme departure in bivariate inter-packet arrival time and length distribution."],
        status="open",
    )
    assert alert.attack_type == "unclassified_anomaly"


def test_alert_invalid_severity_rejected():
    """Verify invalid severity values are rejected by schema."""
    with pytest.raises(ValidationError):
        Alert(
            id="alt-002",
            timestamp=1794042810.5,
            severity="extreme_danger",
            confidence=0.9,
            risk_score=50.0,
            engines_triggered=["rule"],
            src_ip="192.168.10.45",
            dst_ip="192.168.10.100",
            unit_id=1,
            function_code=16,
            attack_type="unauthorized_write_burst",
            explanation="Test",
            evidence=["Test"],
            status="open",
        )


def test_alert_invalid_confidence_range():
    """Verify confidence must be strictly in [0.0, 1.0]."""
    with pytest.raises(ValidationError):
        Alert(
            id="alt-003",
            timestamp=1794042810.5,
            severity="critical",
            confidence=1.25,
            risk_score=90.0,
            engines_triggered=["rule", "ml"],
            src_ip="192.168.10.45",
            dst_ip="192.168.10.100",
            unit_id=1,
            function_code=16,
            attack_type="unauthorized_write_burst",
            explanation="Test",
            evidence=["Test"],
            status="open",
        )


def test_device_profile_with_fc_distribution():
    """Verify DeviceProfile handles function_code_distribution amendment."""
    profile = DeviceProfile(
        device_ip="192.168.10.100",
        unit_id=1,
        is_master=False,
        allowed_function_codes=[1, 3, 5, 16],
        function_code_distribution={1: 200, 3: 850, 5: 50, 16: 10},
        allowed_read_address_min=0,
        allowed_read_address_max=200,
        allowed_write_address_min=50,
        allowed_write_address_max=120,
        mean_polling_interval_ms=250.0,
        std_polling_interval_ms=10.0,
        max_requests_per_second=12.0,
        total_samples_observed=1110,
        last_seen_timestamp=1794042820.0,
        is_calibrated=True,
        is_mock=True,
    )
    json_prof = profile.model_dump_json()
    reconstructed = DeviceProfile.model_validate_json(json_prof)
    assert reconstructed.function_code_distribution[3] == 850
    assert reconstructed == profile

def test_alert_recommended_action():
    """Verify amendment (c): optional recommended_action field round-trips when present and defaults to None."""
    # Case 1: Present
    alert_with_action = Alert(
        id="alt-rec-01",
        timestamp=1794042815.0,
        severity="low",
        confidence=0.75,
        risk_score=30.0,
        engines_triggered=["rule"],
        src_ip="192.168.10.15",
        dst_ip="192.168.10.100",
        unit_id=1,
        function_code=3,
        attack_type="unclassified_anomaly",
        explanation="Baseline deviation in polling pattern.",
        evidence=["Interval exceeds 3-sigma bound."],
        recommended_action="Check polling script timing parameters.",
        status="open",
    )
    assert alert_with_action.recommended_action == "Check polling script timing parameters."
    round_trip = Alert.model_validate_json(alert_with_action.model_dump_json())
    assert round_trip.recommended_action == "Check polling script timing parameters."

    # Case 2: Omitted (defaults to None)
    alert_no_action = Alert(
        id="alt-rec-02",
        timestamp=1794042816.0,
        severity="low",
        confidence=0.60,
        risk_score=20.0,
        engines_triggered=["rule"],
        src_ip="192.168.10.15",
        dst_ip="192.168.10.100",
        unit_id=1,
        function_code=3,
        attack_type="unclassified_anomaly",
        explanation="Minor deviation.",
        evidence=["Slight jitter."],
        status="open",
    )
    assert alert_no_action.recommended_action is None


def test_alert_engine_scores():
    """Verify amendment (d): optional engine_scores mapping round-trips and validates score ranges."""
    # Case 1: Present with valid engine score floats [0.0, 1.0]
    alert = Alert(
        id="alt-eng-01",
        timestamp=1794042817.0,
        severity="critical",
        confidence=0.98,
        risk_score=95.0,
        engines_triggered=["rule", "ml", "fsm"],
        src_ip="192.168.10.99",
        dst_ip="192.168.10.100",
        unit_id=1,
        function_code=16,
        attack_type="unauthorized_write_burst",
        explanation="Coordinated multi-engine detection.",
        evidence=["Rule violation", "ML anomaly p<0.001", "FSM invalid transition"],
        engine_scores={"rule": 1.0, "ml": 0.94, "fsm": 0.99},
        status="open",
    )
    assert alert.engine_scores == {"rule": 1.0, "ml": 0.94, "fsm": 0.99}
    reconstructed = Alert.model_validate_json(alert.model_dump_json())
    assert reconstructed.engine_scores["ml"] == 0.94

    # Case 2: Invalid engine score (> 1.0) rejected
    with pytest.raises(ValidationError):
        Alert(
            id="alt-eng-02",
            timestamp=1794042817.0,
            severity="high",
            confidence=0.9,
            risk_score=80.0,
            engines_triggered=["rule"],
            src_ip="192.168.10.99",
            dst_ip="192.168.10.100",
            unit_id=1,
            function_code=16,
            attack_type="unauthorized_write_burst",
            explanation="Test",
            evidence=["Test"],
            engine_scores={"rule": 1.5},  # > 1.0 must fail
            status="open",
        )


def test_alert_undocumented_attack_type_rejected():
    """Verify only documented attack types are accepted by Alert schema."""
    with pytest.raises(ValidationError):
        Alert(
            id="alt-005",
            timestamp=1794042810.5,
            severity="critical",
            confidence=0.95,
            risk_score=90.0,
            engines_triggered=["ml"],
            src_ip="192.168.10.45",
            dst_ip="192.168.10.100",
            unit_id=1,
            function_code=16,
            attack_type="invented_ransomware_attack",  # Not in documented list
            explanation="Test",
            evidence=["Test"],
            status="open",
        )


def test_stream_message_envelope_round_trip():
    """Verify StreamMessage envelope serializes and validates correctly for all message types."""
    msg = StreamMessage(
        type="stats",
        timestamp=1794042820.0,
        payload={"total_packets": 100, "active_alerts": 1},
        is_mock=True,
    )
    json_msg = msg.model_dump_json()
    reconstructed = StreamMessage.model_validate_json(json_msg)
    assert reconstructed.type == "stats"
    assert reconstructed.timestamp == 1794042820.0
    assert reconstructed.payload["total_packets"] == 100
    assert reconstructed.is_mock is True


def test_device_profile_with_known_masters():
    """Verify DeviceProfile handles known_masters amendment [Proposed]."""
    profile = DeviceProfile(
        device_ip="192.168.10.20",
        unit_id=1,
        is_master=False,
        allowed_function_codes=[1, 3],
        known_masters=["192.168.10.10", "192.168.10.11"],
        total_samples_observed=100,
        is_calibrated=True,
    )
    json_prof = profile.model_dump_json()
    reconstructed = DeviceProfile.model_validate_json(json_prof)
    assert reconstructed.known_masters == ["192.168.10.10", "192.168.10.11"]
    assert reconstructed == profile



def test_modbus_packet_is_retransmission_default_and_round_trip():
    """Verify is_retransmission defaults to False and serializes cleanly."""
    # Default is False
    pkt = ModbusPacket(
        timestamp=1794042800.0,
        src_ip="192.168.10.15",
        dst_ip="192.168.10.100",
        src_port=50201,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
    )
    assert pkt.is_retransmission is False
    data = pkt.model_dump()
    assert data["is_retransmission"] is False

    # Explicit True round trip
    pkt_retx = ModbusPacket(
        timestamp=1794042800.0,
        src_ip="192.168.10.15",
        dst_ip="192.168.10.100",
        src_port=50201,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        is_retransmission=True,
    )
    assert pkt_retx.is_retransmission is True
    reconstructed = ModbusPacket.model_validate_json(pkt_retx.model_dump_json())
    assert reconstructed.is_retransmission is True


def test_device_profile_address_ranges_default_and_round_trip():
    """Verify DeviceProfile address_ranges defaults to empty dict and round-trips valid ranges."""
    # Default
    prof = DeviceProfile(
        device_ip="192.168.10.100",
        unit_id=1,
        is_master=False,
    )
    assert prof.address_ranges == {}

    # Valid ranges round-trip
    prof_valid = DeviceProfile(
        device_ip="192.168.10.100",
        unit_id=1,
        is_master=False,
        address_ranges={
            "coils": [0, 15],
            "discrete_inputs": [0, 100],
            "input_registers": [1000, 2000],
            "holding_registers": [0, 9],
        },
    )
    reconstructed = DeviceProfile.model_validate_json(prof_valid.model_dump_json())
    assert reconstructed.address_ranges == {
        "coils": [0, 15],
        "discrete_inputs": [0, 100],
        "input_registers": [1000, 2000],
        "holding_registers": [0, 9],
    }


def test_device_profile_address_ranges_validation_errors():
    """Verify validation boundaries: unknown key, min > max, 65536, min < 0, non-2-element."""
    # 1. Unknown key rejected
    with pytest.raises(ValidationError, match="Unknown address range family 'invalid_family'"):
        DeviceProfile(
            device_ip="192.168.10.100",
            unit_id=1,
            is_master=False,
            address_ranges={"invalid_family": [0, 10]},
        )

    # 2. min > max rejected
    with pytest.raises(ValidationError, match="must satisfy 0 <= min <= max <= 65535"):
        DeviceProfile(
            device_ip="192.168.10.100",
            unit_id=1,
            is_master=False,
            address_ranges={"coils": [10, 5]},
        )

    # 3. 65536 rejected (out of 16-bit range)
    with pytest.raises(ValidationError, match="must satisfy 0 <= min <= max <= 65535"):
        DeviceProfile(
            device_ip="192.168.10.100",
            unit_id=1,
            is_master=False,
            address_ranges={"holding_registers": [0, 65536]},
        )

    # 4. Negative min rejected
    with pytest.raises(ValidationError, match="must satisfy 0 <= min <= max <= 65535"):
        DeviceProfile(
            device_ip="192.168.10.100",
            unit_id=1,
            is_master=False,
            address_ranges={"input_registers": [-1, 100]},
        )

    # 5. Invalid length (not 2 elements)
    with pytest.raises(ValidationError, match="must be \\[min, max\\]"):
        DeviceProfile(
            device_ip="192.168.10.100",
            unit_id=1,
            is_master=False,
            address_ranges={"coils": [0]},
        )


def test_modbus_memory_family_mapping():
    """Verify get_function_code_family maps all documented function codes accurately."""
    from backend.schemas.contracts import get_function_code_family

    # Coils (FC 1, 5, 15)
    assert get_function_code_family(1) == "coils"
    assert get_function_code_family(5) == "coils"
    assert get_function_code_family(15) == "coils"

    # Discrete inputs (FC 2)
    assert get_function_code_family(2) == "discrete_inputs"

    # Input registers (FC 4)
    assert get_function_code_family(4) == "input_registers"

    # Holding registers (FC 3, 6, 16)
    assert get_function_code_family(3) == "holding_registers"
    assert get_function_code_family(6) == "holding_registers"
    assert get_function_code_family(16) == "holding_registers"

    # Unmapped / unconfirmed request layouts have no family (None)
    for unmapped_fc in [7, 8, 11, 12, 17, 20, 21, 43, 90, 126, 128, 131, 255]:
        assert get_function_code_family(unmapped_fc) is None


def test_modbus_packet_mbap_length_and_length_inconsistent_contract():
    """Verify mbap_length and length_inconsistent defaults, round-trip, and bounds."""
    # Defaults
    pkt = ModbusPacket(
        timestamp=1794042800.0,
        src_ip="192.168.10.15",
        dst_ip="192.168.10.100",
        src_port=50201,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
    )
    assert pkt.mbap_length is None
    assert pkt.length_inconsistent is False

    # Round trip with values set
    pkt2 = ModbusPacket(
        timestamp=1794042800.0,
        src_ip="192.168.10.15",
        dst_ip="192.168.10.100",
        src_port=50201,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        mbap_length=33,
        length_inconsistent=True,
    )
    raw = pkt2.model_dump_json()
    reconstructed = ModbusPacket.model_validate_json(raw)
    assert reconstructed.mbap_length == 33
    assert reconstructed.length_inconsistent is True

    # Validation: mbap_length out of bounds (< 0 or > 65535)
    with pytest.raises(ValidationError):
        ModbusPacket(
            timestamp=1794042800.0,
            src_ip="192.168.10.15",
            dst_ip="192.168.10.100",
            src_port=50201,
            dst_port=502,
            transaction_id=1,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            mbap_length=-1,
        )

    with pytest.raises(ValidationError):
        ModbusPacket(
            timestamp=1794042800.0,
            src_ip="192.168.10.15",
            dst_ip="192.168.10.100",
            src_port=50201,
            dst_port=502,
            transaction_id=1,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            mbap_length=65536,
        )


def test_alert_attack_type_length_manipulation():
    """Verify Alert accepts length_manipulation AttackType and serializes cleanly."""
    alert = Alert(
        id="alt-test-length-manip",
        timestamp=1794042800.0,
        severity="high",
        confidence=0.95,
        risk_score=80.0,
        engines_triggered=["rule"],
        src_ip="185.175.0.3",
        dst_ip="185.175.0.8",
        unit_id=1,
        function_code=3,
        attack_type="length_manipulation",
        explanation="Declared MBAP length exceeds PDU payload bounds.",
        evidence=["MBAP length 33 vs expected 6 bytes for FC 3 request"],
    )
    raw = alert.model_dump_json()
    reconstructed = Alert.model_validate_json(raw)
    assert reconstructed.attack_type == "length_manipulation"


def test_modbus_packet_step2_fields_contract():
    """Verify Step 2.1 fields: decoded_values, adus_per_segment, byte_count_inconsistent."""
    # 1. Defaults
    pkt_default = ModbusPacket(
        timestamp=1794042800.0,
        src_ip="192.168.10.15",
        dst_ip="192.168.10.100",
        src_port=50201,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
    )
    assert pkt_default.decoded_values is None
    assert pkt_default.adus_per_segment == 1
    assert pkt_default.byte_count_inconsistent is False

    # 2. Populated with register values and stacked ADUs
    pkt_custom = ModbusPacket(
        timestamp=1794042800.0,
        src_ip="192.168.10.100",
        dst_ip="192.168.10.15",
        src_port=502,
        dst_port=50201,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=7,
        decoded_values=[1200, 3450, 0],
        adus_per_segment=3,
        byte_count_inconsistent=False,
    )
    raw = pkt_custom.model_dump_json()
    reconstructed = ModbusPacket.model_validate_json(raw)
    assert reconstructed.decoded_values == [1200, 3450, 0]
    assert reconstructed.adus_per_segment == 3
    assert reconstructed.byte_count_inconsistent is False

    # 3. Boundary validation: adus_per_segment must be ge=1
    with pytest.raises(ValidationError):
        ModbusPacket(
            timestamp=1794042800.0,
            src_ip="192.168.10.15",
            dst_ip="192.168.10.100",
            src_port=50201,
            dst_port=502,
            transaction_id=1,
            unit_id=1,
            function_code=3,
            is_request=True,
            is_exception=False,
            payload_len=6,
            adus_per_segment=0,
        )


def test_extract_pdu_values_and_byte_count_all_fcs():
    """Verify extract_pdu_values_and_byte_count across Modbus function codes."""
    from backend.parser.modbus_parser import extract_pdu_values_and_byte_count

    # FC 01 Response: 1 byte count, 1 data byte (0x05 -> bit 0=True, bit 1=False, bit 2=True)
    pdu_fc1 = bytes([1, 1, 0x05])
    vals, bc_inc = extract_pdu_values_and_byte_count(1, False, pdu_fc1)
    assert bc_inc is False
    assert vals is not None
    assert vals[0] is True
    assert vals[1] is False
    assert vals[2] is True

    # FC 03 Response: byte_count = 4 (2 registers: 0x0064=100, 0x01F4=500)
    pdu_fc3 = bytes([3, 4, 0x00, 0x64, 0x01, 0xF4])
    vals, bc_inc = extract_pdu_values_and_byte_count(3, False, pdu_fc3)
    assert bc_inc is False
    assert vals == [100, 500]

    # FC 03 Response with inconsistent byte count (byte_count=4 but only 3 payload bytes)
    pdu_fc3_bad = bytes([3, 4, 0x00, 0x64, 0x01])
    vals, bc_inc = extract_pdu_values_and_byte_count(3, False, pdu_fc3_bad)
    assert bc_inc is True
    assert vals is None

    # FC 03 Response with odd byte count (illegal for 16-bit registers)
    pdu_fc3_odd = bytes([3, 3, 0x00, 0x64, 0x01])
    vals, bc_inc = extract_pdu_values_and_byte_count(3, False, pdu_fc3_odd)
    assert bc_inc is True

    # FC 05 Request: Output Address=0x000A, Output Value=0xFF00 (ON)
    pdu_fc5_on = bytes([5, 0x00, 0x0A, 0xFF, 0x00])
    vals, bc_inc = extract_pdu_values_and_byte_count(5, True, pdu_fc5_on)
    assert bc_inc is False
    assert vals == [True]

    # FC 05 Request: Output Value=0x0000 (OFF)
    pdu_fc5_off = bytes([5, 0x00, 0x0A, 0x00, 0x00])
    vals, bc_inc = extract_pdu_values_and_byte_count(5, True, pdu_fc5_off)
    assert bc_inc is False
    assert vals == [False]

    # FC 06 Request: Register Address=0x0005, Register Value=0x1234
    pdu_fc6 = bytes([6, 0x00, 0x05, 0x12, 0x34])
    vals, bc_inc = extract_pdu_values_and_byte_count(6, True, pdu_fc6)
    assert bc_inc is False
    assert vals == [0x1234]

    # FC 16 Request: Start=0x0001, Qty=2, ByteCount=4, Vals=[10, 20]
    pdu_fc16 = bytes([16, 0x00, 0x01, 0x00, 0x02, 4, 0x00, 0x0A, 0x00, 0x14])
    vals, bc_inc = extract_pdu_values_and_byte_count(16, True, pdu_fc16)
    assert bc_inc is False
    assert vals == [10, 20]

    # Exception Response: FC=131 (0x83), ExceptionCode=0x02
    pdu_exc = bytes([131, 0x02])
    vals, bc_inc = extract_pdu_values_and_byte_count(131, False, pdu_exc)
    assert bc_inc is False
    assert vals == [2]


