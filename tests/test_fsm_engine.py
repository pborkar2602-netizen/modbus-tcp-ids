"""
Unit Tests for Modbus Finite State Machine (FSM) Detection Engine
Validates:
1. Nominal request-response completion flow
2. Exception response handling (FC + 128)
3. Pipelined requests with static TID (TID=0)
4. Orphan response detection (unpaired response)
5. FC mismatch detection (request FC != response FC)
6. Duplicate TID detection (overlapping requests on same flow)
7. Response timeout alert emission
8. Bigram sequence learning & violation detection
9. Min observations gating for bigram validation
10. Capacity boundary and oldest-first eviction
11. Alert cooldown enforcement
12. Calibration from clean stream
13. Retransmission packets ignored by state tracker
14. Replay-candidate anomaly detected (byte-identical request repeated after completion)
15. Replay vs TCP retransmission (retransmission does not fire replay)
16. Replay cooldown enforcement
17. Engine skips length-inconsistent packets
18. Alert JSON contract round-trip validation
"""

import pytest
from backend.schemas.contracts import ModbusPacket, Alert
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine, PendingRequest


def make_pkt(
    ts: float,
    is_req: bool,
    tid: int = 1,
    uid: int = 1,
    fc: int = 3,
    src_ip: str = "192.168.1.10",
    dst_ip: str = "192.168.1.20",
    src_port: int = 50000,
    dst_port: int = 502,
    is_exc: bool = False,
    is_retx: bool = False,
    is_li: bool = False,
    addr: int = 0,
    qty: int = 1,
    payload_len: int = 4,
    mbap_len: int = 6,
) -> ModbusPacket:
    # If response and default ports/ips used, automatically invert client/server
    if not is_req and src_port == 50000 and dst_port == 502:
        src_port, dst_port = 502, 50000
    if not is_req and src_ip == "192.168.1.10" and dst_ip == "192.168.1.20":
        src_ip, dst_ip = "192.168.1.20", "192.168.1.10"

    return ModbusPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        transaction_id=tid,
        unit_id=uid,
        function_code=fc,
        is_request=is_req,
        is_exception=is_exc,
        payload_len=payload_len,
        start_address=addr,
        quantity=qty,
        is_retransmission=is_retx,
        length_inconsistent=is_li,
        mbap_length=mbap_len,
    )


def test_nominal_request_response():
    engine = ModbusFSMEngine()
    req = make_pkt(ts=100.0, is_req=True, tid=1, fc=3)
    resp = make_pkt(ts=100.01, is_req=False, tid=1, fc=3)

    alerts_req = engine.evaluate_packet(req)
    assert len(alerts_req) == 0
    assert len(engine.pending) == 1

    alerts_resp = engine.evaluate_packet(resp)
    assert len(alerts_resp) == 0
    assert len(engine.pending) == 0
    assert engine.stats["completed_transactions"] == 1


def test_exception_response_handling():
    engine = ModbusFSMEngine()
    req = make_pkt(ts=100.0, is_req=True, tid=2, fc=3)
    # Exception response: FC = 3 + 128 = 131
    resp = make_pkt(ts=100.01, is_req=False, tid=2, fc=131, is_exc=True)

    engine.evaluate_packet(req)
    alerts = engine.evaluate_packet(resp)
    assert len(alerts) == 0
    assert len(engine.pending) == 0
    assert engine.stats["completed_transactions"] == 1


def test_pipelined_requests_with_static_tid():
    engine = ModbusFSMEngine()
    # In Frazão clean captures, TID is constantly 0 on pipelined requests
    req1 = make_pkt(ts=100.0, is_req=True, tid=0, fc=3)
    req2 = make_pkt(ts=100.001, is_req=True, tid=0, fc=3)

    engine.evaluate_packet(req1)
    engine.evaluate_packet(req2)
    # Both pending in FIFO queue for same connection & TID=0
    assert engine._total_pending == 2

    # Two responses arrive in FIFO order
    resp1 = make_pkt(ts=100.02, is_req=False, tid=0, fc=3)
    resp2 = make_pkt(ts=100.03, is_req=False, tid=0, fc=3)

    alerts1 = engine.evaluate_packet(resp1)
    alerts2 = engine.evaluate_packet(resp2)
    assert len(alerts1) == 0
    assert len(alerts2) == 0
    assert engine._total_pending == 0
    assert engine.stats["completed_transactions"] == 2


def test_orphan_response_detection():
    engine = ModbusFSMEngine()
    # Response without any prior request
    resp = make_pkt(ts=100.0, is_req=False, tid=99, fc=3, src_ip="192.168.1.20", dst_ip="192.168.1.10", src_port=502, dst_port=50000)
    alerts = engine.evaluate_packet(resp)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "unclassified_anomaly"
    assert "anomaly=orphan_response" in alerts[0].evidence
    assert "Orphan Modbus response" in alerts[0].explanation
    assert engine.stats["orphan_responses"] == 1


def test_fc_mismatch_detection():
    engine = ModbusFSMEngine()
    req = make_pkt(ts=100.0, is_req=True, tid=5, fc=3)
    engine.evaluate_packet(req)

    # Response comes back with FC 4 instead of FC 3
    resp = make_pkt(ts=100.01, is_req=False, tid=5, fc=4, src_ip="192.168.1.20", dst_ip="192.168.1.10", src_port=502, dst_port=50000)
    alerts = engine.evaluate_packet(resp)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "unclassified_anomaly"
    assert "anomaly=fc_mismatch" in alerts[0].evidence
    assert "Response FC 4 does not match request FC 3" in alerts[0].explanation
    assert engine.stats["fc_mismatches"] == 1


def test_duplicate_tid_detection():
    engine = ModbusFSMEngine()
    req1 = make_pkt(ts=100.0, is_req=True, tid=10, fc=3)
    alerts1 = engine.evaluate_packet(req1)
    assert len(alerts1) == 0

    # Same TID re-issued 0.1s later while prior request is still pending
    req2 = make_pkt(ts=100.1, is_req=True, tid=10, fc=3)
    alerts2 = engine.evaluate_packet(req2)
    assert len(alerts2) == 1
    assert alerts2[0].attack_type == "unclassified_anomaly"
    assert "anomaly=duplicate_tid" in alerts2[0].evidence
    assert "Duplicate Transaction ID 10" in alerts2[0].explanation
    assert engine.stats["duplicate_tids"] == 1


def test_response_timeout_alert_emission():
    cfg = FSMConfig(response_timeout_s=2.0)
    engine = ModbusFSMEngine(config=cfg)
    req = make_pkt(ts=100.0, is_req=True, tid=15, fc=3)
    engine.evaluate_packet(req)

    # Sweep at t=101.0s (delta = 1.0s <= 2.0s) -> no timeout
    alerts = engine.sweep_timeouts(101.0)
    assert len(alerts) == 0
    assert len(engine.pending) == 1

    # Sweep at t=102.5s (delta = 2.5s > 2.0s) -> timeout fired
    alerts = engine.sweep_timeouts(102.5)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "unclassified_anomaly"
    assert "anomaly=response_timeout" in alerts[0].evidence
    assert "Modbus request timed out" in alerts[0].explanation
    assert len(engine.pending) == 0
    assert engine.stats["timeouts"] == 1


def test_bigram_sequence_normal():
    cfg = FSMConfig(min_bigram_observations=3)
    allowed = {("192.168.1.10", "192.168.1.20"): {(1, 2), (2, 3), (3, 1)}}
    engine = ModbusFSMEngine(config=cfg, allowed_transitions=allowed)

    # Sequence: 1 -> 2 -> 3 -> 1 -> 2 -> 3 (all valid)
    for i, fc in enumerate([1, 2, 3, 1, 2, 3]):
        pkt = make_pkt(ts=100.0 + i, is_req=True, tid=i+1, fc=fc)
        alerts = engine.evaluate_packet(pkt)
        assert len(alerts) == 0
    assert engine.stats["illegal_transitions"] == 0


def test_bigram_sequence_violation():
    cfg = FSMConfig(min_bigram_observations=3)
    allowed = {("192.168.1.10", "192.168.1.20"): {(1, 2), (2, 3), (3, 1)}}
    engine = ModbusFSMEngine(config=cfg, allowed_transitions=allowed)

    # Feed 4 valid transitions to pass min_bigram_observations
    for i, fc in enumerate([1, 2, 3, 1, 2]):
        pkt = make_pkt(ts=100.0 + i, is_req=True, tid=i+1, fc=fc)
        engine.evaluate_packet(pkt)
        resp = make_pkt(ts=100.01 + i, is_req=False, tid=i+1, fc=fc)
        engine.evaluate_packet(resp)

    # Now current is 2, expected next is 3. Send 16 (Write Multiple Registers)!
    bad_pkt = make_pkt(ts=106.0, is_req=True, tid=7, fc=16)
    alerts = engine.evaluate_packet(bad_pkt)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "unclassified_anomaly"
    assert "anomaly=illegal_transition" in alerts[0].evidence
    assert "Illegal Function Code transition sequence observed: FC 2 -> FC 16" in alerts[0].explanation
    assert engine.stats["illegal_transitions"] == 1


def test_bigram_gating_before_min_observations():
    cfg = FSMConfig(min_bigram_observations=100)
    allowed = {("192.168.1.10", "192.168.1.20"): {(1, 2)}}
    engine = ModbusFSMEngine(config=cfg, allowed_transitions=allowed)

    # Send an unseen transition early (observations < 100) -> must be gated/suppressed
    pkt1 = make_pkt(ts=100.0, is_req=True, tid=1, fc=1)
    pkt2 = make_pkt(ts=101.0, is_req=True, tid=2, fc=5)
    alerts1 = engine.evaluate_packet(pkt1)
    alerts2 = engine.evaluate_packet(pkt2)
    assert len(alerts1) == 0
    assert len(alerts2) == 0
    assert engine.stats["illegal_transitions"] == 0


def test_capacity_boundary_eviction():
    cfg = FSMConfig(max_pending_transactions=5)
    engine = ModbusFSMEngine(config=cfg)

    # Add 5 requests
    for i in range(5):
        pkt = make_pkt(ts=100.0 + i, is_req=True, tid=i+1, fc=3)
        engine.evaluate_packet(pkt)
    assert engine._total_pending == 5
    assert engine.stats["evictions"] == 0

    # 6th request triggers oldest-first eviction
    pkt6 = make_pkt(ts=105.0, is_req=True, tid=6, fc=3)
    engine.evaluate_packet(pkt6)
    assert engine._total_pending == 5
    assert engine.stats["evictions"] == 1


def test_cooldown_enforcement():
    cfg = FSMConfig(alert_cooldown_s=5.0)
    engine = ModbusFSMEngine(config=cfg)

    # First orphan response at t=100.0
    resp1 = make_pkt(ts=100.0, is_req=False, tid=88, fc=3, src_ip="192.168.1.20", dst_ip="192.168.1.10")
    alerts1 = engine.evaluate_packet(resp1)
    assert len(alerts1) == 1

    # Second orphan response at t=101.0 (< 5s cooldown)
    resp2 = make_pkt(ts=101.0, is_req=False, tid=89, fc=3, src_ip="192.168.1.20", dst_ip="192.168.1.10")
    alerts2 = engine.evaluate_packet(resp2)
    assert len(alerts2) == 0  # Cooldown active, suppressed

    # Third orphan response at t=106.0 (> 5s cooldown)
    resp3 = make_pkt(ts=106.0, is_req=False, tid=90, fc=3, src_ip="192.168.1.20", dst_ip="192.168.1.10")
    alerts3 = engine.evaluate_packet(resp3)
    assert len(alerts3) == 1  # Cooldown expired, alert emitted


def test_calibration_from_clean_stream():
    engine = ModbusFSMEngine()
    packets = [
        make_pkt(ts=10.0, is_req=True, tid=1, fc=1),
        make_pkt(ts=10.02, is_req=False, tid=1, fc=1, src_ip="192.168.1.20", dst_ip="192.168.1.10"),
        make_pkt(ts=10.1, is_req=True, tid=2, fc=2),
        make_pkt(ts=10.13, is_req=False, tid=2, fc=2, src_ip="192.168.1.20", dst_ip="192.168.1.10"),
        make_pkt(ts=10.2, is_req=True, tid=3, fc=3),
        make_pkt(ts=10.24, is_req=False, tid=3, fc=3, src_ip="192.168.1.20", dst_ip="192.168.1.10"),
    ]
    engine.calibrate_from_packets(packets, k_timeout=2.0)
    flow = ("192.168.1.10", "192.168.1.20")
    assert (1, 2) in engine.allowed_transitions[flow]
    assert (2, 3) in engine.allowed_transitions[flow]
    # Max latency = 0.04s, k=2.0 -> 0.08s, ceil gives 1.0s, arbitrary floor = 2.0s
    assert engine.calibrated_timeouts[flow] == 2.0


def test_retransmissions_ignored_by_fsm():
    engine = ModbusFSMEngine()
    # Normal request
    req = make_pkt(ts=100.0, is_req=True, tid=1, fc=3)
    engine.evaluate_packet(req)
    assert len(engine.pending) == 1

    # Retransmitted request: must be ignored by FSM state tracker
    retx_req = make_pkt(ts=100.05, is_req=True, tid=1, fc=3, is_retx=True)
    alerts = engine.evaluate_packet(retx_req)
    assert len(alerts) == 0
    assert engine.stats["duplicate_tids"] == 0  # Not counted as duplicate TID


def test_replay_candidate_detected():
    """H.1 Test 1: Byte-identical request repeated after prior completed transaction triggers replay alert."""
    engine = ModbusFSMEngine()
    # Request 1 completes
    req1 = make_pkt(ts=100.0, is_req=True, tid=42, fc=6, addr=10, qty=1, payload_len=4, mbap_len=6)
    engine.evaluate_packet(req1)
    resp1 = make_pkt(ts=100.02, is_req=False, tid=42, fc=6, addr=10, qty=1, payload_len=4, mbap_len=6)
    engine.evaluate_packet(resp1)
    assert engine.stats["completed_transactions"] == 1

    # Replay request: identical parameters after completion
    replay_pkt = make_pkt(ts=101.5, is_req=True, tid=42, fc=6, addr=10, qty=1, payload_len=4, mbap_len=6)
    alerts = engine.evaluate_packet(replay_pkt)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "replay_attack"
    assert "anomaly=replay_candidate" in alerts[0].evidence
    assert engine.stats["replay_candidates"] == 1


def test_replay_vs_tcp_retransmission():
    """H.1 Test 2: TCP retransmissions must NOT fire replay alert."""
    engine = ModbusFSMEngine()
    req1 = make_pkt(ts=100.0, is_req=True, tid=50, fc=6, addr=10, qty=1)
    engine.evaluate_packet(req1)
    resp1 = make_pkt(ts=100.02, is_req=False, tid=50, fc=6, addr=10, qty=1)
    engine.evaluate_packet(resp1)

    # TCP retransmission arrival
    retx_pkt = make_pkt(ts=100.05, is_req=True, tid=50, fc=6, addr=10, qty=1, is_retx=True)
    alerts = engine.evaluate_packet(retx_pkt)
    assert len(alerts) == 0
    assert engine.stats["replay_candidates"] == 0


def test_replay_cooldown():
    """H.1 Test 3: Replay alerts must respect alert_cooldown_s."""
    cfg = FSMConfig(alert_cooldown_s=5.0)
    engine = ModbusFSMEngine(config=cfg)

    # Complete initial transaction
    req = make_pkt(ts=100.0, is_req=True, tid=70, fc=6, addr=5, qty=1)
    engine.evaluate_packet(req)
    resp = make_pkt(ts=100.02, is_req=False, tid=70, fc=6, addr=5, qty=1)
    engine.evaluate_packet(resp)

    # First replay at t=101.0 -> alert
    rep1 = make_pkt(ts=101.0, is_req=True, tid=70, fc=6, addr=5, qty=1)
    alts1 = engine.evaluate_packet(rep1)
    assert len(alts1) == 1
    resp_rep1 = make_pkt(ts=101.02, is_req=False, tid=70, fc=6, addr=5, qty=1)
    engine.evaluate_packet(resp_rep1)

    # Second replay at t=102.0 (< 5s cooldown) -> suppressed
    rep2 = make_pkt(ts=102.0, is_req=True, tid=70, fc=6, addr=5, qty=1)
    alts2 = engine.evaluate_packet(rep2)
    assert len(alts2) == 0
    resp_rep2 = make_pkt(ts=102.02, is_req=False, tid=70, fc=6, addr=5, qty=1)
    engine.evaluate_packet(resp_rep2)

    # Third replay at t=106.5 (> 5s cooldown) -> alert
    rep3 = make_pkt(ts=106.5, is_req=True, tid=70, fc=6, addr=5, qty=1)
    alts3 = engine.evaluate_packet(rep3)
    assert len(alts3) == 1


def test_engine_skips_length_inconsistent():
    """H.1 Test 4: Engine skips length-inconsistent frames completely."""
    engine = ModbusFSMEngine()
    li_pkt = make_pkt(ts=100.0, is_req=True, tid=99, fc=3, is_li=True)
    alerts = engine.evaluate_packet(li_pkt)
    assert len(alerts) == 0
    assert len(engine.pending) == 0
    assert engine._total_pending == 0


def test_alert_json_contract_validation():
    """H.1 Test 5: Emitted alerts validate against the Alert contract via JSON round-trip."""
    engine = ModbusFSMEngine()
    req = make_pkt(ts=100.0, is_req=True, tid=123, fc=6, addr=2, qty=1)
    engine.evaluate_packet(req)
    resp = make_pkt(ts=100.01, is_req=False, tid=123, fc=6, addr=2, qty=1)
    engine.evaluate_packet(resp)

    # Trigger replay alert
    rep = make_pkt(ts=101.0, is_req=True, tid=123, fc=6, addr=2, qty=1)
    alerts = engine.evaluate_packet(rep)
    assert len(alerts) == 1

    # Round trip JSON validation
    alert = alerts[0]
    json_str = alert.model_dump_json()
    validated = Alert.model_validate_json(json_str)
    assert validated.id == alert.id
    assert validated.attack_type == "replay_attack"
    assert validated.timestamp == alert.timestamp


def test_stall_aware_60s_silent_gap_does_not_timeout():
    """Section C.3 Test 1: Pending request spanning a 60s capture silent gap must NOT time out."""
    cfg = FSMConfig(response_timeout_s=2.0, stall_gap_threshold_s=5.0, sweep_interval_active_s=1.0)
    engine = ModbusFSMEngine(config=cfg)

    engine.observe_wire_timestamp(100.0)
    req = make_pkt(ts=100.0, is_req=True, tid=10, fc=3)
    assert engine.evaluate_packet(req) == []
    assert engine._total_pending == 1

    # 60s capture-wide silent gap (no wire packet in [100.0, 160.0]) -> clock paused
    engine.observe_wire_timestamp(160.0)
    alerts_gap = engine.sweep_timeouts(160.0)
    assert len(alerts_gap) == 0
    assert engine.stats["timeouts"] == 0
    assert engine.stats["capture_stalls_skipped"] == 1
    assert engine._total_pending == 1

    # Response arriving right after stall ends completes cleanly
    engine.observe_wire_timestamp(160.05)
    resp = make_pkt(ts=160.05, is_req=False, tid=10, fc=3)
    alerts_resp = engine.evaluate_packet(resp)
    assert len(alerts_resp) == 0
    assert engine.stats["timeouts"] == 0
    assert engine.stats["completed_transactions"] == 1
    assert engine._total_pending == 0


def test_stall_aware_60s_active_traffic_does_timeout():
    """Section C.3 Test 2: Pending request spanning 60s of active wire traffic without response MUST time out."""
    cfg = FSMConfig(response_timeout_s=5.0, stall_gap_threshold_s=5.0, sweep_interval_active_s=1.0)
    engine = ModbusFSMEngine(config=cfg)

    engine.observe_wire_timestamp(100.0)
    req = make_pkt(ts=100.0, is_req=True, tid=11, fc=6, src_ip="192.168.1.10", dst_ip="192.168.1.20")
    assert engine.evaluate_packet(req) == []

    # 60s of continuous active traffic on another flow (1 wire packet/s, each <= 5s stall limit)
    emitted = []
    for sec in range(1, 61):
        t = 100.0 + sec
        engine.observe_wire_timestamp(t)
        other_req = make_pkt(ts=t, is_req=True, tid=200 + sec, fc=3, src_ip="192.168.1.11", dst_ip="192.168.1.21", src_port=50001)
        emitted.extend(engine.evaluate_packet(other_req))
        other_resp = make_pkt(ts=t + 0.01, is_req=False, tid=200 + sec, fc=3, src_ip="192.168.1.21", dst_ip="192.168.1.11", src_port=502, dst_port=50001)
        engine.observe_wire_timestamp(t + 0.01)
        emitted.extend(engine.evaluate_packet(other_resp))

    timeout_alerts = [a for a in emitted if "anomaly=response_timeout" in a.evidence]
    assert len(timeout_alerts) == 1
    assert engine.stats["timeouts"] == 1
    assert timeout_alerts[0].function_code == 6


def test_stall_aware_calibration_excludes_capture_stalls():
    """Section C.3 Test 3: Calibration subtracts capture stalls > 5s from training latencies."""
    cfg = FSMConfig(stall_gap_threshold_s=5.0)
    engine = ModbusFSMEngine(config=cfg)

    wire_ts = [10.0, 10.05, 20.0, 60.05, 60.10]
    packets = [
        make_pkt(ts=10.0, is_req=True, tid=1, fc=3),
        make_pkt(ts=10.05, is_req=False, tid=1, fc=3),
        # Request at 20.0 -> capture stall (20.0, 60.05) = 40.05s -> response at 60.10 (active dt = 0.05s)
        make_pkt(ts=20.0, is_req=True, tid=2, fc=3),
        make_pkt(ts=60.10, is_req=False, tid=2, fc=3),
    ]
    engine.calibrate_from_packets(packets, k_timeout=2.0, wire_timestamps=wire_ts)
    flow = ("192.168.1.10", "192.168.1.20")
    assert engine.calibrated_max_active_latency[flow] == pytest.approx(0.05, abs=1e-6)
    assert engine.calibrated_timeouts[flow] == 2.0


def test_periodic_sweep_fires_without_tid1_or_1000_pending():
    """Section C.3 Test 4: Periodic sweep fires for static TID=0 traffic when active clock advances."""
    cfg = FSMConfig(response_timeout_s=2.0, stall_gap_threshold_s=5.0, sweep_interval_active_s=1.0)
    engine = ModbusFSMEngine(config=cfg)

    # Request with TID=0 (would never trigger legacy tid==1 or %1000 sweep)
    req_w = make_pkt(ts=100.0, is_req=True, tid=0, fc=6, src_ip="192.168.1.10", dst_ip="192.168.1.20", src_port=51000)
    assert engine.evaluate_packet(req_w) == []

    # Ongoing TID=0 traffic on another connection keeps advancing active clock
    timeout_hits = []
    for k in range(1, 5):
        t = 100.0 + float(k)
        p = make_pkt(ts=t, is_req=True, tid=0, fc=3, src_ip="192.168.1.99", dst_ip="192.168.1.20", src_port=52000)
        timeout_hits.extend([a for a in engine.evaluate_packet(p) if "anomaly=response_timeout" in a.evidence])
        pr = make_pkt(ts=t + 0.01, is_req=False, tid=0, fc=3, src_ip="192.168.1.20", dst_ip="192.168.1.99", src_port=502, dst_port=52000)
        timeout_hits.extend([a for a in engine.evaluate_packet(pr) if "anomaly=response_timeout" in a.evidence])

    assert engine.stats["timeouts"] == 1
    assert len(timeout_hits) == 1
    assert timeout_hits[0].function_code == 6


def test_replay_static_pair_never_alerts():
    """Section D.3 Test 1: Static-TID pair (e.g. Frazao TID=0/1) never emits replay alerts."""
    engine = ModbusFSMEngine()
    calib = []
    for i in range(20):
        t = 10.0 + i * 0.5
        calib.append(make_pkt(ts=t, is_req=True, tid=0, fc=3, addr=0, qty=10))
        calib.append(make_pkt(ts=t + 0.01, is_req=False, tid=0, fc=3, addr=0, qty=10))
    engine.calibrate_from_packets(calib)
    flow = ("192.168.1.10", "192.168.1.20")
    assert engine.tid_modes[flow] == "static"

    for i in range(5):
        t = 100.0 + i * 10.0
        a1 = engine.evaluate_packet(make_pkt(ts=t, is_req=True, tid=0, fc=3, addr=0, qty=10))
        a2 = engine.evaluate_packet(make_pkt(ts=t + 0.01, is_req=False, tid=0, fc=3, addr=0, qty=10))
        assert [a for a in a1 + a2 if a.attack_type == "replay_attack"] == []
    assert engine.stats["replay_candidates"] == 0


def test_replay_incrementing_pair_repeated_tid_alerts():
    """Section D.3 Test 2: Incrementing pair alerts replay_attack on repeated TID and backward TID with matching payload."""
    cfg = FSMConfig(alert_cooldown_s=0.0)
    engine = ModbusFSMEngine(config=cfg)
    calib = []
    for i in range(1, 51):
        t = 10.0 + i * 0.1
        calib.append(make_pkt(ts=t, is_req=True, tid=i, fc=6, addr=10, qty=1))
        calib.append(make_pkt(ts=t + 0.01, is_req=False, tid=i, fc=6, addr=10, qty=1))
    engine.calibrate_from_packets(calib)
    flow = ("192.168.1.10", "192.168.1.20")
    assert engine.tid_modes[flow] == "incrementing"

    # Stream nominal transactions TID=51..60
    for tid in range(51, 61):
        t = 100.0 + tid * 0.1
        assert engine.evaluate_packet(make_pkt(ts=t, is_req=True, tid=tid, fc=6, addr=10, qty=1)) == []
        assert engine.evaluate_packet(make_pkt(ts=t + 0.01, is_req=False, tid=tid, fc=6, addr=10, qty=1)) == []

    # 1) Repeated seen TID=55 with matching payload -> replay_attack
    rep1 = make_pkt(ts=120.0, is_req=True, tid=55, fc=6, addr=10, qty=1)
    alts1 = engine.evaluate_packet(rep1)
    assert len(alts1) == 1
    assert alts1[0].attack_type == "replay_attack"
    assert "tid_mode=incrementing" in alts1[0].evidence

    # Complete that flow cleanly then send an unseen backward TID=45 with matching payload -> replay_attack
    engine.evaluate_packet(make_pkt(ts=120.01, is_req=False, tid=55, fc=6, addr=10, qty=1))
    rep2 = make_pkt(ts=125.0, is_req=True, tid=45, fc=6, addr=10, qty=1)
    alts2 = engine.evaluate_packet(rep2)
    assert len(alts2) == 1
    assert alts2[0].attack_type == "replay_attack"
    assert engine.stats["replay_candidates"] == 2


def test_replay_incrementing_retransmission_never_alerts():
    """Section D.3 Test 3: TCP retransmissions on incrementing pairs must NEVER emit replay alerts."""
    engine = ModbusFSMEngine()
    calib = []
    for i in range(1, 21):
        t = 10.0 + i * 0.1
        calib.append(make_pkt(ts=t, is_req=True, tid=i, fc=6, addr=10, qty=1))
        calib.append(make_pkt(ts=t + 0.01, is_req=False, tid=i, fc=6, addr=10, qty=1))
    engine.calibrate_from_packets(calib)

    assert engine.evaluate_packet(make_pkt(ts=50.0, is_req=True, tid=21, fc=6, addr=10, qty=1)) == []
    assert engine.evaluate_packet(make_pkt(ts=50.01, is_req=False, tid=21, fc=6, addr=10, qty=1)) == []

    retx = make_pkt(ts=50.05, is_req=True, tid=21, fc=6, addr=10, qty=1, is_retx=True)
    assert engine.evaluate_packet(retx) == []
    assert engine.stats["replay_candidates"] == 0


def test_replay_wraparound_65536_no_false_positive():
    """Section D.2/D.3 Test 4: Safe lookback < 65536 allows full mod-65536 wraparound without false positives."""
    cfg = FSMConfig(replay_window_size=64, alert_cooldown_s=0.0)
    engine = ModbusFSMEngine(config=cfg)
    calib = []
    for tid in [65530, 65531, 65532, 65533, 65534, 65535, 0, 1, 2, 3]:
        calib.append(make_pkt(ts=10.0 + len(calib) * 0.1, is_req=True, tid=tid, fc=3))
        calib.append(make_pkt(ts=10.05 + len(calib) * 0.1, is_req=False, tid=tid, fc=3))
    engine.calibrate_from_packets(calib)
    assert engine.tid_modes[("192.168.1.10", "192.168.1.20")] == "incrementing"

    # Stream > 64 transactions through wraparound 65500 -> 65535 -> 0..10 and past the window
    t = 100.0
    for step in range(80):
        tid = (65500 + step) % 65536
        assert engine.evaluate_packet(make_pkt(ts=t, is_req=True, tid=tid, fc=3)) == []
        assert engine.evaluate_packet(make_pkt(ts=t + 0.01, is_req=False, tid=tid, fc=3)) == []
        t += 0.1

    # Now TID=65500 was evicted (> 64 transactions ago), repeating after wrap produces 0 FPs on monotonic sweep
    for step in range(80, 150):
        tid = (65500 + step) % 65536
        assert engine.evaluate_packet(make_pkt(ts=t, is_req=True, tid=tid, fc=3)) == []
        assert engine.evaluate_packet(make_pkt(ts=t + 0.01, is_req=False, tid=tid, fc=3)) == []
        t += 0.1

    assert engine.stats["replay_candidates"] == 0


def test_replay_reconnect_reset_to_one_no_storm():
    """Section D: Client reconnect resetting TID to 1 must update cursor and never cause false-replay storm."""
    cfg = FSMConfig(replay_window_size=1024, alert_cooldown_s=0.0)
    engine = ModbusFSMEngine(config=cfg)
    calib = []
    for tid in range(1, 20):
        calib.append(make_pkt(ts=10.0 + tid * 0.1, is_req=True, tid=tid, fc=3))
        calib.append(make_pkt(ts=10.05 + tid * 0.1, is_req=False, tid=tid, fc=3))
    engine.calibrate_from_packets(calib)
    assert engine.tid_modes[("192.168.1.10", "192.168.1.20")] == "incrementing"

    # Stream requests up to TID 5000
    t = 100.0
    for tid in range(1, 50):
        assert engine.evaluate_packet(make_pkt(ts=t, is_req=True, tid=tid, fc=3)) == []
        assert engine.evaluate_packet(make_pkt(ts=t + 0.01, is_req=False, tid=tid, fc=3)) == []
        t += 0.1
    assert engine.last_tid_by_pair[("192.168.1.10", "192.168.1.20")] == 49

    # Reconnect occurs: client opens new connection and restarts at TID 1 with a new query (e.g. addr=20)
    # Packet at TID=1 must advance cursor and not fire replay candidate
    assert engine.evaluate_packet(make_pkt(ts=t, is_req=True, tid=1, fc=3, addr=20)) == []
    assert engine.evaluate_packet(make_pkt(ts=t + 0.01, is_req=False, tid=1, fc=3, addr=20)) == []
    assert engine.last_tid_by_pair[("192.168.1.10", "192.168.1.20")] == 1

    # Subsequent incrementing TIDs 2..20 must proceed cleanly without false-replay storms
    t += 0.1
    for tid in range(2, 21):
        assert engine.evaluate_packet(make_pkt(ts=t, is_req=True, tid=tid, fc=3, addr=20)) == []
        assert engine.evaluate_packet(make_pkt(ts=t + 0.01, is_req=False, tid=tid, fc=3, addr=20)) == []
        t += 0.1

    assert engine.stats["replay_candidates"] == 0



