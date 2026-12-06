"""
Unit & API Tests for OT-Safe Surgical Containment Gateway & MITRE-ICS Knowledge Base.
"""

from __future__ import annotations

from backend.api.server import MitigationCommand, enrich_alert_kb, isolate_host, state
from backend.knowledge_base import ModbusKnowledgeBase
from backend.mitigation import OTQuarantineGateway
from backend.schemas.contracts import Alert, ModbusPacket


def _make_pkt(
    src_ip: str,
    dst_ip: str,
    fc: int,
    is_request: bool = True,
    is_exception: bool = False,
    length_inconsistent: bool = False,
) -> ModbusPacket:
    return ModbusPacket(
        timestamp=100.0,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=50200 if is_request else 502,
        dst_port=502 if is_request else 50200,
        transaction_id=1,
        unit_id=1,
        function_code=fc,
        is_request=is_request,
        is_exception=is_exception,
        length_inconsistent=length_inconsistent,
        payload_len=6,
        start_address=0,
        quantity=1,
    )


def test_anti_self_dos_protected_asset_interlock():
    gw = OTQuarantineGateway()
    clean_resp = _make_pkt("185.175.0.5", "185.175.0.2", fc=4, is_request=False)
    protected = gw.calibrate_protected_assets([clean_resp])
    assert "185.175.0.5" in protected

    # Attempted full quarantine against spoofed substation IED source IP must fail safely
    d_full = gw.isolate("185.175.0.5", policy="FULL_HOST_QUARANTINE")
    assert d_full.applied is False
    assert d_full.blocked_by_safety_interlock is True
    assert d_full.reason == "blocked_by_protected_asset_safety_interlock"

    # Attempted selective block against protected IED IP must also fail safely
    d_sel = gw.isolate("185.175.0.5", policy="SELECTIVE_WRITE_BLOCK")
    assert d_sel.applied is False
    assert d_sel.blocked_by_safety_interlock is True
    assert gw.safety_interlock_refusals == 2

    # Clean traffic from protected IED continues uninterrupted
    allowed, reason = gw.inspect_packet(clean_resp)
    assert allowed is True and reason is None


def test_selective_write_block_vs_full_host_quarantine():
    gw = OTQuarantineGateway(initial_protected_assets={"185.175.0.4", "185.175.0.5"})

    # Compromised authorized HMI placed under SELECTIVE_WRITE_BLOCK
    d_hmi = gw.isolate("185.175.0.2", policy="SELECTIVE_WRITE_BLOCK")
    assert d_hmi.applied is True

    # Well-formed read polling (FC 01-04) continues uninterrupted
    for fc in (1, 2, 3, 4):
        allowed, reason = gw.inspect_packet(_make_pkt("185.175.0.2", "185.175.0.4", fc=fc))
        assert allowed is True and reason is None

    # State-mutating writes (FC 05, 06, 15, 16) and malformed frames are deterministically dropped
    for fc in (5, 6, 15, 16):
        allowed, reason = gw.inspect_packet(_make_pkt("185.175.0.2", "185.175.0.4", fc=fc))
        assert allowed is False and reason == "dropped_selective_write_block"

    allowed_mal, _ = gw.inspect_packet(_make_pkt("185.175.0.2", "185.175.0.4", fc=3, length_inconsistent=True))
    assert allowed_mal is False

    # External attacker receives FULL_HOST_QUARANTINE: even reads are dropped
    d_ext = gw.isolate("10.99.0.44", policy="FULL_HOST_QUARANTINE")
    assert d_ext.applied is True
    allowed_ext, reason_ext = gw.inspect_packet(_make_pkt("10.99.0.44", "185.175.0.4", fc=3))
    assert allowed_ext is False and reason_ext == "dropped_full_host_quarantine"


def test_mitre_ics_knowledge_base_complete_coverage():
    cic_classes = [
        "baseline_replay",
        "brute_force_write",
        "delay_response",
        "false_data_injection",
        "frame_stacking",
        "length_manipulation",
        "payload_injection",
        "query_flooding",
        "reconnaissance",
    ]
    for cls_name in cic_classes:
        kb = ModbusKnowledgeBase.map_cic_class(cls_name)
        assert kb.mitre_ics_id.startswith("T08")
        assert len(kb.remediation_steps) >= 2

    # Alert enrichment endpoint + server safety interlock
    state.reset()
    clean_req = _make_pkt("185.175.0.2", "185.175.0.5", fc=4, is_request=True)
    clean_resp = _make_pkt("185.175.0.5", "185.175.0.2", fc=4, is_request=False)
    state.calibrate_from_packets([clean_req, clean_resp] * 10)

    al = Alert(
        id="al-test-1",
        timestamp=100.0,
        severity="critical",
        confidence=0.98,
        risk_score=95.0,
        engines_triggered=["ml"],
        src_ip="185.175.0.5",
        dst_ip="185.175.0.2",
        unit_id=1,
        function_code=4,
        attack_type="false_data_injection",
        explanation="CUSUM breach",
        evidence=["CUSUM_NEG=17.2"],
    )
    state.alerts.appendleft(al)
    enriched = enrich_alert_kb("al-test-1")
    assert enriched["mitre_ics_id"] == "T0856"
    assert enriched["recommended_policy"] == "SELECTIVE_WRITE_BLOCK"

    # Server isolate_host must block quarantining protected IED 185.175.0.5
    resp = isolate_host(MitigationCommand(src_ip="185.175.0.5", policy="FULL_HOST_QUARANTINE"))
    assert resp.success is False
    assert resp.blocked_by_safety_interlock is True


def test_live_tcp_proxy_selective_write_block_avoids_hol_stall():
    import socket
    import struct
    import threading
    from backend.mitigation import ModbusTCPContainmentProxy, read_modbus_adu

    received_by_ied = []
    stop_ied = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.2)
    ied_port = srv.getsockname()[1]

    def _mock_ied():
        while not stop_ied.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                while not stop_ied.is_set():
                    adu = read_modbus_adu(conn)
                    if adu is None:
                        break
                    tid, _, _, uid, fc = struct.unpack(">HHHBB", adu[:8])
                    received_by_ied.append((tid, fc))
                    # Reply with 1 register (2 bytes) for FC 3/4
                    resp = struct.pack(">HHHBBBH", tid, 0, 5, uid, fc, 2, 11500)
                    conn.sendall(resp)

    ied_thread = threading.Thread(target=_mock_ied, daemon=True)
    ied_thread.start()

    gw = OTQuarantineGateway()
    gw.isolate("127.0.0.1", policy="SELECTIVE_WRITE_BLOCK")
    proxy = ModbusTCPContainmentProxy(gw, "127.0.0.1", ied_port)
    proxy.start()

    try:
        with socket.create_connection((proxy.listen_host, proxy.listen_port), timeout=2.0) as hmi:
            # 1. Read (FC 04) on persistent TCP socket succeeds
            req1 = struct.pack(">HHHBBHH", 101, 0, 6, 1, 4, 5, 1)
            hmi.sendall(req1)
            r1 = read_modbus_adu(hmi)
            assert r1 is not None and r1[7] == 4

            # 2. Rogue write (FC 06) on SAME socket gets L7 Exception (0x86, 0x01) without reaching IED
            req2 = struct.pack(">HHHBBHH", 102, 0, 6, 1, 6, 5, 9999)
            hmi.sendall(req2)
            r2 = read_modbus_adu(hmi)
            assert r2 is not None
            tid2, pid2, len2, uid2, fc2, exc2 = struct.unpack(">HHHBBB", r2)
            assert (tid2, pid2, len2, uid2, fc2, exc2) == (102, 0, 3, 1, 0x86, 0x01)

            # 3. Subsequent read (FC 03) on SAME TCP socket succeeds with zero HOL blocking
            req3 = struct.pack(">HHHBBHH", 103, 0, 6, 1, 3, 8, 1)
            hmi.sendall(req3)
            r3 = read_modbus_adu(hmi)
            assert r3 is not None and r3[7] == 3

        assert received_by_ied == [(101, 4), (103, 3)]
    finally:
        proxy.stop()
        stop_ied.set()
        srv.close()
        ied_thread.join(timeout=2.0)
