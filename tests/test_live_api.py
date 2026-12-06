"""
End-to-End Integration Tests for the Live Production FastAPI Backend (backend/api/server.py).

Verifies:
1. FastAPI route table registers all REST and WebSocket endpoints (/api/health, /api/alerts,
   /api/profiles, /api/invariants, /api/stats, /api/mitigation/*, /api/ingest/packet, /api/replay/pcap, /ws/stream).
2. /api/health reports online, LIVE_HYBRID_PIPELINE, is_mock=False.
3. /api/ingest/packet runs the real HybridDetectionPipeline and emits genuine alerts.
4. /api/alerts & /api/alerts/{id} return real correlated detections with evidence.
5. /api/mitigation/isolate & /api/mitigation/release enforce inline packet dropping.
6. /api/invariants, /api/profiles, and /api/stats expose physical invariants, CUSUM channels, and parser evasion counters.
7. /api/replay/pcap replays a real PCAP file with calibration and updates live stats.
"""

import os
import struct
import tempfile

from backend.api.server import (
    MitigationCommand,
    ReplayRequest,
    app,
    get_alert_by_id,
    get_alerts,
    get_health,
    get_invariants,
    get_mitigation_status,
    get_profiles,
    get_stats,
    ingest_live_packet,
    isolate_host,
    release_host,
    replay_pcap,
    state,
)
from backend.schemas.contracts import ModbusPacket


def _build_mini_pcap() -> str:
    gh = struct.pack("<4sHHiIII", b"\xd4\xc3\xb2\xa1", 2, 4, 0, 0, 65535, 1)
    records = bytearray(gh)
    src_ip_b = bytes([172, 27, 224, 70])
    dst_ip_b = bytes([172, 27, 224, 250])

    # 12 clean FC 03 requests + responses so calibration learns profile & invariants
    seq_c = 1000
    seq_s = 5000
    for i in range(12):
        ts = 100.0 + i * 1.0
        req_adu = struct.pack("!HHHBBHH", i + 1, 0, 6, 1, 3, 0, 2)
        eth = bytes(6) + bytes(6) + b"\x08\x00"
        ip_c = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(req_adu), 1, 0, 64, 6, 0, src_ip_b, dst_ip_b)
        tcp_c = struct.pack("!HHIIBBHHH", 50200, 502, seq_c, 0, 0x50, 0x18, 65535, 0, 0)
        seq_c += len(req_adu)
        frame_c = eth + ip_c + tcp_c + req_adu
        records.extend(struct.pack("<IIII", int(ts), 0, len(frame_c), len(frame_c)))
        records.extend(frame_c)

        resp_adu = struct.pack("!HHHBBBHH", i + 1, 0, 7, 1, 3, 4, 100, 200)
        ip_s = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(resp_adu), 1, 0, 64, 6, 0, dst_ip_b, src_ip_b)
        tcp_s = struct.pack("!HHIIBBHHH", 502, 50200, seq_s, 0, 0x50, 0x18, 65535, 0, 0)
        seq_s += len(resp_adu)
        frame_s = eth + ip_s + tcp_s + resp_adu
        records.extend(struct.pack("<IIII", int(ts), 20000, len(frame_s), len(frame_s)))
        records.extend(frame_s)

    fd, path = tempfile.mkstemp(suffix=".pcap")
    os.write(fd, bytes(records))
    os.close(fd)
    return path


def test_live_api_routes_health_and_stats():
    state.reset()
    route_paths = {getattr(r, "path", "") for r in app.routes}
    expected = {
        "/api/health",
        "/api/alerts",
        "/api/alerts/{alert_id}",
        "/api/profiles",
        "/api/invariants",
        "/api/stats",
        "/api/mitigation/isolate",
        "/api/mitigation/release",
        "/api/mitigation/status",
        "/api/ingest/packet",
        "/api/replay/pcap",
        "/ws/stream",
    }
    assert expected.issubset(route_paths)

    data = get_health()
    assert data["status"] == "online"
    assert data["is_mock"] is False
    assert data["mode"] == "LIVE_HYBRID_PIPELINE"

    st = get_stats()
    assert st["is_mock"] is False
    assert "parser_evasion_telemetry" in st
    assert "conflicting_overlap_segments" in st["parser_evasion_telemetry"]


def test_live_api_packet_ingest_alert_and_inline_mitigation():
    state.reset()

    clean_pkt = ModbusPacket(
        timestamp=1000.0,
        src_ip="172.27.224.70",
        dst_ip="172.27.224.250",
        src_port=50100,
        dst_port=502,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=0,
        quantity=10,
    )
    state.calibrate_from_packets([clean_pkt] * 15)

    mal_pkt = ModbusPacket(
        timestamp=1005.0,
        src_ip="10.99.99.99",
        dst_ip="172.27.224.250",
        src_port=55555,
        dst_port=502,
        transaction_id=99,
        unit_id=1,
        function_code=16,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=500,
        quantity=10,
        length_inconsistent=True,
        mbap_length=250,
    )
    emitted = ingest_live_packet(mal_pkt)
    assert len(emitted) >= 1
    first_alert_id = emitted[0].id

    alerts_list = get_alerts(status=None, severity=None, limit=200)
    assert len(alerts_list) >= 1
    single = get_alert_by_id(first_alert_id)
    assert single.id == first_alert_id
    assert single.src_ip == "10.99.99.99"

    iso_resp = isolate_host(
        MitigationCommand(src_ip="10.99.99.99", alert_id=first_alert_id, reason="Automated test quarantine")
    )
    assert iso_resp.success is True
    assert iso_resp.is_mock is False

    updated_al = get_alert_by_id(first_alert_id)
    assert updated_al.status == "isolated"

    # Subsequent packet from quarantined IP is dropped by inline gateway
    dropped = ingest_live_packet(mal_pkt)
    assert dropped == []
    mit_status = get_mitigation_status()
    assert mit_status["dropped_isolated_packets"] == 1

    rel_resp = release_host(MitigationCommand(src_ip="10.99.99.99"))
    assert rel_resp.success is True
    assert len(get_mitigation_status()["isolated_hosts"]) == 0


def test_live_api_pcap_replay_and_invariants():
    state.reset()
    pcap_path = _build_mini_pcap()
    try:
        body = replay_pcap(ReplayRequest(pcap_path=pcap_path, calibrate_pcap_path=pcap_path, max_packets=100))
        assert body["is_mock"] is False
        assert body["packets_ingested"] == 24

        inv = get_invariants()
        assert inv["is_mock"] is False
        assert inv["profile_count"] >= 1
        assert len(inv["cusum_channels"]) >= 1

        profs = get_profiles()
        assert len(profs) >= 1
    finally:
        os.unlink(pcap_path)
