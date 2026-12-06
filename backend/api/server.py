"""
Live Production FastAPI & WebSocket Backend for Modbus TCP IDS.

Connects the React operator console and REST/WebSocket clients directly to the
real HybridDetectionPipeline (ModbusRuleEngine + ModbusFSMEngine +
TransportTelemetryDetector + CrossRegisterInvariantMonitor + CUSUMResidualMonitor +
IncidentCorrelator) and an inline simulated mitigation gateway.

All responses carry `is_mock=False` and reflect genuine deterministic execution.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.detectors.cross_register_monitor import CrossRegisterMonitorConfig
from backend.detectors.fsm_engine import FSMConfig
from backend.fusion.pipeline import HybridDetectionPipeline
from backend.knowledge_base import ModbusKnowledgeBase
from backend.mitigation import OTQuarantineGateway, QuarantinePolicy
from backend.ml.invariant_miner import AutomatedInvariantMiner
from backend.parser.assembler import stream_pcap_with_bytes
from backend.parser.modbus_parser import ParserStats
from backend.profiler.profiler import build_device_profiles
from backend.schemas.contracts import (
    Alert,
    DeviceProfile,
    ModbusPacket,
    StreamMessage,
)


class MitigationCommand(BaseModel):
    src_ip: str = Field(..., description="Source IP to quarantine or release")
    policy: QuarantinePolicy = Field(
        default="FULL_HOST_QUARANTINE",
        description="Surgical containment policy: FULL_HOST_QUARANTINE or SELECTIVE_WRITE_BLOCK",
    )
    alert_id: Optional[str] = Field(default=None)
    reason: Optional[str] = Field(default=None)


class MitigationResponse(BaseModel):
    success: bool
    isolated_ip: Optional[str] = None
    released_ip: Optional[str] = None
    policy: Optional[QuarantinePolicy] = None
    blocked_by_safety_interlock: bool = False
    reason: Optional[str] = None
    mechanism: Optional[str] = None
    timestamp: Optional[float] = None
    is_mock: bool = False


class ReplayRequest(BaseModel):
    pcap_path: str = Field(..., description="Path to PCAP file to replay through the live pipeline")
    calibrate_pcap_path: Optional[str] = Field(
        default=None,
        description="Optional clean baseline PCAP path to calibrate rules, FSM, invariants, and CUSUM before replay",
    )
    max_packets: int = Field(default=5000, ge=1, le=500000)


class LiveIDSEngineState:
    """Holds live stateful pipeline, inline mitigation table, and ring buffers."""

    def __init__(self) -> None:
        self.start_time: float = time.time()
        self.pipeline: HybridDetectionPipeline = HybridDetectionPipeline(
            fsm_config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True),
            invariant_config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0, enable_cusum=True),
        )
        self.parser_stats: ParserStats = ParserStats()
        self.alerts: Deque[Alert] = deque(maxlen=500)
        self.packets: Deque[ModbusPacket] = deque(maxlen=500)
        self.quarantine_gateway: OTQuarantineGateway = OTQuarantineGateway()
        self.knowledge_base: ModbusKnowledgeBase = ModbusKnowledgeBase()
        self.isolated_ips: Dict[str, Dict[str, Any]] = {}
        self.dropped_isolated_packets: int = 0
        self.ws_clients: Set[WebSocket] = set()

    def reset(self) -> None:
        self.pipeline.reset()
        self.parser_stats = ParserStats()
        self.alerts.clear()
        self.packets.clear()
        self.quarantine_gateway.reset(clear_protected=True)
        self.isolated_ips.clear()
        self.dropped_isolated_packets = 0

    def calibrate_from_packets(self, clean_packets: List[ModbusPacket]) -> Dict[str, Any]:
        self.pipeline.calibrate_from_packets(clean_packets)
        protected = self.quarantine_gateway.calibrate_protected_assets(clean_packets)
        # Also calibrate per-channel CUSUM on continuous registers observed in clean baseline
        reg_values: Dict[tuple[str, int, int], List[float]] = {}
        for p in clean_packets:
            if not p.is_request and p.decoded_values and p.function_code in (3, 4):
                dev_ip = p.src_ip or ""
                base_addr = p.start_address or 0
                for idx, val in enumerate(p.decoded_values):
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        key = (dev_ip, int(p.function_code), int(base_addr + idx))
                        reg_values.setdefault(key, []).append(float(val))

        cusum_mon = self.pipeline.invariant_monitor.cusum_monitor
        for (dev_ip, fc, reg), vals in reg_values.items():
            if len(vals) >= 10:
                cusum_mon.calibrate_channel_from_values(
                    dev_ip=dev_ip,
                    fc=fc,
                    reg=reg,
                    clean_values=vals,
                    drift_allowance_sigma=1.5,
                    safety_factor=1.35,
                    min_threshold=65.0,
                )

        return {
            "device_profiles": len(self.pipeline.rule_profiles),
            "invariant_profiles": len(self.pipeline.invariant_monitor.profiles),
            "cusum_channels_calibrated": len(cusum_mon.get_channel_states()),
            "protected_assets": len(protected),
        }

    def ingest_packet(self, packet: ModbusPacket) -> List[Alert]:
        # Enforce OT-safe surgical containment gateway (read-preserving or full quarantine)
        allowed, _drop_reason = self.quarantine_gateway.inspect_packet(packet)
        if not allowed:
            self.dropped_isolated_packets += 1
            return []

        self.packets.appendleft(packet)
        emitted = self.pipeline.evaluate_packet(packet)
        for al in emitted:
            kb_info = self.knowledge_base.enrich_alert(
                al,
                is_protected_source=(al.src_ip in self.quarantine_gateway.protected_assets),
            )
            if not al.recommended_action:
                al.recommended_action = f"[{kb_info['mitre_ics_id']}] {kb_info['recommended_policy']}"
            self.alerts.appendleft(al)
        return emitted


state = LiveIDSEngineState()

app = FastAPI(
    title="Modbus TCP IDS Live Production Server",
    version="2.0.0",
    description="Deterministic Physical-Aware Intrusion Detection and Inline Mitigation API",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


async def _broadcast(msg: StreamMessage) -> None:
    if not state.ws_clients:
        return
    raw = msg.model_dump_json()
    dead: List[WebSocket] = []
    for ws in list(state.ws_clients):
        try:
            await ws.send_text(raw)
        except Exception:
            dead.append(ws)
    for ws in dead:
        state.ws_clients.discard(ws)


def _schedule_broadcast(msg: StreamMessage) -> None:
    if not state.ws_clients:
        return
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_broadcast(msg))
    except RuntimeError:
        pass


@app.get("/api/health")
def get_health() -> Dict[str, Any]:
    return {
        "status": "online",
        "version": "2.0.0",
        "mode": "LIVE_HYBRID_PIPELINE",
        "is_mock": False,
        "uptime_seconds": round(time.time() - state.start_time, 2),
    }


@app.get("/api/alerts", response_model=List[Alert])
def get_alerts(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
) -> List[Alert]:
    results: List[Alert] = []
    for al in state.alerts:
        if status and al.status != status:
            continue
        if severity and al.severity != severity:
            continue
        results.append(al)
        if len(results) >= limit:
            break
    return results


@app.get("/api/alerts/{alert_id}", response_model=Alert)
def get_alert_by_id(alert_id: str) -> Alert:
    for al in state.alerts:
        if al.id == alert_id:
            return al
    raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")


@app.get("/api/profiles", response_model=List[DeviceProfile])
def get_profiles() -> List[DeviceProfile]:
    return list(state.pipeline.rule_profiles.values())


@app.get("/api/invariants")
def get_invariants() -> Dict[str, Any]:
    inv_mon = state.pipeline.invariant_monitor
    serialized_profiles: Dict[str, Any] = {}
    for key, prof in inv_mon.profiles.items():
        k_str = f"{key[0]}:unit_{key[1]}" if isinstance(key, tuple) else str(key)
        serialized_profiles[k_str] = prof.serialize()

    return {
        "is_mock": False,
        "profile_count": len(serialized_profiles),
        "profiles": serialized_profiles,
        "cross_ied_invariants": [c.serialize() for c in inv_mon.cross_ied_invariants],
        "cusum_channels": inv_mon.cusum_monitor.get_channel_states(),
    }


@app.get("/api/stats")
def get_stats() -> Dict[str, Any]:
    st = state.pipeline.stats
    ps = state.parser_stats
    return {
        "is_mock": False,
        "uptime_seconds": round(time.time() - state.start_time, 2),
        "total_packets": st.total_packets,
        "modbus_adus": st.modbus_adus,
        "rule_alerts": st.rule_alerts,
        "fsm_alerts": st.fsm_alerts,
        "telemetry_alerts": st.telemetry_alerts,
        "invariant_alerts": st.invariant_alerts,
        "raw_alerts_total": st.raw_alerts_total,
        "confirmed_incidents": st.confirmed_incidents,
        "alerts_by_type": dict(st.alerts_by_type),
        "parser_evasion_telemetry": {
            "ooo_segments_queued": ps.ooo_segments_queued,
            "ooo_segments_reassembled": ps.ooo_segments_reassembled,
            "partial_overlap_segments": ps.partial_overlap_segments,
            "conflicting_overlap_segments": ps.conflicting_overlap_segments,
            "length_inconsistent_frames": ps.length_inconsistent_frames,
            "retransmitted_segments": ps.retransmitted_segments,
        },
        "mitigation": state.quarantine_gateway.status_snapshot(),
    }


@app.post("/api/mitigation/isolate", response_model=MitigationResponse)
def isolate_host(cmd: MitigationCommand) -> MitigationResponse:
    now = time.time()
    decision = state.quarantine_gateway.isolate(
        src_ip=cmd.src_ip,
        policy=cmd.policy,
        alert_id=cmd.alert_id,
        reason=cmd.reason,
        timestamp=now,
    )
    if not decision.applied:
        return MitigationResponse(
            success=False,
            isolated_ip=None,
            policy=decision.policy,
            blocked_by_safety_interlock=decision.blocked_by_safety_interlock,
            reason=decision.reason,
            mechanism=decision.mechanism,
            timestamp=now,
            is_mock=False,
        )

    state.isolated_ips[cmd.src_ip] = {
        "src_ip": cmd.src_ip,
        "policy": decision.policy,
        "alert_id": cmd.alert_id,
        "reason": decision.reason,
        "timestamp": now,
    }
    if cmd.alert_id:
        for al in state.alerts:
            if al.id == cmd.alert_id:
                al.status = "isolated"
                break

    resp = MitigationResponse(
        success=True,
        isolated_ip=cmd.src_ip,
        policy=decision.policy,
        blocked_by_safety_interlock=False,
        reason=decision.reason,
        mechanism=decision.mechanism,
        timestamp=now,
        is_mock=False,
    )
    _schedule_broadcast(
        StreamMessage(
            type="isolation",
            timestamp=now,
            payload=resp.model_dump(),
            is_mock=False,
        )
    )
    return resp


@app.post("/api/mitigation/release", response_model=MitigationResponse)
def release_host(cmd: MitigationCommand) -> MitigationResponse:
    now = time.time()
    state.quarantine_gateway.release(cmd.src_ip)
    state.isolated_ips.pop(cmd.src_ip, None)
    return MitigationResponse(
        success=True,
        released_ip=cmd.src_ip,
        mechanism="inline_gateway:release",
        timestamp=now,
        is_mock=False,
    )


@app.get("/api/mitigation/status")
def get_mitigation_status() -> Dict[str, Any]:
    snap = state.quarantine_gateway.status_snapshot()
    return {
        "is_mock": False,
        "isolated_hosts": snap["isolated_hosts"],
        "protected_assets": snap["protected_assets"],
        "dropped_isolated_packets": state.dropped_isolated_packets,
        "dropped_full_packets": snap["dropped_full_packets"],
        "dropped_write_packets": snap["dropped_write_packets"],
        "safety_interlock_refusals": snap["safety_interlock_refusals"],
    }


@app.get("/api/kb/enrich/{alert_id}")
def enrich_alert_kb(alert_id: str) -> Dict[str, Any]:
    for al in state.alerts:
        if al.id == alert_id:
            return {
                "is_mock": False,
                **state.knowledge_base.enrich_alert(
                    al,
                    is_protected_source=(al.src_ip in state.quarantine_gateway.protected_assets),
                ),
            }
    raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")


@app.post("/api/ingest/packet", response_model=List[Alert])
def ingest_live_packet(packet: ModbusPacket) -> List[Alert]:
    packet.is_mock = False
    emitted = state.ingest_packet(packet)
    now = time.time()
    _schedule_broadcast(StreamMessage(type="packet", timestamp=now, payload=packet, is_mock=False))
    for al in emitted:
        _schedule_broadcast(StreamMessage(type="alert", timestamp=now, payload=al, is_mock=False))
    return emitted


@app.post("/api/replay/pcap")
def replay_pcap(req: ReplayRequest) -> Dict[str, Any]:
    pcap = Path(req.pcap_path)
    if not pcap.exists():
        raise HTTPException(status_code=404, detail=f"PCAP file not found: {pcap}")

    cal_info = None
    if req.calibrate_pcap_path:
        cal_pcap = Path(req.calibrate_pcap_path)
        if not cal_pcap.exists():
            raise HTTPException(status_code=404, detail=f"Calibration PCAP not found: {cal_pcap}")
        cal_pkts = [p for p, _ in stream_pcap_with_bytes(str(cal_pcap))]
        cal_info = state.calibrate_from_packets(cal_pkts)

    ingested = 0
    emitted_count = 0
    for pkt, _ in stream_pcap_with_bytes(str(pcap), stats=state.parser_stats):
        pkt.is_mock = False
        als = state.ingest_packet(pkt)
        ingested += 1
        emitted_count += len(als)
        if ingested >= req.max_packets:
            break

    return {
        "is_mock": False,
        "pcap_replayed": pcap.name,
        "packets_ingested": ingested,
        "alerts_emitted": emitted_count,
        "calibration": cal_info,
        "stats": get_stats(),
    }


@app.websocket("/ws/stream")
async def websocket_stream(websocket: WebSocket) -> None:
    await websocket.accept()
    state.ws_clients.add(websocket)
    try:
        # Send initial stats snapshot upon connection
        init_stats = get_stats()
        await websocket.send_text(
            StreamMessage(
                type="stats",
                timestamp=time.time(),
                payload=init_stats,
                is_mock=False,
            ).model_dump_json()
        )
        while True:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                break
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        state.ws_clients.discard(websocket)
