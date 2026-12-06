"""
Mock Streaming Server for AI-Based Modbus Anomaly Detection System.
Provides WebSocket stream (/ws/stream) emitting MOCK packets and MOCK alerts.
Under 100 lines. All output tagged with is_mock=True.
"""

import asyncio
import random
import time
import uuid
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from backend.schemas.contracts import ModbusPacket, Alert, StreamMessage

app = FastAPI(title="Modbus IDS Mock Stream Server", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MOCK_PLCS = ["192.168.10.100", "192.168.10.101"]
MOCK_CLIENTS = ["192.168.10.15", "192.168.10.20"]
MOCK_ATTACKER = "192.168.10.45"


def create_mock_packet(tx_id: int) -> ModbusPacket:
    is_attack = random.random() < 0.2
    src = MOCK_ATTACKER if is_attack else random.choice(MOCK_CLIENTS)
    fc = random.choice([16, 5]) if is_attack else random.choice([1, 3, 4])
    return ModbusPacket(
        timestamp=time.time(),
        src_ip=src,
        dst_ip=random.choice(MOCK_PLCS),
        src_port=random.randint(50000, 60000),
        dst_port=502,
        transaction_id=tx_id,
        unit_id=1,
        function_code=fc,
        is_request=True,
        is_exception=False,
        payload_len=random.choice([6, 12, 24]),
        start_address=random.randint(0, 150),
        quantity=random.randint(1, 10),
        is_mock=True,
    )


def create_mock_alert() -> Alert:
    return Alert(
        id=f"MOCK-ALT-{uuid.uuid4().hex[:8]}",
        timestamp=time.time(),
        severity=random.choice(["medium", "high", "critical"]),
        confidence=round(random.uniform(0.85, 0.99), 2),
        risk_score=round(random.uniform(70.0, 95.0), 1),
        engines_triggered=random.choice([["rule", "ml"], ["rule", "fsm"], ["rule", "ml", "fsm"]]),
        src_ip=MOCK_ATTACKER,
        dst_ip="192.168.10.100",
        unit_id=1,
        function_code=16,
        attack_type="unauthorized_write_burst",
        explanation="[MOCK] Detected unauthorized write burst violating device baseline.",
        evidence=[
            "[MOCK] 14 write requests in 3 seconds from unwhitelisted IP",
            "[MOCK] Writing to protected holding registers 100-109",
        ],
        status="open",
        is_mock=True,
    )


@app.get("/api/health")
async def health_check():
    return {"status": "online", "mode": "MOCK", "is_mock": True}


@app.websocket("/ws/stream")
async def websocket_stream(websocket: WebSocket):
    await websocket.accept()
    tx_counter = 1000
    try:
        while True:
            tx_counter = (tx_counter + 1) % 65535
            pkt = create_mock_packet(tx_counter)
            pkt_msg = StreamMessage(type="packet", timestamp=time.time(), payload=pkt, is_mock=True)
            await websocket.send_text(pkt_msg.model_dump_json())

            if random.random() < 0.25:
                alt = create_mock_alert()
                alt_msg = StreamMessage(type="alert", timestamp=time.time(), payload=alt, is_mock=True)
                await websocket.send_text(alt_msg.model_dump_json())

            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        pass
