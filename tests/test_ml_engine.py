"""
Unit tests for Unsupervised ML Anomaly Detection Engine.
Validates Feature Extractor, Markov Sequence Model, and Timing/Process Isolation Model.
"""

import pytest
from backend.ml.feature_extractor import ModbusFeatureVector, StreamingFeatureExtractor
from backend.ml.anomaly_detector import (
    MarkovSequenceModel,
    TimingProcessIsolationModel,
    UnsupervisedMLEngine,
    MLEngineConfig,
)
from backend.schemas.contracts import ModbusPacket


def make_pkt(
    ts: float,
    src: str = "192.168.1.10",
    dst: str = "192.168.1.50",
    fc: int = 3,
    uid: int = 1,
    addr: int = 0,
    qty: int = 10,
    is_req: bool = True,
    tid: int = 1,
    vals=None,
) -> ModbusPacket:
    return ModbusPacket(
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=50000,
        dst_port=502,
        transaction_id=tid,
        unit_id=uid,
        function_code=fc,
        is_request=is_req,
        is_exception=False,
        payload_len=6,
        start_address=addr,
        quantity=qty,
        decoded_values=vals,
    )


def test_markov_sequence_clean_and_anomaly():
    model = MarkovSequenceModel()

    # Train normal cyclic sequence: State A -> State B -> State A
    sA = (3, 1, 0, 10)
    sB = (4, 1, 0, 10)
    for _ in range(50):
        model.train_transition(sA, sB)
        model.train_transition(sB, sA)

    assert model.is_known_transition(sA, sB)
    assert model.is_known_transition(sB, sA)

    # Known transition should yield low anomaly score (< 0.40)
    score_ab, _ = model.score_transition(sA, sB)
    assert score_ab < 0.40

    # Unseen transition: sA -> sA should yield high anomaly score (>= 0.85)
    score_aa, ev_aa = model.score_transition(sA, sA)
    assert score_aa >= 0.85
    assert "unseen_sequence_transition" in ev_aa

    # Completely novel state
    sC = (16, 1, 100, 5)
    score_novel, ev_novel = model.score_transition(sA, sC)
    assert score_novel >= 0.90
    assert "novel_markov_state" in ev_novel


def test_markov_serialization_roundtrip():
    model = MarkovSequenceModel()
    sA = (3, 1, 0, 10)
    sB = (6, 1, 5, 1)
    model.train_transition(sA, sB, 42)

    data = model.serialize()
    restored = MarkovSequenceModel.deserialize(data)

    assert restored.is_known_transition(sA, sB)
    assert restored._outbound_totals[sA] == 42
    assert sB in restored._known_states


def test_feature_extractor_and_streaming_ml_engine():
    model = MarkovSequenceModel()
    s1 = (3, 1, 0, 10)
    s2 = (3, 1, 10, 10)
    for _ in range(30):
        model.train_transition(s1, s2)
        model.train_transition(s2, s1)

    cfg = MLEngineConfig(anomaly_threshold=0.75, alert_cooldown_s=1.0)
    engine = UnsupervisedMLEngine(config=cfg, markov_model=model)

    # Send clean alternating requests
    p1 = make_pkt(1.0, fc=3, addr=0, qty=10)
    p2 = make_pkt(1.1, fc=3, addr=10, qty=10)
    alerts1 = engine.process_packet(p1)
    alerts2 = engine.process_packet(p2)
    assert len(alerts1) == 0
    assert len(alerts2) == 0

    # Send injected / unexpected write (FC 6, addr 99)
    p_bad = make_pkt(1.2, fc=6, addr=99, qty=1)
    alerts_bad = engine.process_packet(p_bad)
    assert len(alerts_bad) == 1
    assert alerts_bad[0].engines_triggered == ["ml"]
    assert alerts_bad[0].engine_scores["ml"] >= 0.75
