"""
Train and calibrate unsupervised Markov sequence models on clean training splits:
- Frazao: captures1_v2/clean/eth2dump-clean-6h_1.pcap
- CIC: scada-13 + nw-14 + scada-14
Verifies zero false alarms across out-of-sample clean test captures.
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.eval.cic_ground_truth import find_cic_dir
from backend.ml.anomaly_detector import (
    MarkovSequenceModel,
    UnsupervisedMLEngine,
    MLEngineConfig,
)
from backend.parser.assembler import stream_pcap
from backend.paths import get_frazao_dir

REPO_ROOT = Path(__file__).resolve().parent.parent


def train_frazao_markov() -> MarkovSequenceModel:
    fz_dir = get_frazao_dir()
    clean_pcap = fz_dir / "captures1_v2" / "clean" / "eth2dump-clean-6h_1.pcap"
    print(f"Training Frazao Markov model on {clean_pcap.name}...")
    model = MarkovSequenceModel(smoothing_alpha=1e-4)

    prev_state_by_pair = {}
    count = 0
    for p in stream_pcap(str(clean_pcap)):
        if p.is_request:
            pair = (str(p.src_ip), str(p.dst_ip))
            state = (int(p.function_code), int(p.unit_id), int(p.start_address or 0), int(p.quantity or 1))
            prev = prev_state_by_pair.get(pair)
            if prev is not None:
                model.train_transition(prev, state)
            prev_state_by_pair[pair] = state
            count += 1

    print(f"  Trained on {count:,} clean requests. Known states: {len(model._known_states)}")
    return model


def train_cic_markov() -> MarkovSequenceModel:
    cic_dir = find_cic_dir()
    train_files = [
        cic_dir / "benign" / "scada-hmi" / "scada-hmi-network-capture" / "veth5bbeaa2-normal-13.pcap",
        cic_dir / "benign" / "network-wide-pcap-capture" / "network-wide" / "network-wide-normal-14.pcap",
        cic_dir / "benign" / "scada-hmi" / "scada-hmi-network-capture" / "veth5bbeaa2-normal-14.pcap",
    ]
    print(f"Training CIC Markov model on {len(train_files)} clean files...")
    model = MarkovSequenceModel(smoothing_alpha=1e-4)

    total_count = 0
    for tf in train_files:
        prev_state_by_pair = {}
        count = 0
        for p in stream_pcap(str(tf)):
            if p.is_request:
                pair = (str(p.src_ip), str(p.dst_ip))
                state = (int(p.function_code), int(p.unit_id), int(p.start_address or 0), int(p.quantity or 1))
                prev = prev_state_by_pair.get(pair)
                if prev is not None:
                    model.train_transition(prev, state)
                prev_state_by_pair[pair] = state
                count += 1
        total_count += count
        print(f"    {tf.name}: {count:,} requests")

    print(f"  Total trained requests: {total_count:,}. Known states: {len(model._known_states)}")
    return model


def verify_clean_test_files(fz_model: MarkovSequenceModel, cic_model: MarkovSequenceModel):
    fz_dir = get_frazao_dir()
    cic_dir = find_cic_dir()

    tests = [
        ("Frazao", fz_model, fz_dir / "captures1_v2" / "clean" / "eth2dump-clean-0,5h_1.pcap"),
        ("Frazao", fz_model, fz_dir / "captures1_v2" / "clean" / "eth2dump-clean-1h_1.pcap"),
        ("CIC", cic_model, cic_dir / "benign" / "network-wide-pcap-capture" / "network-wide" / "network-wide-normal-16.pcap"),
        ("CIC", cic_model, cic_dir / "benign" / "network-wide-pcap-capture" / "network-wide" / "network-wide-normal-17.pcap"),
        ("CIC", cic_model, cic_dir / "benign" / "scada-hmi" / "scada-hmi-network-capture" / "veth5bbeaa2-normal-15.pcap"),
        ("CIC", cic_model, cic_dir / "benign" / "scada-hmi" / "scada-hmi-network-capture" / "veth5bbeaa2-normal-16.pcap"),
    ]

    print("\nVerifying ML False Alarm Rate on Clean Test Captures with IncidentCorrelator...")
    for ds, model, pcap in tests:
        from backend.detectors.incident_correlator import IncidentCorrelator
        engine = UnsupervisedMLEngine(config=MLEngineConfig(anomaly_threshold=0.85), markov_model=model)
        correlator = IncidentCorrelator()
        raw_alerts = []
        confirmed = []
        pkt_count = 0
        for p in stream_pcap(str(pcap)):
            pkt_count += 1
            als = engine.process_packet(p)
            for a in als:
                raw_alerts.append(a)
                incs = correlator.process_alert(a)
                if incs:
                    confirmed.extend(incs)
        print(f"  [{ds}] {pcap.name}: {pkt_count:,} pkts -> {len(raw_alerts)} raw alerts, {len(confirmed)} confirmed incidents")
        assert len(confirmed) == 0, f"False alarms detected in clean capture {pcap.name}: {len(confirmed)}"

    print("ALL CLEAN TEST CAPTURES PASSED WITH ZERO CONFIRMED FALSE ALARMS!")


def extract_arp_profile(pcap_paths: List[Path]) -> Dict[str, str]:
    """Extract static IP->MAC ARP bindings from clean baseline PCAPs (Ethernet 0x0806)."""
    arp_table: Dict[str, str] = {}
    for pcap_path in pcap_paths:
        with open(pcap_path, "rb") as f:
            gh = f.read(24)
            if len(gh) < 24:
                continue
            little = gh[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
            order = "<" if little else ">"
            while True:
                ph = f.read(16)
                if len(ph) < 16:
                    break
                _, _, incl_len, _ = struct.unpack(order + "IIII", ph)
                buf = f.read(incl_len)
                if len(buf) < 14:
                    continue
                eth_type = (buf[12] << 8) | buf[13]
                io = 14
                if eth_type == 0x8100 and len(buf) >= 18:
                    eth_type = (buf[16] << 8) | buf[17]
                    io = 18
                if eth_type == 0x0806 and len(buf) >= io + 28:
                    smac = ":".join(f"{b:02x}" for b in buf[io + 8 : io + 14])
                    sip = ".".join(str(b) for b in buf[io + 14 : io + 18])
                    if sip not in ("0.0.0.0", "255.255.255.255"):
                        arp_table[sip] = smac
    return arp_table


def save_models_to_calibration_cache(
    fz_model: MarkovSequenceModel,
    cic_model: MarkovSequenceModel,
    fz_arp: Dict[str, str],
    cic_arp: Dict[str, str],
):
    calib_cache = REPO_ROOT / "data" / "processed" / "profiles" / "step1_eval_calibration.json"
    if calib_cache.exists():
        data = json.loads(calib_cache.read_text(encoding="utf-8"))
        data["frazao"]["markov_model"] = fz_model.serialize()
        data["cic"]["markov_model"] = cic_model.serialize()
        data["frazao"]["arp_profile"] = fz_arp
        data["cic"]["arp_profile"] = cic_arp
        calib_cache.write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(f"\nSaved Markov models & ARP profiles into calibration cache: {calib_cache}")


if __name__ == "__main__":
    fz_dir = get_frazao_dir()
    cic_dir = find_cic_dir()
    fz_arp = extract_arp_profile([fz_dir / "captures1_v2" / "clean" / "eth2dump-clean-6h_1.pcap"])
    cic_arp = extract_arp_profile([
        cic_dir / "benign" / "scada-hmi" / "scada-hmi-network-capture" / "veth5bbeaa2-normal-13.pcap",
        cic_dir / "benign" / "network-wide-pcap-capture" / "network-wide" / "network-wide-normal-14.pcap",
        cic_dir / "benign" / "scada-hmi" / "scada-hmi-network-capture" / "veth5bbeaa2-normal-14.pcap",
    ])
    fz_model = train_frazao_markov()
    cic_model = train_cic_markov()
    save_models_to_calibration_cache(fz_model, cic_model, fz_arp, cic_arp)
    verify_clean_test_files(fz_model, cic_model)
