#!/usr/bin/env python3
"""
SYNTHETIC Modbus/TCP Traffic Generator (Workstream 2).

Generates reproducible SYNTHETIC Modbus/TCP PCAPs and ground-truth labels for demo,
benchmarking, and testbed validation.

DISCLAIMER: All data produced by this module is SYNTHETIC and labeled MOCK/SYNTHETIC.
It is intended for functional testing and demonstrations, and MUST NEVER be presented
as an evaluation or empirical result of the real ICS benchmark datasets.

CITATIONS:
1. Write burst scenario: Prajwal_STC_v2.pptx.pdf, "Explainable Alerts & Controlled Response"
   slide: 14 FC 16 writes to registers 100-109 within 3.0 s from 192.168.10.45 without prior read.
2. Baseline polling pattern: Prajwal_STC_Seminar_Report_Modbus.docx §3.2.2 & Table 3.1:
   Periodic master polling PLC at steady rate (~1.0 s interval) with small jitter.
3. Reconnaissance / Register scanning: Prajwal_STC_Seminar_Report_Modbus.docx §3.2.4 (p. 11),
   Slide 7: scanning unit IDs and out-of-range registers.
4. Modbus Query Flooding: Modbus_Project_Synopsis_Set2_Jamila_Papers.docx Table 3 (p. 10),
   Prajwal_STC_Seminar_Report_Modbus.docx §2.1 (p. 4): high-rate Modbus request stream.
5. Modbus Protocol Formats: MODBUS Application Protocol Specification V1.1b3:
   - FC 01: Section 6.1 (Read Coils)
   - FC 03: Section 6.3 (Read Holding Registers)
   - FC 16: Section 6.12 (Write Multiple Registers)
"""

import os
import sys
import struct
import random
import argparse
import pandas as pd
from typing import List, Tuple, Optional, Union
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from scapy.utils import wrpcap


# Standard default addressing for synthetic testbed
DEFAULT_MASTER_IP = "192.168.10.10"
DEFAULT_PLC_IP = "192.168.10.20"
DEFAULT_PLC_PORT = 502
DEFAULT_UNIT_ID = 1

# Base timestamp (POSIX epoch for reproducible relative offsets)
DEFAULT_BASE_TIME = 1700000000.0


# ==============================================================================
# 1. Modbus Frame Builders (Byte-Exact Spec Formats)
# ==============================================================================

def build_mbap_header(tx_id: int, pdu_len: int, unit_id: int = DEFAULT_UNIT_ID) -> bytes:
    """7-byte MBAP: Transaction ID (2B), Protocol ID = 0 (2B), Length (2B), Unit ID (1B)."""
    return struct.pack(">HHHB", tx_id, 0, pdu_len + 1, unit_id)


def build_fc03_request(tx_id: int, start_addr: int = 0, quantity: int = 10, unit_id: int = DEFAULT_UNIT_ID) -> bytes:
    """MODBUS Spec V1.1b3 §6.3: FC 03 Request (Read Holding Registers)."""
    pdu = struct.pack(">BHH", 3, start_addr, quantity)
    return build_mbap_header(tx_id, len(pdu), unit_id) + pdu


def build_fc03_response(tx_id: int, quantity: int = 10, unit_id: int = DEFAULT_UNIT_ID, values: Optional[List[int]] = None) -> bytes:
    """MODBUS Spec V1.1b3 §6.3: FC 03 Response."""
    byte_count = 2 * quantity
    if values is None:
        val_bytes = b"\x00\x00" * quantity
    else:
        val_bytes = b"".join(struct.pack(">H", v) for v in values)
    pdu = struct.pack(">BB", 3, byte_count) + val_bytes
    return build_mbap_header(tx_id, len(pdu), unit_id) + pdu


def build_fc01_request(tx_id: int, start_addr: int = 0, quantity: int = 16, unit_id: int = DEFAULT_UNIT_ID) -> bytes:
    """MODBUS Spec V1.1b3 §6.1: FC 01 Request (Read Coils)."""
    pdu = struct.pack(">BHH", 1, start_addr, quantity)
    return build_mbap_header(tx_id, len(pdu), unit_id) + pdu


def build_fc01_response(tx_id: int, quantity: int = 16, unit_id: int = DEFAULT_UNIT_ID) -> bytes:
    """MODBUS Spec V1.1b3 §6.1: FC 01 Response."""
    byte_count = (quantity + 7) // 8
    val_bytes = b"\x00" * byte_count
    pdu = struct.pack(">BB", 1, byte_count) + val_bytes
    return build_mbap_header(tx_id, len(pdu), unit_id) + pdu


def build_fc16_request(
    tx_id: int,
    start_addr: int = 100,
    quantity: int = 10,
    unit_id: int = DEFAULT_UNIT_ID,
    values: Optional[List[int]] = None,
) -> bytes:
    """MODBUS Spec V1.1b3 §6.12: FC 16 Request (Write Multiple Registers)."""
    byte_count = 2 * quantity
    if values is None:
        val_bytes = b"\x12\x34" * quantity
    else:
        val_bytes = b"".join(struct.pack(">H", v) for v in values)
    pdu = struct.pack(">BHHB", 16, start_addr, quantity, byte_count) + val_bytes
    return build_mbap_header(tx_id, len(pdu), unit_id) + pdu


def build_fc16_response(tx_id: int, start_addr: int = 100, quantity: int = 10, unit_id: int = DEFAULT_UNIT_ID) -> bytes:
    """MODBUS Spec V1.1b3 §6.12: FC 16 Response."""
    pdu = struct.pack(">BHH", 16, start_addr, quantity)
    return build_mbap_header(tx_id, len(pdu), unit_id) + pdu


def build_exception_response(tx_id: int, function_code: int, exception_code: int = 2, unit_id: int = DEFAULT_UNIT_ID) -> bytes:
    """MODBUS Spec V1.1b3: Exception Response (FC >= 128 / FC + 0x80)."""
    exc_fc = function_code + 0x80
    pdu = struct.pack(">BB", exc_fc, exception_code)
    return build_mbap_header(tx_id, len(pdu), unit_id) + pdu


# ==============================================================================
# 2. TCP Connection Simulator (Handshake, Sequence Tracking, Ethernet Framing)
# ==============================================================================

class TCPConnection:
    """Simulates a TCP session with 3-way handshake and explicit Scapy packet timing."""

    def __init__(self, client_ip: str, server_ip: str, client_port: int, server_port: int = DEFAULT_PLC_PORT):
        self.client_ip = client_ip
        self.server_ip = server_ip
        self.client_port = client_port
        self.server_port = server_port
        self.client_seq = 1000
        self.server_seq = 5000

    def handshake(self, timestamp: float) -> List:
        """Generates SYN, SYN-ACK, ACK handshake packets."""
        syn = Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:02") / \
              IP(src=self.client_ip, dst=self.server_ip) / \
              TCP(sport=self.client_port, dport=self.server_port, flags="S", seq=self.client_seq)
        syn.time = timestamp

        syn_ack = Ether(src="00:11:22:33:44:02", dst="00:11:22:33:44:01") / \
                  IP(src=self.server_ip, dst=self.client_ip) / \
                  TCP(sport=self.server_port, dport=self.client_port, flags="SA", seq=self.server_seq, ack=self.client_seq + 1)
        syn_ack.time = timestamp + 0.001

        ack = Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:02") / \
              IP(src=self.client_ip, dst=self.server_ip) / \
              TCP(sport=self.client_port, dport=self.server_port, flags="A", seq=self.client_seq + 1, ack=self.server_seq + 1)
        ack.time = timestamp + 0.002

        self.client_seq += 1
        self.server_seq += 1
        return [syn, syn_ack, ack]

    def create_request(self, payload: bytes, timestamp: float) -> object:
        """Creates a client request packet carrying payload."""
        pkt = Ether(src="00:11:22:33:44:01", dst="00:11:22:33:44:02") / \
              IP(src=self.client_ip, dst=self.server_ip) / \
              TCP(sport=self.client_port, dport=self.server_port, flags="PA", seq=self.client_seq, ack=self.server_seq) / \
              Raw(load=payload)
        pkt.time = timestamp
        self.client_seq += len(payload)
        return pkt

    def create_response(self, payload: bytes, timestamp: float) -> object:
        """Creates a server response packet carrying payload."""
        pkt = Ether(src="00:11:22:33:44:02", dst="00:11:22:33:44:01") / \
              IP(src=self.server_ip, dst=self.client_ip) / \
              TCP(sport=self.server_port, dport=self.client_port, flags="PA", seq=self.server_seq, ack=self.client_seq) / \
              Raw(load=payload)
        pkt.time = timestamp
        self.server_seq += len(payload)
        return pkt


# ==============================================================================
# 3. Scenario Generators
# ==============================================================================

def generate_normal_traffic(
    seed: int = 42,
    base_time: float = DEFAULT_BASE_TIME,
    duration_s: float = 300.0,
) -> List:
    """
    Scenario 1: Normal baseline SCADA polling.
    - Master (192.168.10.10) polls PLC (192.168.10.20:502) unit 1.
    - Periodic FC 03 read every ~1.0 s with small random jitter (±0.05 s).
    - Occasional FC 01 coil read (every 15 polls).
    - Matching PLC responses with accurate byte counts.
    - Full TCP connection handshake at startup.
    - Total duration: ~5 minutes (300 s).
    """
    rng = random.Random(seed)
    conn = TCPConnection(DEFAULT_MASTER_IP, DEFAULT_PLC_IP, client_port=50201)

    packets = []
    t = base_time
    packets.extend(conn.handshake(t))
    t += 0.010

    tx_id = 1
    end_time = base_time + duration_s

    while t < end_time:
        jitter = rng.uniform(-0.05, 0.05)
        interval = max(0.5, 1.0 + jitter)
        t += interval

        # Occasional FC 01 coil read every 15 cycles, otherwise FC 03 register read
        if tx_id % 15 == 0:
            req_payload = build_fc01_request(tx_id, start_addr=0, quantity=16)
            resp_payload = build_fc01_response(tx_id, quantity=16)
        else:
            req_payload = build_fc03_request(tx_id, start_addr=0, quantity=10)
            resp_payload = build_fc03_response(tx_id, quantity=10)

        req_pkt = conn.create_request(req_payload, timestamp=t)
        packets.append(req_pkt)

        # Server response latency between 5 ms and 15 ms
        resp_delay = rng.uniform(0.005, 0.015)
        resp_pkt = conn.create_response(resp_payload, timestamp=t + resp_delay)
        packets.append(resp_pkt)

        tx_id += 1

    return packets


def generate_write_burst_attack(
    seed: int = 42,
    base_time: float = DEFAULT_BASE_TIME,
    duration_s: float = 300.0,
) -> Tuple[List, dict]:
    """
    Scenario 2: Unauthorized Write Burst Attack.
    Normal traffic runs for ~5 min.
    Between t = 120.0 and t = 122.8 s:
    Unknown host 192.168.10.45 connects and fires 14 FC 16 writes to registers 100-109
    in under 3.0 s without prior read operations.
    Citation: Prajwal_STC_v2.pptx.pdf, "Explainable Alerts & Controlled Response" slide.
    """
    rng = random.Random(seed)
    packets = generate_normal_traffic(seed=seed, base_time=base_time, duration_s=duration_s)

    attacker_ip = "192.168.10.45"
    attacker_conn = TCPConnection(attacker_ip, DEFAULT_PLC_IP, client_port=50245)

    burst_start_t = base_time + 120.0
    attack_packets = []
    attack_packets.extend(attacker_conn.handshake(burst_start_t))

    t_atk = burst_start_t + 0.010
    num_writes = 14
    write_interval = 0.20  # 14 * 0.20s = 2.80s (under 3.0s window)

    for i in range(num_writes):
        tx_id = 1000 + i
        req_payload = build_fc16_request(tx_id, start_addr=100, quantity=10)
        resp_payload = build_fc16_response(tx_id, start_addr=100, quantity=10)

        req_pkt = attacker_conn.create_request(req_payload, timestamp=t_atk)
        attack_packets.append(req_pkt)

        resp_delay = rng.uniform(0.005, 0.012)
        resp_pkt = attacker_conn.create_response(resp_payload, timestamp=t_atk + resp_delay)
        attack_packets.append(resp_pkt)

        t_atk += write_interval

    burst_end_t = t_atk

    # Merge normal packets with attack packets and sort chronologically
    combined = sorted(packets + attack_packets, key=lambda p: float(p.time))

    meta = {
        "scenario": "attack_write_burst",
        "attacker_ip": attacker_ip,
        "start_ts": burst_start_t,
        "end_ts": burst_end_t,
        "attack_type": "unauthorized_write_burst",
    }
    return combined, meta


def generate_scan_attack(
    seed: int = 42,
    base_time: float = DEFAULT_BASE_TIME,
    duration_s: float = 300.0,
) -> Tuple[List, dict]:
    """
    Scenario 3: Reconnaissance / Register & Unit ID Scan.
    Normal traffic runs for ~5 min.
    Between t = 60.0 and t = 85.0 s:
    Unknown host 192.168.10.99 sweeps unit IDs (1..5, 255) and register addresses
    (0, 100, 500, 1000, 5000, 20000, 60000) using FC 03.
    PLC returns normal responses for valid registers and exception responses (FC 131)
    for out-of-range registers.
    Citation: Prajwal_STC_Seminar_Report_Modbus.docx §3.2.4 (p. 11), Slide 7.
    """
    rng = random.Random(seed)
    packets = generate_normal_traffic(seed=seed, base_time=base_time, duration_s=duration_s)

    attacker_ip = "192.168.10.99"
    attacker_conn = TCPConnection(attacker_ip, DEFAULT_PLC_IP, client_port=50299)

    scan_start_t = base_time + 60.0
    attack_packets = []
    attack_packets.extend(attacker_conn.handshake(scan_start_t))

    t_atk = scan_start_t + 0.010

    # Target parameters to sweep
    test_units = [1, 2, 3, 4, 5, 255]
    test_registers = [0, 50, 100, 500, 1000, 5000, 20000, 60000]

    tx_id = 2000
    for unit in test_units:
        for reg in test_registers:
            req_payload = build_fc03_request(tx_id, start_addr=reg, quantity=10, unit_id=unit)

            # Valid PLC holding register range is 0-200 on unit 1
            if unit == 1 and reg <= 200:
                resp_payload = build_fc03_response(tx_id, quantity=10, unit_id=unit)
            else:
                resp_payload = build_exception_response(tx_id, function_code=3, exception_code=2, unit_id=unit)

            req_pkt = attacker_conn.create_request(req_payload, timestamp=t_atk)
            attack_packets.append(req_pkt)

            resp_delay = rng.uniform(0.005, 0.012)
            resp_pkt = attacker_conn.create_response(resp_payload, timestamp=t_atk + resp_delay)
            attack_packets.append(resp_pkt)

            t_atk += rng.uniform(0.40, 0.60)
            tx_id += 1

    scan_end_t = t_atk
    combined = sorted(packets + attack_packets, key=lambda p: float(p.time))

    meta = {
        "scenario": "attack_scan",
        "attacker_ip": attacker_ip,
        "start_ts": scan_start_t,
        "end_ts": scan_end_t,
        "attack_type": "reconnaissance",
    }
    return combined, meta


def generate_query_flood_attack(
    seed: int = 42,
    base_time: float = DEFAULT_BASE_TIME,
    duration_s: float = 300.0,
    flood_rate_req_per_s: float = 50.0,
    flood_duration_s: float = 15.0,
) -> Tuple[List, dict]:
    """
    Scenario 4: High-Rate Modbus Query Flood (DoS Flooding).
    Normal traffic runs for ~5 min.
    Between t = 180.0 and t = 195.0 s:
    Attacker 192.168.10.77 floods FC 03 requests at 50 requests/sec (50 req/s * 15 s = 750 requests + 750 responses = 1,500 attack frames).
    Normal baseline is ~1 req/s, so this represents a 50x volumetric surge in query traffic.
    Citation: Modbus_Project_Synopsis_Set2_Jamila_Papers.docx Table 3 (p. 10),
              Prajwal_STC_Seminar_Report_Modbus.docx §2.1 (p. 4).
    """
    rng = random.Random(seed)
    packets = generate_normal_traffic(seed=seed, base_time=base_time, duration_s=duration_s)

    attacker_ip = "192.168.10.77"
    attacker_conn = TCPConnection(attacker_ip, DEFAULT_PLC_IP, client_port=50277)

    flood_start_t = base_time + 180.0
    attack_packets = []
    attack_packets.extend(attacker_conn.handshake(flood_start_t))

    t_atk = flood_start_t + 0.005
    interval = 1.0 / flood_rate_req_per_s
    total_queries = int(flood_rate_req_per_s * flood_duration_s)

    for i in range(total_queries):
        tx_id = 5000 + i
        req_payload = build_fc03_request(tx_id, start_addr=0, quantity=10)
        resp_payload = build_fc03_response(tx_id, quantity=10)

        req_pkt = attacker_conn.create_request(req_payload, timestamp=t_atk)
        attack_packets.append(req_pkt)

        # Responses sent back
        resp_delay = rng.uniform(0.002, 0.008)
        resp_pkt = attacker_conn.create_response(resp_payload, timestamp=t_atk + resp_delay)
        attack_packets.append(resp_pkt)

        t_atk += interval

    flood_end_t = t_atk
    combined = sorted(packets + attack_packets, key=lambda p: float(p.time))

    meta = {
        "scenario": "attack_query_flood",
        "attacker_ip": attacker_ip,
        "start_ts": flood_start_t,
        "end_ts": flood_end_t,
        "attack_type": "dos_flooding",
    }
    return combined, meta


# ==============================================================================
# 4. Ground-Truth Packet Labeler
# ==============================================================================

def label_packets(
    df: pd.DataFrame,
    labels: Union[pd.DataFrame, str, List[dict]],
    response_buffer_s: float = 0.5,
) -> pd.DataFrame:
    """
    Labels parsed Modbus packets against ground-truth attack intervals.

    Rules:
    - Marks attack-related frames = requests from attacker IP (within start_ts..end_ts)
      AND server responses back to that attacker IP (within start_ts..end_ts + buffer).
    - Sets df['is_attack'] = True/False.
    - Sets df['attack_type'] = attack_type string or None.
    """
    if isinstance(labels, str):
        labels_df = pd.read_csv(labels)
    elif isinstance(labels, list):
        labels_df = pd.DataFrame(labels)
    else:
        labels_df = labels.copy()

    df = df.copy()
    df["is_attack"] = False
    df["attack_type"] = None

    if labels_df.empty:
        return df

    for _, row in labels_df.iterrows():
        atk_ip = str(row["attacker_ip"]).strip()
        atk_type = str(row["attack_type"]).strip()
        start_ts = float(row["start_ts"])
        end_ts = float(row["end_ts"])

        if not atk_ip or atk_type.lower() == "none":
            continue

        # 1. Attacker requests: source is attacker, within attack window
        req_mask = (df["src_ip"] == atk_ip) & (df["timestamp"] >= start_ts) & (df["timestamp"] <= end_ts + response_buffer_s)

        # 2. Server responses to attacker: destination is attacker, within attack window
        resp_mask = (df["dst_ip"] == atk_ip) & (df["timestamp"] >= start_ts) & (df["timestamp"] <= end_ts + response_buffer_s)

        combined_mask = req_mask | resp_mask
        df.loc[combined_mask, "is_attack"] = True
        df.loc[combined_mask, "attack_type"] = atk_type

    return df


# ==============================================================================
# 5. Master Generator Function & CLI Entry Point
# ==============================================================================

def generate_all_synthetic_data(
    out_dir: str = "data/synthetic",
    seed: int = 42,
    base_time: float = DEFAULT_BASE_TIME,
    duration_s: float = 300.0,
) -> Tuple[List[str], str]:
    """Generates all 4 synthetic PCAPs and writes labels.csv."""
    os.makedirs(out_dir, exist_ok=True)

    pcap_paths = []
    labels_records = []

    # 1. Normal Baseline
    normal_pcap = os.path.join(out_dir, "normal.pcap")
    pkts_normal = generate_normal_traffic(seed=seed, base_time=base_time, duration_s=duration_s)
    wrpcap(normal_pcap, pkts_normal)
    pcap_paths.append(normal_pcap)
    labels_records.append({
        "scenario": "normal",
        "attacker_ip": "",
        "start_ts": 0.0,
        "end_ts": 0.0,
        "attack_type": "none",
    })

    # 2. Unauthorized Write Burst
    burst_pcap = os.path.join(out_dir, "attack_write_burst.pcap")
    pkts_burst, meta_burst = generate_write_burst_attack(seed=seed, base_time=base_time, duration_s=duration_s)
    wrpcap(burst_pcap, pkts_burst)
    pcap_paths.append(burst_pcap)
    labels_records.append(meta_burst)

    # 3. Reconnaissance / Scan
    scan_pcap = os.path.join(out_dir, "attack_scan.pcap")
    pkts_scan, meta_scan = generate_scan_attack(seed=seed, base_time=base_time, duration_s=duration_s)
    wrpcap(scan_pcap, pkts_scan)
    pcap_paths.append(scan_pcap)
    labels_records.append(meta_scan)

    # 4. Modbus Query Flood (DoS)
    flood_pcap = os.path.join(out_dir, "attack_query_flood.pcap")
    pkts_flood, meta_flood = generate_query_flood_attack(seed=seed, base_time=base_time, duration_s=duration_s)
    wrpcap(flood_pcap, pkts_flood)
    pcap_paths.append(flood_pcap)
    labels_records.append(meta_flood)

    # Write labels.csv
    labels_csv = os.path.join(out_dir, "labels.csv")
    df_labels = pd.DataFrame(labels_records)
    df_labels.to_csv(labels_csv, index=False)

    return pcap_paths, labels_csv


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic Modbus/TCP PCAPs and labels.")
    parser.add_argument("--out-dir", "-o", default="data/synthetic", help="Output directory for synthetic datasets")
    parser.add_argument("--seed", "-s", type=int, default=42, help="Fixed random seed for deterministic generation")
    parser.add_argument("--duration", "-d", type=float, default=300.0, help="Scenario duration in seconds (default: 300.0s = 5min)")
    args = parser.parse_args()

    print("=" * 65)
    print("GENERATING SYNTHETIC MODBUS PCAPS (MOCK / SYNTHETIC DATA)")
    print("=" * 65)
    print(f"Output Directory: {args.out_dir}")
    print(f"Random Seed:      {args.seed}")
    print(f"Base Duration:    {args.duration}s (~{args.duration/60:.1f} min)")

    pcaps, labels_path = generate_all_synthetic_data(out_dir=args.out_dir, seed=args.seed, duration_s=args.duration)

    print("-" * 65)
    print("Generated PCAPs:")
    for p in pcaps:
        size_kb = os.path.getsize(p) / 1024.0
        print(f"  - {os.path.basename(p):<30} ({size_kb:.1f} KB)")
    print(f"\nGround-Truth Labels: {labels_path}")
    print("=" * 65)


if __name__ == "__main__":
    main()
