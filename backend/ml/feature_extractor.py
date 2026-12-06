"""
Streaming Feature Extraction Pipeline for Modbus Traffic.
Extracts temporal, sequence, and payload features from Modbus packets for unsupervised ML anomaly detection.
Designed for high throughput with minimal allocation overhead.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple, Union


@dataclass
class ModbusFeatureVector:
    """Extracted feature representation for a single Modbus transaction event."""
    timestamp: float
    src_ip: str
    dst_ip: str
    unit_id: int
    function_code: int
    is_request: bool
    start_address: int
    quantity: int
    payload_len: int
    inter_arrival_s: float
    rtt_s: Optional[float]
    val_delta: Optional[float]
    state_key: Tuple[int, int, int, int]  # (fc, unit_id, start_addr, quantity)
    prev_state_key: Optional[Tuple[int, int, int, int]]

    def to_numeric_array(self) -> List[float]:
        """
        Converts the feature vector to a standardized numeric representation
        suitable for Scikit-Learn unsupervised/supervised models:
        [fc, is_req, start_addr, qty, payload_len, inter_arrival, log_inter_arrival, rtt, val_delta]
        """
        rtt_val = self.rtt_s if self.rtt_s is not None else 0.0
        delta_val = self.val_delta if self.val_delta is not None else 0.0
        log_ia = math.log1p(max(0.0, self.inter_arrival_s))
        return [
            float(self.function_code),
            1.0 if self.is_request else 0.0,
            float(self.start_address),
            float(self.quantity),
            float(self.payload_len),
            float(self.inter_arrival_s),
            float(log_ia),
            float(rtt_val),
            float(delta_val),
        ]


class StreamingFeatureExtractor:
    """
    Stateful streaming feature extractor tracking flow-level temporal deltas,
    transaction round-trip times, and sequence state transitions.
    """

    def __init__(self, rolling_window_size: int = 30):
        self.rolling_window_size = rolling_window_size

        # Flow tracking: (src_ip, dst_ip, unit_id) -> last request timestamp
        self._last_req_ts: Dict[Tuple[str, str, int], float] = {}

        # Last observed request state: (src_ip, dst_ip) -> state_key
        self._last_state_key: Dict[Tuple[str, str], Tuple[int, int, int, int]] = {}

        # Pending requests awaiting response: (dst_ip, src_ip, unit_id, tid) -> (req_ts, state_key)
        self._pending_reqs: Dict[Tuple[str, str, int, int], Tuple[float, Tuple[int, int, int, int]]] = {}

        # Last observed values per register: (device_ip, unit_id, addr) -> last_val
        self._last_values: Dict[Tuple[str, int, int], float] = {}

    def reset(self) -> None:
        """Reset internal streaming states between PCAPs."""
        self._last_req_ts.clear()
        self._last_state_key.clear()
        self._pending_reqs.clear()
        self._last_values.clear()

    def process_packet(self, pkt: Any) -> ModbusFeatureVector:
        """
        Extracts a feature vector from a ModbusPacket or FastPkt instance.
        """
        ts = float(pkt.timestamp)
        src = str(pkt.src_ip)
        dst = str(pkt.dst_ip)
        uid = int(pkt.unit_id)
        fc = int(pkt.function_code)
        is_req = bool(pkt.is_request)
        start_addr = int(pkt.start_address) if pkt.start_address is not None else 0
        quantity = int(pkt.quantity) if pkt.quantity is not None else 1
        payload_len = int(pkt.payload_len)
        tid = int(pkt.transaction_id)

        state_key = (fc, uid, start_addr, quantity)
        prev_state: Optional[Tuple[int, int, int, int]] = None
        inter_arrival = 0.0
        rtt: Optional[float] = None
        val_delta: Optional[float] = None

        is_retx = bool(getattr(pkt, "is_retransmission", False))
        if is_req:
            flow_key = (src, dst, uid, fc)
            last_ts = self._last_req_ts.get(flow_key)
            if last_ts is not None and not is_retx:
                inter_arrival = max(0.0, ts - last_ts)
            if not is_retx:
                self._last_req_ts[flow_key] = ts

            pair_key = (src, dst)
            prev_state = self._last_state_key.get(pair_key)
            self._last_state_key[pair_key] = state_key

            # Track pending request for RTT calculation
            pending_key = (src, dst, uid, tid)
            self._pending_reqs[pending_key] = (ts, state_key)

            # Extract write value delta if available
            if fc in (5, 6, 15, 16) and pkt.decoded_values:
                try:
                    val = float(pkt.decoded_values[0])
                    reg_key = (dst, uid, start_addr)
                    if reg_key in self._last_values:
                        val_delta = val - self._last_values[reg_key]
                    self._last_values[reg_key] = val
                except (ValueError, TypeError, IndexError):
                    pass
        else:
            # Response turnaround
            pending_key = (dst, src, uid, tid)
            req_info = self._pending_reqs.pop(pending_key, None)
            if req_info is not None:
                req_ts, req_state = req_info
                rtt = max(0.0, ts - req_ts)
                start_addr = req_state[2]
                quantity = req_state[3]
                state_key = (fc, uid, start_addr, quantity)

            # Response register values
            if pkt.decoded_values:
                try:
                    val = float(pkt.decoded_values[0])
                    reg_key = (src, uid, start_addr)
                    if reg_key in self._last_values:
                        val_delta = val - self._last_values[reg_key]
                    self._last_values[reg_key] = val
                except (ValueError, TypeError, IndexError):
                    pass

        return ModbusFeatureVector(
            timestamp=ts,
            src_ip=src,
            dst_ip=dst,
            unit_id=uid,
            function_code=fc,
            is_request=is_req,
            start_address=start_addr,
            quantity=quantity,
            payload_len=payload_len,
            inter_arrival_s=inter_arrival,
            rtt_s=rtt,
            val_delta=val_delta,
            state_key=state_key,
            prev_state_key=prev_state,
        )
