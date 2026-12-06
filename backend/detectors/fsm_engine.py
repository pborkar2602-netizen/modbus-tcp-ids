"""
Modbus Finite State Machine (FSM) Anomaly Detection Engine
Workstream 1: Detection Engine

Tracks transaction-level state (IDLE -> REQUEST_PENDING -> COMPLETE) and bigram
function code transition sequences per (master, device).
Maintains a bounded state table (cap 200,000 pending transactions with oldest-first eviction).

Citations:
- Modbus_Project_Synopsis_Set2_Jamila_Papers.docx §5.3 Module 3 (FSM state tracking)
- Prajwal_STC_Seminar_Report_Modbus.docx §3.2.3 & Table 1.2
- Modbus Application Protocol Specification V1.1b3 §4 (Transaction Model)
"""

import math
import uuid
from bisect import bisect_left, bisect_right
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Deque, Dict, Iterable, List, Optional, Set, Tuple

from backend.schemas.contracts import Alert, ModbusPacket

MAX_PENDING_TRANSACTIONS = 200_000
DEFAULT_RESPONSE_TIMEOUT_S = 120.0  # Conservative default matching Modbus TCP socket timeout
DEFAULT_STALL_GAP_THRESHOLD_S = 5.0  # Capture-wide silent gap > 5s pauses active timeout clock


class TransactionState(str, Enum):
    IDLE = "IDLE"
    REQUEST_PENDING = "REQUEST_PENDING"
    COMPLETE = "COMPLETE"


@dataclass
class PendingRequest:
    transaction_id: int
    unit_id: int
    function_code: int
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    timestamp: float
    active_ts: float = 0.0
    start_address: Optional[int] = None
    quantity: Optional[int] = None
    payload_len: Optional[int] = None
    mbap_length: Optional[int] = None
    payload_sig: Optional[Tuple[int, int, Optional[int], Optional[int], Optional[int], Optional[int]]] = None


@dataclass
class FSMConfig:
    max_pending_transactions: int = MAX_PENDING_TRANSACTIONS
    response_timeout_s: float = DEFAULT_RESPONSE_TIMEOUT_S
    alert_cooldown_s: float = 5.0
    max_pipeline_depth: int = 16
    enable_bigram_check: bool = True
    min_bigram_observations: int = 100
    stall_gap_threshold_s: float = DEFAULT_STALL_GAP_THRESHOLD_S
    sweep_interval_active_s: float = 1.0
    enable_stall_aware_timeout: bool = True
    replay_window_size: int = 16384  # Strictly < 65536 so natural 16-bit wraparound has zero FPs
    replay_backward_half_space: int = 4096
    replay_forward_step_max: int = 4096
    tid_incrementing_min_share: float = 0.90
    enable_tid_mode_replay: bool = True
    alert_severities: Dict[str, str] = field(
        default_factory=lambda: {
            "orphan_response": "medium",
            "duplicate_tid": "high",
            "fc_mismatch": "high",
            "response_timeout": "high",
            "illegal_transition": "medium",
            "replay_candidate": "high",
        }
    )


class ModbusFSMEngine:
    """
    Streaming Finite State Machine (FSM) for Modbus transaction tracking,
    sequence verification, and replay detection.
    """

    def __init__(
        self,
        config: Optional[FSMConfig] = None,
        allowed_transitions: Optional[Dict[Tuple[str, str], Set[Tuple[int, int]]]] = None,
        calibrated_timeouts: Optional[Dict[Tuple[str, str], float]] = None,
        tid_modes: Optional[Dict[Tuple[str, str], str]] = None,
        tid_backward_windows: Optional[Dict[Tuple[str, str], int]] = None,
    ):
        self.config = config or FSMConfig()

        # Pending transactions: key -> deque of PendingRequest (FIFO queue per connection and TID)
        # key: (client_ip, client_port, server_ip, server_port, unit_id, transaction_id)
        self.pending: Dict[Tuple[str, int, str, int, int, int], Deque[PendingRequest]] = defaultdict(deque)
        self._total_pending: int = 0
        # Per-(client_ip, server_ip) chronological index for O(1)-amortized timeout sweeps and eviction
        self._pending_by_pair: Dict[
            Tuple[str, str], Dict[Tuple[str, int, str, int, int, int], Deque[PendingRequest]]
        ] = defaultdict(dict)
        self._multi_popped_keys: Set[Tuple[str, int, str, int, int, int]] = set()
        self._out_of_order_ts_keys: Set[Tuple[str, int, str, int, int, int]] = set()
        self._key_order: Dict[Tuple[str, int, str, int, int, int], int] = {}
        self._next_order_id: int = 0
        self._max_in_order_ts: float = -1.0

        # Active clock tracking for capture-stall-aware response timeouts
        self._last_clock_ts: Optional[float] = None
        self._active_clock_s: float = 0.0
        self._last_sweep_active_s: float = 0.0
        self._wire_clock_used: bool = False
        self.capture_stall_total_s: float = 0.0

        # Allowed bigram transitions: (client_ip, server_ip) -> set of (fc_prev, fc_curr)
        self.allowed_transitions = allowed_transitions or defaultdict(set)
        # Last observed request FC per (client_ip, server_ip)
        self.last_fc: Dict[Tuple[str, str], int] = {}
        # Observation counts per flow
        self.transition_counts: Dict[Tuple[str, str], int] = defaultdict(int)

        # Calibrated per-flow timeouts & active max latency provenance
        self.calibrated_timeouts = dict(calibrated_timeouts) if calibrated_timeouts else {}
        self.calibrated_max_active_latency: Dict[Tuple[str, str], float] = {}

        # Per-(master, device) TID mode & replay detection state
        self.tid_modes: Dict[Tuple[str, str], str] = dict(tid_modes) if tid_modes else {}
        self.tid_backward_windows: Dict[Tuple[str, str], int] = (
            dict(tid_backward_windows) if tid_backward_windows else {}
        )
        self.tid_calibration_stats: Dict[Tuple[str, str], dict] = {}
        self._tid_calib_accum: Dict[Tuple[str, str], dict] = {}
        self.seen_tid_payloads: Dict[Tuple[str, str], OrderedDict] = defaultdict(OrderedDict)
        self.seen_payload_sigs: Dict[Tuple[str, str], OrderedDict] = defaultdict(OrderedDict)
        self.last_tid_by_pair: Dict[Tuple[str, str], int] = {}

        # Cooldown state: (anomaly_type, src_ip, dst_ip) -> last_alert_time
        self._last_alert_time: Dict[Tuple[str, str, str], float] = {}

        # Legacy completed requests cache (used only when enable_tid_mode_replay=False for ablation):
        # (src_ip, dst_ip, tid, uid, fc, addr, qty, payload_len, mbap_length) -> completion_ts
        self.completed_requests: Dict[Tuple[str, str, int, int, int, Optional[int], Optional[int], Optional[int], Optional[int]], float] = OrderedDict()

        # Eviction and anomaly counters
        self.stats = {
            "evictions": 0,
            "completed_transactions": 0,
            "orphan_responses": 0,
            "duplicate_tids": 0,
            "fc_mismatches": 0,
            "timeouts": 0,
            "illegal_transitions": 0,
            "replay_candidates": 0,
            "capture_stalls_skipped": 0,
        }

    def reset(self) -> None:
        """Reset streaming state between captures / evaluations."""
        self.pending.clear()
        self._total_pending = 0
        self._pending_by_pair.clear()
        self._multi_popped_keys.clear()
        self._out_of_order_ts_keys.clear()
        self._key_order.clear()
        self._next_order_id = 0
        self._max_in_order_ts = -1.0
        self._last_clock_ts = None
        self._active_clock_s = 0.0
        self._last_sweep_active_s = 0.0
        self._wire_clock_used = False
        self.capture_stall_total_s = 0.0
        self.seen_tid_payloads.clear()
        self.seen_payload_sigs.clear()
        self.last_tid_by_pair.clear()
        self._last_alert_time.clear()
        self.completed_requests.clear()
        for k in self.stats:
            self.stats[k] = 0

    def observe_wire_timestamp(self, ts: float) -> None:
        """
        Advances the engine's active clock from raw capture wire-packet timestamps.
        Consecutive wire intervals > stall_gap_threshold_s pause the active clock
        so capture-wide silent stalls do not trigger false response timeouts.
        """
        self._wire_clock_used = True
        self._advance_clock(ts)

    def _advance_clock(self, ts: float) -> None:
        if self._last_clock_ts is None:
            self._last_clock_ts = ts
            return
        dt = ts - self._last_clock_ts
        if dt < 0.0:
            # Ignore small non-monotonic capture jitter without rewinding active clock
            return
        if self.config.enable_stall_aware_timeout and dt > self.config.stall_gap_threshold_s:
            self.stats["capture_stalls_skipped"] += 1
            self.capture_stall_total_s += dt
        else:
            self._active_clock_s += dt
        self._last_clock_ts = ts

    def _get_timeout(self, client_ip: str, server_ip: str) -> float:
        return self.calibrated_timeouts.get((client_ip, server_ip), self.config.response_timeout_s)

    def _check_cooldown(self, anomaly_type: str, src_ip: str, dst_ip: str, now: float) -> bool:
        key = (anomaly_type, src_ip, dst_ip)
        last_ts = self._last_alert_time.get(key)
        if last_ts is not None and (now - last_ts) < self.config.alert_cooldown_s:
            return False
        self._last_alert_time[key] = now
        return True

    def _remove_or_update_after_pop(
        self,
        key: Tuple[str, int, str, int, int, int],
        q: Deque[PendingRequest],
        pair: Tuple[str, str],
    ) -> None:
        if not q:
            self.pending.pop(key, None)
            pair_dict = self._pending_by_pair.get(pair)
            if pair_dict is not None:
                pair_dict.pop(key, None)
            self._multi_popped_keys.discard(key)
            self._out_of_order_ts_keys.discard(key)
            self._key_order.pop(key, None)
            if not self.pending:
                self._max_in_order_ts = -1.0
        else:
            self._multi_popped_keys.add(key)
            self._out_of_order_ts_keys.add(key)

    def _evict_oldest_if_needed(self):
        if self._total_pending >= self.config.max_pending_transactions and self.pending:
            oldest_key = None
            oldest_tuple: Optional[Tuple[float, int]] = None
            checked_ooo: Set[Tuple[str, int, str, int, int, int]] = set()
            for k, q in self.pending.items():
                if not q:
                    continue
                cand = (q[0].timestamp, self._key_order.get(k, 0))
                if oldest_tuple is None or cand < oldest_tuple:
                    oldest_tuple = cand
                    oldest_key = k
                if k in self._out_of_order_ts_keys:
                    checked_ooo.add(k)
                else:
                    # All subsequent non-out-of-order keys have >= timestamp and > order_id
                    break
            for k in self._out_of_order_ts_keys:
                if k in checked_ooo:
                    continue
                q = self.pending.get(k)
                if q:
                    cand = (q[0].timestamp, self._key_order.get(k, 0))
                    if oldest_tuple is None or cand < oldest_tuple:
                        oldest_tuple = cand
                        oldest_key = k
            if oldest_key is not None:
                q_old = self.pending.get(oldest_key)
                if q_old:
                    req = q_old.popleft()
                    self._total_pending -= 1
                    self.stats["evictions"] += 1
                    self._remove_or_update_after_pop(oldest_key, q_old, (req.client_ip, req.server_ip))

    @staticmethod
    def _payload_sig(pkt: ModbusPacket) -> Tuple[int, int, Optional[int], Optional[int], Optional[int], Optional[int]]:
        """Payload signature built exclusively from existing ModbusPacket fields (no contract changes)."""
        return (
            pkt.unit_id,
            pkt.function_code,
            pkt.start_address,
            pkt.quantity,
            pkt.payload_len,
            pkt.mbap_length,
        )

    def sweep_timeouts(self, current_time: float) -> List[Alert]:
        """
        Sweeps pending requests and emits alerts for transactions whose active
        (stall-excluded) elapsed time exceeds the configured or calibrated timeout.
        """
        if not self._wire_clock_used:
            self._advance_clock(current_time)
        self._last_sweep_active_s = self._active_clock_s

        alerts: List[Alert] = []
        touched: List[Tuple[Tuple[str, int, str, int, int, int], Deque[PendingRequest]]] = []

        for pair, pair_dict in list(self._pending_by_pair.items()):
            if not pair_dict:
                continue
            timeout = self._get_timeout(pair[0], pair[1])
            touched.clear()
            for key, q in pair_dict.items():
                if not q:
                    touched.append((key, q))
                    continue
                active_elapsed = self._active_clock_s - q[0].active_ts
                if active_elapsed <= timeout:
                    if key not in self._multi_popped_keys:
                        break
                    continue
                while q:
                    req = q[0]
                    active_elapsed = self._active_clock_s - req.active_ts
                    if active_elapsed > timeout:
                        q.popleft()
                        self._total_pending -= 1
                        self.stats["timeouts"] += 1
                        if self._check_cooldown("response_timeout", req.client_ip, req.server_ip, current_time):
                            alt = Alert(
                                id=f"alt-fsm-timeout-{int(current_time)}-{uuid.uuid4().hex[:6]}",
                                timestamp=current_time,
                                severity=self.config.alert_severities.get("response_timeout", "high"),  # type: ignore
                                confidence=0.88,
                                risk_score=75.0,
                                engines_triggered=["fsm"],
                                engine_scores={"fsm": 1.0},
                                src_ip=req.client_ip,
                                dst_ip=req.server_ip,
                                unit_id=req.unit_id,
                                function_code=req.function_code,
                                attack_type="unclassified_anomaly",
                                explanation=(
                                    f"Modbus request timed out: no response within {timeout:.2f}s "
                                    f"(active={active_elapsed:.2f}s, TID={req.transaction_id}, FC={req.function_code})."
                                ),
                                evidence=[
                                    "anomaly=response_timeout",
                                    f"transaction_id={req.transaction_id}",
                                    f"pending_duration_s={current_time - req.timestamp:.4f}",
                                    f"active_elapsed_s={active_elapsed:.4f}",
                                    f"timeout_threshold_s={timeout:.2f}",
                                ],
                                status="open",
                            )
                            alerts.append(alt)
                    else:
                        break
                touched.append((key, q))
            for key, q in touched:
                self._remove_or_update_after_pop(key, q, pair)

        return alerts

    def evaluate_packet(self, pkt: ModbusPacket) -> List[Alert]:
        """
        Processes a single ModbusPacket through the FSM.
        Returns a list of Alert contracts if state violations or sequence anomalies are flagged.
        Skips TCP retransmissions and length-inconsistent packets.
        """
        alerts: List[Alert] = []
        now = pkt.timestamp

        if not self._wire_clock_used:
            self._advance_clock(now)

        # Skip retransmissions or length-inconsistent packets for FSM state tracking and replay
        if pkt.is_retransmission or pkt.length_inconsistent:
            return alerts

        # Periodic timeout sweep whenever active clock advances by sweep_interval_active_s
        if (
            self._total_pending > 0
            and (self._active_clock_s - self._last_sweep_active_s) >= self.config.sweep_interval_active_s
        ):
            alerts.extend(self.sweep_timeouts(now))

        flow_key = (pkt.src_ip, pkt.dst_ip)

        if pkt.is_request:
            # 1. Bigram Sequence Validation
            if self.config.enable_bigram_check and flow_key in self.allowed_transitions:
                prev_fc = self.last_fc.get(flow_key)
                if prev_fc is not None and self.transition_counts[flow_key] >= self.config.min_bigram_observations:
                    pair = (prev_fc, pkt.function_code)
                    if pair not in self.allowed_transitions[flow_key]:
                        self.stats["illegal_transitions"] += 1
                        if self._check_cooldown("illegal_transition", pkt.src_ip, pkt.dst_ip, now):
                            alerts.append(
                                Alert(
                                    id=f"alt-fsm-trans-{int(now)}-{uuid.uuid4().hex[:6]}",
                                    timestamp=now,
                                    severity=self.config.alert_severities.get("illegal_transition", "medium"),  # type: ignore
                                    confidence=0.80,
                                    risk_score=60.0,
                                    engines_triggered=["fsm"],
                                    engine_scores={"fsm": 0.85},
                                    src_ip=pkt.src_ip,
                                    dst_ip=pkt.dst_ip,
                                    unit_id=pkt.unit_id,
                                    function_code=pkt.function_code,
                                    attack_type="unclassified_anomaly",
                                    explanation=f"Illegal Function Code transition sequence observed: FC {prev_fc} -> FC {pkt.function_code}.",
                                    evidence=[
                                        "anomaly=illegal_transition",
                                        f"prev_fc={prev_fc}",
                                        f"current_fc={pkt.function_code}",
                                        f"allowed_transitions={sorted(list(self.allowed_transitions[flow_key]))}",
                                    ],
                                    status="open",
                                    is_mock=pkt.is_mock,
                                )
                            )
                self.last_fc[flow_key] = pkt.function_code
                self.transition_counts[flow_key] += 1
            else:
                self.last_fc[flow_key] = pkt.function_code

            # Precompute pending key + active duplicate status for replay arbitration
            txn_key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.unit_id, pkt.transaction_id)
            q = self.pending.get(txn_key)
            is_dup_active = bool(
                q
                and (now > q[0].timestamp)
                and ((self._active_clock_s - q[0].active_ts) <= self._get_timeout(q[0].client_ip, q[0].server_ip))
            )
            payload_sig = self._payload_sig(pkt)

            # 2. Replay Candidate Anomaly Detection
            if self.config.enable_tid_mode_replay:
                tid_mode = self.tid_modes.get(flow_key, "incrementing")
                if tid_mode == "incrementing" and not is_dup_active:
                    seen_map = self.seen_tid_payloads[flow_key]
                    sig_map = self.seen_payload_sigs[flow_key]
                    last_tid = self.last_tid_by_pair.get(flow_key)
                    back_win = self.tid_backward_windows.get(flow_key, 0)
                    is_reset_to_1 = (pkt.transaction_id == 1)

                    tid_repeated = (pkt.transaction_id in seen_map) and (seen_map[pkt.transaction_id] == payload_sig)
                    back_dist = ((last_tid - pkt.transaction_id) % 65536) if last_tid is not None else 0
                    tid_moved_back = (
                        (last_tid is not None)
                        and (not is_reset_to_1)
                        and (back_win < back_dist < self.config.replay_backward_half_space)
                        and (payload_sig in sig_map)
                    )

                    is_alerted = bool(tid_repeated or tid_moved_back)
                    if is_alerted:
                        reason = "tid_repeated" if tid_repeated else "tid_backward"
                        prior_ts = sig_map.get(payload_sig, now)
                        self.stats["replay_candidates"] += 1
                        if self._check_cooldown("replay_candidate", pkt.src_ip, pkt.dst_ip, now):
                            alerts.append(
                                Alert(
                                    id=f"alt-fsm-replay-{int(now)}-{uuid.uuid4().hex[:6]}",
                                    timestamp=now,
                                    severity=self.config.alert_severities.get("replay_candidate", "high"),  # type: ignore
                                    confidence=0.90,
                                    risk_score=80.0,
                                    engines_triggered=["fsm"],
                                    engine_scores={"fsm": 0.95},
                                    src_ip=pkt.src_ip,
                                    dst_ip=pkt.dst_ip,
                                    unit_id=pkt.unit_id,
                                    function_code=pkt.function_code,
                                    attack_type="replay_attack",
                                    explanation=(
                                        f"Replay candidate ({reason}, tid_mode=incrementing): matching request "
                                        f"(TID={pkt.transaction_id}, FC={pkt.function_code}) on incrementing pair."
                                    ),
                                    evidence=[
                                        "anomaly=replay_candidate",
                                        "tid_mode=incrementing",
                                        f"reason={reason}",
                                        f"transaction_id={pkt.transaction_id}",
                                        f"last_tid={last_tid if last_tid is not None else -1}",
                                        f"prior_completed_ts={prior_ts:.6f}",
                                        f"replay_ts={now:.6f}",
                                    ],
                                    status="open",
                                    is_mock=pkt.is_mock,
                                )
                            )

                    # Advance monotonic forward cursor (mod 65536) ONLY if packet was not alerted
                    if not is_alerted:
                        fwd_dist = ((pkt.transaction_id - last_tid) % 65536) if last_tid is not None else 0
                        if (
                            last_tid is None
                            or is_reset_to_1
                            or (0 < fwd_dist <= self.config.replay_forward_step_max)
                        ):
                            self.last_tid_by_pair[flow_key] = pkt.transaction_id
            else:
                req_sig = (
                    pkt.src_ip,
                    pkt.dst_ip,
                    pkt.transaction_id,
                    pkt.unit_id,
                    pkt.function_code,
                    pkt.start_address,
                    pkt.quantity,
                    pkt.payload_len,
                    pkt.mbap_length,
                )
                if req_sig in self.completed_requests:
                    prior_ts = self.completed_requests[req_sig]
                    self.stats["replay_candidates"] += 1
                    if self._check_cooldown("replay_candidate", pkt.src_ip, pkt.dst_ip, now):
                        alerts.append(
                            Alert(
                                id=f"alt-fsm-replay-{int(now)}-{uuid.uuid4().hex[:6]}",
                                timestamp=now,
                                severity=self.config.alert_severities.get("replay_candidate", "high"),  # type: ignore
                                confidence=0.90,
                                risk_score=80.0,
                                engines_triggered=["fsm"],
                                engine_scores={"fsm": 0.95},
                                src_ip=pkt.src_ip,
                                dst_ip=pkt.dst_ip,
                                unit_id=pkt.unit_id,
                                function_code=pkt.function_code,
                                attack_type="replay_attack",
                                explanation=(
                                    f"Replay candidate: byte-identical request (TID={pkt.transaction_id}, FC={pkt.function_code}) "
                                    f"repeated after prior transaction completed at t={prior_ts:.6f}."
                                ),
                                evidence=[
                                    "anomaly=replay_candidate",
                                    f"transaction_id={pkt.transaction_id}",
                                    f"prior_completed_ts={prior_ts:.6f}",
                                    f"replay_ts={now:.6f}",
                                    f"dt_since_completion_s={now - prior_ts:.4f}",
                                ],
                                status="open",
                                is_mock=pkt.is_mock,
                            )
                        )

            # 3. Transaction State Tracking: IDLE -> REQUEST_PENDING
            if is_dup_active:
                existing = q[0]
                self.stats["duplicate_tids"] += 1
                if self._check_cooldown("duplicate_tid", pkt.src_ip, pkt.dst_ip, now):
                    alerts.append(
                        Alert(
                            id=f"alt-fsm-duptid-{int(now)}-{uuid.uuid4().hex[:6]}",
                            timestamp=now,
                            severity=self.config.alert_severities.get("duplicate_tid", "high"),  # type: ignore
                            confidence=0.92,
                            risk_score=80.0,
                            engines_triggered=["fsm"],
                            engine_scores={"fsm": 0.95},
                            src_ip=pkt.src_ip,
                            dst_ip=pkt.dst_ip,
                            unit_id=pkt.unit_id,
                            function_code=pkt.function_code,
                            attack_type="unclassified_anomaly",
                            explanation=f"Duplicate Transaction ID {pkt.transaction_id} re-issued while prior transaction is pending.",
                            evidence=[
                                "anomaly=duplicate_tid",
                                f"transaction_id={pkt.transaction_id}",
                                f"prior_request_ts={existing.timestamp:.6f}",
                                f"current_request_ts={now:.6f}",
                                f"pipeline_depth={len(q)}",
                            ],
                            status="open",
                            is_mock=pkt.is_mock,
                        )
                    )

            # Insert pending transaction
            self._evict_oldest_if_needed()
            new_req = PendingRequest(
                transaction_id=pkt.transaction_id,
                unit_id=pkt.unit_id,
                function_code=pkt.function_code,
                client_ip=pkt.src_ip,
                client_port=pkt.src_port,
                server_ip=pkt.dst_ip,
                server_port=pkt.dst_port,
                timestamp=now,
                active_ts=self._active_clock_s,
                start_address=pkt.start_address,
                quantity=pkt.quantity,
                payload_len=pkt.payload_len,
                mbap_length=pkt.mbap_length,
                payload_sig=payload_sig,
            )
            q = self.pending.get(txn_key)
            if not q:
                q = deque((new_req,))
                self.pending[txn_key] = q
                self._pending_by_pair[(pkt.src_ip, pkt.dst_ip)][txn_key] = q
                order_id = self._next_order_id
                self._next_order_id += 1
                self._key_order[txn_key] = order_id
                if now >= self._max_in_order_ts:
                    self._max_in_order_ts = now
                else:
                    self._out_of_order_ts_keys.add(txn_key)
            else:
                q.append(new_req)
            self._total_pending += 1

        else:
            # Server Response: REQUEST_PENDING -> COMPLETE
            # Client was pkt.dst_ip:pkt.dst_port, server is pkt.src_ip:pkt.src_port
            rev_key = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
            q = self.pending.get(rev_key)

            if not q:
                self.stats["orphan_responses"] += 1
                if self._check_cooldown("orphan_response", pkt.src_ip, pkt.dst_ip, now):
                    alerts.append(
                        Alert(
                            id=f"alt-fsm-orphan-{int(now)}-{uuid.uuid4().hex[:6]}",
                            timestamp=now,
                            severity=self.config.alert_severities.get("orphan_response", "medium"),  # type: ignore
                            confidence=0.85,
                            risk_score=65.0,
                            engines_triggered=["fsm"],
                            engine_scores={"fsm": 0.90},
                            src_ip=pkt.src_ip,
                            dst_ip=pkt.dst_ip,
                            unit_id=pkt.unit_id,
                            function_code=pkt.function_code,
                            attack_type="unclassified_anomaly",
                            explanation=f"Orphan Modbus response: TID {pkt.transaction_id} received without a matching pending request.",
                            evidence=[
                                "anomaly=orphan_response",
                                f"transaction_id={pkt.transaction_id}",
                                f"unit_id={pkt.unit_id}",
                                f"function_code={pkt.function_code}",
                                f"expected_client={pkt.dst_ip}:{pkt.dst_port}",
                                f"response_server={pkt.src_ip}:{pkt.src_port}",
                            ],
                            status="open",
                            is_mock=pkt.is_mock,
                        )
                    )
            else:
                req = q.popleft()
                self._total_pending -= 1
                self._remove_or_update_after_pop(rev_key, q, (req.client_ip, req.server_ip))
                self.stats["completed_transactions"] += 1

                # Record completed request in bounded (< 65536) replay lookback caches
                pair_c = (req.client_ip, req.server_ip)
                req_psig = req.payload_sig if req.payload_sig is not None else (
                    req.unit_id,
                    req.function_code,
                    req.start_address,
                    req.quantity,
                    req.payload_len,
                    req.mbap_length,
                )
                seen_map = self.seen_tid_payloads[pair_c]
                seen_map.pop(req.transaction_id, None)
                seen_map[req.transaction_id] = req_psig
                while len(seen_map) > self.config.replay_window_size:
                    seen_map.popitem(last=False)

                sig_map = self.seen_payload_sigs[pair_c]
                sig_map.pop(req_psig, None)
                sig_map[req_psig] = now
                while len(sig_map) > self.config.replay_window_size:
                    sig_map.popitem(last=False)

                # Maintain legacy completed_requests for optional ablation comparison
                req_sig = (
                    req.client_ip,
                    req.server_ip,
                    req.transaction_id,
                    req.unit_id,
                    req.function_code,
                    req.start_address,
                    req.quantity,
                    req.payload_len,
                    req.mbap_length,
                )
                if len(self.completed_requests) >= 50000:
                    self.completed_requests.popitem(last=False)
                self.completed_requests[req_sig] = now

                # 4. Function Code & Exception Matching
                expected_fc = req.function_code
                actual_fc = pkt.function_code
                is_exception = pkt.is_exception or (actual_fc >= 128)
                fc_match = (actual_fc == expected_fc) or (is_exception and (actual_fc == expected_fc + 128))

                if not fc_match:
                    self.stats["fc_mismatches"] += 1
                    if self._check_cooldown("fc_mismatch", pkt.src_ip, pkt.dst_ip, now):
                        alerts.append(
                            Alert(
                                id=f"alt-fsm-fcmismatch-{int(now)}-{uuid.uuid4().hex[:6]}",
                                timestamp=now,
                                severity=self.config.alert_severities.get("fc_mismatch", "high"),  # type: ignore
                                confidence=0.95,
                                risk_score=85.0,
                                engines_triggered=["fsm"],
                                engine_scores={"fsm": 1.0},
                                src_ip=pkt.src_ip,
                                dst_ip=pkt.dst_ip,
                                unit_id=pkt.unit_id,
                                function_code=actual_fc,
                                attack_type="unclassified_anomaly",
                                explanation=f"Function code mismatch: Response FC {actual_fc} does not match request FC {expected_fc}.",
                                evidence=[
                                    "anomaly=fc_mismatch",
                                    f"request_fc={expected_fc}",
                                    f"response_fc={actual_fc}",
                                    f"is_exception={is_exception}",
                                    f"transaction_id={pkt.transaction_id}",
                                ],
                                status="open",
                                is_mock=pkt.is_mock,
                            )
                        )

        return alerts

    def calibrate_from_packets(
        self,
        packets: Iterable[ModbusPacket],
        k_timeout: float = 2.0,
        wire_timestamps: Optional[Iterable[float]] = None,
    ):
        """
        Calibrates allowed bigram transitions, stall-aware response timeout distributions,
        and per-(master, device) TID incrementality modes from a clean baseline stream.
        """
        wire_stalls: List[Tuple[float, float]] = []
        if wire_timestamps is not None and self.config.enable_stall_aware_timeout:
            high_w: Optional[float] = None
            for wts in wire_timestamps:
                if high_w is None:
                    high_w = wts
                elif wts > high_w:
                    if (wts - high_w) > self.config.stall_gap_threshold_s:
                        wire_stalls.append((high_w, wts))
                    high_w = wts

        adu_stalls: List[Tuple[float, float]] = []
        adu_high: Optional[float] = None
        completed_pairs: List[Tuple[Tuple[str, str], float, float]] = []
        pending_calib: Dict[Tuple[str, int, str, int, int, int], Deque[float]] = defaultdict(deque)
        last_fc_calib: Dict[Tuple[str, str], int] = {}
        prev_tid_calib: Dict[Tuple[str, str], int] = {}
        pairs_seen_this_call: Set[Tuple[str, str]] = set()

        for pkt in packets:
            ts = pkt.timestamp
            if adu_high is None:
                adu_high = ts
            elif ts > adu_high:
                if (
                    wire_timestamps is None
                    and self.config.enable_stall_aware_timeout
                    and (ts - adu_high) > self.config.stall_gap_threshold_s
                ):
                    adu_stalls.append((adu_high, ts))
                adu_high = ts

            if pkt.is_retransmission or pkt.length_inconsistent:
                continue

            flow = (pkt.src_ip, pkt.dst_ip)
            if pkt.is_request:
                prev = last_fc_calib.get(flow)
                if prev is not None:
                    self.allowed_transitions[flow].add((prev, pkt.function_code))
                last_fc_calib[flow] = pkt.function_code

                # Accumulate TID sequence diagnostics per (master, device) within file
                pairs_seen_this_call.add(flow)
                tid_acc = self._tid_calib_accum.get(flow)
                if tid_acc is None:
                    tid_acc = {
                        "n_requests": 0,
                        "transitions": 0,
                        "strict_inc_cnt": 0,
                        "repeat_cnt": 0,
                        "backward_cnt": 0,
                        "reset_to_1_cnt": 0,
                        "max_non_reset_back_gap": 0,
                        "min_tid": pkt.transaction_id,
                        "max_tid": pkt.transaction_id,
                        "unique_tids": set(),
                    }
                    self._tid_calib_accum[flow] = tid_acc
                tid_acc["n_requests"] += 1
                tid_acc["min_tid"] = min(tid_acc["min_tid"], pkt.transaction_id)
                tid_acc["max_tid"] = max(tid_acc["max_tid"], pkt.transaction_id)
                tid_acc["unique_tids"].add(pkt.transaction_id)

                if flow in prev_tid_calib:
                    ptid = prev_tid_calib[flow]
                    mod_fwd = (pkt.transaction_id - ptid) % 65536
                    tid_acc["transitions"] += 1
                    if mod_fwd == 0:
                        tid_acc["repeat_cnt"] += 1
                    elif 0 < mod_fwd < self.config.replay_backward_half_space:
                        tid_acc["strict_inc_cnt"] += 1
                    else:
                        tid_acc["backward_cnt"] += 1
                        if pkt.transaction_id == 1:
                            tid_acc["reset_to_1_cnt"] += 1
                        else:
                            gap = (ptid - pkt.transaction_id) % 65536
                            if gap > tid_acc["max_non_reset_back_gap"]:
                                tid_acc["max_non_reset_back_gap"] = gap
                prev_tid_calib[flow] = pkt.transaction_id

                tkey = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.unit_id, pkt.transaction_id)
                pending_calib[tkey].append(ts)
            else:
                tkey = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
                if pending_calib.get(tkey):
                    req_ts = pending_calib[tkey].popleft()
                    if ts >= req_ts:
                        completed_pairs.append(((pkt.dst_ip, pkt.src_ip), req_ts, ts))

        # Classify TID mode per (master, device) pair across all accumulated calibration data
        for flow in pairs_seen_this_call:
            acc = self._tid_calib_accum[flow]
            share_inc = acc["strict_inc_cnt"] / max(1, acc["transitions"])
            is_inc = (
                acc["n_requests"] >= 2
                and len(acc["unique_tids"]) > 1
                and share_inc >= self.config.tid_incrementing_min_share
            )
            mode = "incrementing" if is_inc else "static"
            self.tid_modes[flow] = mode
            self.tid_backward_windows[flow] = int(acc["max_non_reset_back_gap"])
            self.tid_calibration_stats[flow] = {
                "pair": f"{flow[0]}->{flow[1]}",
                "n_requests": int(acc["n_requests"]),
                "unique_tids": len(acc["unique_tids"]),
                "min_tid": int(acc["min_tid"]),
                "max_tid": int(acc["max_tid"]),
                "transitions": int(acc["transitions"]),
                "strict_inc_cnt": int(acc["strict_inc_cnt"]),
                "share_increasing": round(share_inc, 6),
                "repeat_cnt": int(acc["repeat_cnt"]),
                "backward_cnt": int(acc["backward_cnt"]),
                "reset_to_1_cnt": int(acc["reset_to_1_cnt"]),
                "learned_backward_window": int(acc["max_non_reset_back_gap"]),
                "tid_mode": mode,
            }

        stalls = wire_stalls if wire_timestamps is not None else adu_stalls
        stall_starts = [s[0] for s in stalls]
        stall_ends = [s[1] for s in stalls]

        latencies_per_flow: Dict[Tuple[str, str], List[float]] = defaultdict(list)
        for flow, req_ts, resp_ts in completed_pairs:
            dt = resp_ts - req_ts
            if self.config.enable_stall_aware_timeout and stalls:
                lo = bisect_right(stall_ends, req_ts)
                hi = bisect_left(stall_starts, resp_ts)
                stall_ov = 0.0
                for idx in range(lo, hi):
                    s0, s1 = stalls[idx]
                    ov = min(resp_ts, s1) - max(req_ts, s0)
                    if ov > 0.0:
                        stall_ov += ov
                dt = max(0.0, dt - stall_ov)
            latencies_per_flow[flow].append(dt)

        # Arbitrary minimum response timeout floor = 2.0s (documented in docs/KNOWN_LIMITATIONS.md)
        floor = 2.0
        for flow, lats in latencies_per_flow.items():
            if lats:
                max_lat = max(lats)
                prev_max = self.calibrated_max_active_latency.get(flow, 0.0)
                combined_max = max(prev_max, max_lat)
                self.calibrated_max_active_latency[flow] = combined_max
                timeout = max(floor, float(math.ceil(combined_max * k_timeout)))
                self.calibrated_timeouts[flow] = timeout
