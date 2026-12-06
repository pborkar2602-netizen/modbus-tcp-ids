"""
Unsupervised Machine Learning Anomaly Detection Engine for Modbus/SCADA Systems.
Combines:
1) Discrete Markov Chain sequence transition likelihood model for detecting out-of-order,
   injected, or replayed Modbus function code & register polling transitions.
2) Continuous statistical / timing residual anomaly detector for detecting inter-arrival
   bursts, anomalous turnaround latency, and out-of-band physical jumps.
"""

from __future__ import annotations

import math
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from backend.ml.feature_extractor import ModbusFeatureVector, StreamingFeatureExtractor
from backend.schemas.contracts import Alert, DetectionEngine


@dataclass
class MarkovSequenceModel:
    """
    Discrete First-Order Markov Transition Model for Modbus request states.
    State representation: (function_code, unit_id, start_address, quantity).
    Computes smoothed transition probabilities and identifies anomalous sequence transitions.
    """
    smoothing_alpha: float = 1e-4

    # Observed transition counts: (state_from, state_to) -> count
    _transitions: Dict[Tuple[int, int, int, int], Dict[Tuple[int, int, int, int], int]] = field(
        default_factory=lambda: defaultdict(lambda: defaultdict(int))
    )
    # Total outbound counts per source state: state_from -> total
    _outbound_totals: Dict[Tuple[int, int, int, int], int] = field(
        default_factory=lambda: defaultdict(int)
    )
    # Global set of known states
    _known_states: Set[Tuple[int, int, int, int]] = field(default_factory=set)

    def train_transition(
        self,
        state_from: Tuple[int, int, int, int],
        state_to: Tuple[int, int, int, int],
        count: int = 1,
    ) -> None:
        """Incrementally fit observed transition on clean baseline data."""
        self._transitions[state_from][state_to] += count
        self._outbound_totals[state_from] += count
        self._known_states.add(state_from)
        self._known_states.add(state_to)

    def is_known_transition(
        self,
        state_from: Tuple[int, int, int, int],
        state_to: Tuple[int, int, int, int],
    ) -> bool:
        """Check if transition occurred in clean baseline."""
        return self._transitions.get(state_from, {}).get(state_to, 0) > 0

    def score_transition(
        self,
        state_from: Optional[Tuple[int, int, int, int]],
        state_to: Tuple[int, int, int, int],
    ) -> Tuple[float, str]:
        """
        Calculates anomaly score in [0.0, 1.0] and diagnostic evidence string.
        Unseen states or transitions yield high anomaly scores (>= 0.85).
        """
        if not self._known_states:
            return 0.0, "uninitialized_markov_baseline"

        # Check novel state
        if state_to not in self._known_states:
            fc, uid, addr, qty = state_to
            return 0.95, f"novel_markov_state(fc={fc},unit={uid},addr={addr},qty={qty})"

        if state_from is None:
            # First transaction in session - normal
            return 0.0, "initial_state"

        if state_from not in self._known_states:
            return 0.90, f"unseen_prior_state={state_from}"

        # Evaluate transition probability
        outbound = self._outbound_totals.get(state_from, 0)
        c_trans = self._transitions.get(state_from, {}).get(state_to, 0)

        vocab_size = max(1, len(self._known_states))
        prob = (c_trans + self.smoothing_alpha) / (outbound + self.smoothing_alpha * vocab_size)

        if c_trans == 0:
            return 0.88, f"unseen_sequence_transition({state_from}->{state_to},prob={prob:.1e})"

        # Known transition: map probability to low anomaly score
        # Even rare transitions in clean baseline receive score < 0.40
        nll = -math.log(max(1e-12, prob))
        max_clean_nll = 10.0
        norm_score = min(0.40, (nll / max_clean_nll) * 0.40)
        return norm_score, f"known_sequence_transition(p={prob:.3f})"

    def serialize(self) -> Dict[str, Any]:
        """Serialize transition matrix for caching and evaluation bundles."""
        return {
            "smoothing_alpha": self.smoothing_alpha,
            "transitions": {
                f"{k[0]}:{k[1]}:{k[2]}:{k[3]}": {
                    f"{tk[0]}:{tk[1]}:{tk[2]}:{tk[3]}": cnt
                    for tk, cnt in t_dict.items()
                }
                for k, t_dict in self._transitions.items()
            },
            "outbound_totals": {
                f"{k[0]}:{k[1]}:{k[2]}:{k[3]}": cnt
                for k, cnt in self._outbound_totals.items()
            },
            "known_states": [
                list(s) for s in sorted(self._known_states)
            ],
        }

    @classmethod
    def deserialize(cls, data: Dict[str, Any]) -> "MarkovSequenceModel":
        """Reconstruct model from serialized dictionary."""
        model = cls(smoothing_alpha=float(data.get("smoothing_alpha", 1e-4)))
        for s_from_str, targets in data.get("transitions", {}).items():
            sf = tuple(int(x) for x in s_from_str.split(":"))  # type: ignore
            for s_to_str, cnt in targets.items():
                st = tuple(int(x) for x in s_to_str.split(":"))  # type: ignore
                model._transitions[sf][st] = int(cnt)  # type: ignore
        for s_str, cnt in data.get("outbound_totals", {}).items():
            s = tuple(int(x) for x in s_str.split(":"))  # type: ignore
            model._outbound_totals[s] = int(cnt)  # type: ignore
        for s_list in data.get("known_states", []):
            model._known_states.add(tuple(int(x) for x in s_list))  # type: ignore
        return model


@dataclass
class TimingProcessIsolationModel:
    """
    Continuous anomaly scorer for inter-arrival timing and RTT residuals.
    Maintains robust online statistics (Welford running mean/variance) per flow.
    """
    min_samples: int = 15
    z_threshold: float = 3.5

    # Flow stats: flow_key -> (n, mean, M2)
    _inter_arrival_stats: Dict[Tuple[str, str, int], Tuple[int, float, float]] = field(
        default_factory=dict
    )
    _rtt_stats: Dict[Tuple[str, str, int], Tuple[int, float, float]] = field(
        default_factory=dict
    )

    def _update_welford(
        self, stats: Tuple[int, float, float], x: float
    ) -> Tuple[int, float, float]:
        n, mean, M2 = stats
        n += 1
        delta = x - mean
        mean += delta / n
        delta2 = x - mean
        M2 += delta * delta2
        return n, mean, M2

    def score_vector(
        self, fv: ModbusFeatureVector
    ) -> Tuple[float, List[str]]:
        """
        Evaluates temporal feature vector against rolling flow statistics.
        Returns anomaly score in [0.0, 1.0] and list of evidence strings.
        """
        flow_key = (fv.src_ip, fv.dst_ip, fv.unit_id, fv.function_code)
        evidence: List[str] = []
        max_score = 0.0

        if fv.is_request and fv.inter_arrival_s > 0.0:
            stats = self._inter_arrival_stats.get(flow_key)
            if stats is not None and stats[0] >= self.min_samples:
                n, mean, M2 = stats
                variance = M2 / (n - 1) if n > 1 else 0.0
                std = math.sqrt(max(1e-4, variance))
                # Inter-arrival burst: arrival is orders-of-magnitude faster than calibrated polling
                is_burst = fv.inter_arrival_s < 0.20 * mean and fv.inter_arrival_s < 0.05
                if is_burst:
                    score = min(0.95, 0.70 + 0.25 * (1.0 - fv.inter_arrival_s / max(0.001, mean)))
                    max_score = max(max_score, score)
                    evidence.append(
                        f"inter_arrival_burst(delta={fv.inter_arrival_s:.4f}s,mu={mean:.4f}s)"
                    )
            # Update running stats (only update with non-burst intervals to keep baseline clean)
            if stats is None:
                self._inter_arrival_stats[flow_key] = (1, fv.inter_arrival_s, 0.0)
            elif fv.inter_arrival_s >= 0.20 * stats[1]:
                self._inter_arrival_stats[flow_key] = self._update_welford(stats, fv.inter_arrival_s)

        if not fv.is_request and fv.rtt_s is not None:
            stats = self._rtt_stats.get(flow_key)
            if stats is not None and stats[0] >= self.min_samples:
                n, mean, M2 = stats
                variance = M2 / (n - 1) if n > 1 else 0.0
                std = math.sqrt(max(1e-4, variance))
                z = abs(fv.rtt_s - mean) / std
                if z >= 5.0 and abs(fv.rtt_s - mean) > 0.50:
                    score = min(0.95, 0.60 + (z - 5.0) * 0.05)
                    max_score = max(max_score, score)
                    evidence.append(
                        f"rtt_residual_anomaly(rtt={fv.rtt_s*1000.0:.2f}ms,mu={mean*1000.0:.2f}ms,z={z:.1f})"
                    )
            # Update running stats
            if stats is None:
                self._rtt_stats[flow_key] = (1, fv.rtt_s, 0.0)
            elif abs(fv.rtt_s - stats[1]) < 0.50:
                self._rtt_stats[flow_key] = self._update_welford(stats, fv.rtt_s)

        return max_score, evidence


@dataclass
class MLEngineConfig:
    anomaly_threshold: float = 0.80
    alert_cooldown_s: float = 5.0
    weight_sequence: float = 1.00
    weight_timing: float = 0.00


class UnsupervisedMLEngine:
    """
    Composite Unsupervised Machine Learning Anomaly Detection Engine.
    Fuses Markov sequence transition likelihood with continuous statistical timing metrics.
    """

    def __init__(
        self,
        config: Optional[MLEngineConfig] = None,
        markov_model: Optional[MarkovSequenceModel] = None,
    ):
        self.config = config or MLEngineConfig()
        self.markov_model = markov_model or MarkovSequenceModel()
        self.timing_model = TimingProcessIsolationModel()
        self.extractor = StreamingFeatureExtractor()

        # Cooldown per (dst_ip, alert_key) -> last_alert_time
        self._last_alert_time: Dict[Tuple[str, str], float] = {}

    def reset(self) -> None:
        """Reset internal streaming states between PCAPs."""
        self.extractor.reset()
        self._last_alert_time.clear()

    def process_packet(self, pkt: Any) -> List[Alert]:
        """
        Process a ModbusPacket or FastPkt and return alerts if composite ML anomaly exceeds threshold.
        """
        fv = self.extractor.process_packet(pkt)
        if not fv.is_request:
            if self.config.weight_timing > 0.0:
                timing_score, timing_ev = self.timing_model.score_vector(fv)
                if timing_score >= self.config.anomaly_threshold and timing_ev:
                    return self._emit_alert(fv, timing_score, timing_ev, "unclassified_anomaly")
            return []

        seq_score, seq_ev = self.markov_model.score_transition(fv.prev_state_key, fv.state_key)
        timing_score = 0.0
        timing_ev: List[str] = []
        if self.config.weight_timing > 0.0:
            timing_score, timing_ev = self.timing_model.score_vector(fv)

        composite_score = max(seq_score, timing_score)

        all_evidence = []
        if seq_score >= 0.80:
            all_evidence.append(seq_ev)
        if timing_ev:
            all_evidence.extend(timing_ev)

        if composite_score >= self.config.anomaly_threshold and all_evidence:
            attack_type = "replay_attack" if "burst" in " ".join(all_evidence) else "unclassified_anomaly"
            if "novel_markov_state" in seq_ev or "unseen_sequence" in seq_ev:
                attack_type = "function_code_misuse" if fv.function_code not in (1, 2, 3, 4, 5, 6, 15, 16) else "unclassified_anomaly"
            return self._emit_alert(fv, composite_score, all_evidence, attack_type)

        return []

    def _emit_alert(
        self,
        fv: ModbusFeatureVector,
        score: float,
        evidence: List[str],
        attack_type: str,
    ) -> List[Alert]:
        cooldown_key = (fv.dst_ip, attack_type)
        last_ts = self._last_alert_time.get(cooldown_key)
        if last_ts is not None and (fv.timestamp - last_ts) < self.config.alert_cooldown_s:
            return []

        self._last_alert_time[cooldown_key] = fv.timestamp

        severity = "high" if score >= 0.90 else "medium"
        alert = Alert(
            id=str(uuid.uuid4()),
            timestamp=fv.timestamp,
            severity=severity,
            confidence=round(score, 3),
            risk_score=round(score * 85.0, 1),
            engines_triggered=["ml"],
            src_ip=fv.src_ip,
            dst_ip=fv.dst_ip,
            unit_id=fv.unit_id,
            function_code=fv.function_code,
            attack_type=attack_type,  # type: ignore
            explanation="Unsupervised ML engine flagged anomalous sequence transition or timing residual.",
            evidence=evidence + [f"ml_composite_score={score:.3f}"],
            recommended_action="Inspect source host polling state machine and register target integrity.",
            engine_scores={"ml": round(score, 3)},
        )
        return [alert]
