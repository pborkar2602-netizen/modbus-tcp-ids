"""
Hybrid Detection Pipeline: Unified Real-Time Fusion of Syntactic, State,
Transport Telemetry, and Physical Invariant Engines.

Combines:
1) ModbusRuleEngine: Syntactic structure, unauthorized functions/ranges, burst writes.
2) ModbusFSMEngine: Bidirectional request-response pairing, sequence FSM, timeout/stall detection.
3) TransportTelemetryDetector: L3/L4 transport exhaustion, SYN floods, ICMP ping floods.
4) CrossRegisterInvariantMonitor: Unsupervised cross-register algebraic relations, slew rates, causal laws.
5) IncidentCorrelator: Multi-signal confirmation, burst temporal clustering, host pause suppression.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from backend.detectors.cross_register_monitor import (
    CrossRegisterInvariantMonitor,
    CrossRegisterMonitorConfig,
)
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.detectors.incident_correlator import (
    IncidentCorrelator,
    IncidentCorrelatorConfig,
    filter_host_pause_coincidences,
)
from backend.detectors.rule_config import RuleEngineConfig
from backend.detectors.rule_engine import ModbusRuleEngine
from backend.detectors.transport_telemetry import (
    TransportTelemetryConfig,
    TransportTelemetryDetector,
)
from backend.ml.invariant_miner import (
    AutomatedInvariantMiner,
    InvariantProfile,
    PairwiseRelationInvariant,
)
from backend.parser.assembler import _parse_global_header, stream_pcap
from backend.profiler.profiler import DeviceProfile, build_device_profiles
from backend.schemas.contracts import Alert, ModbusPacket


@dataclass
class PipelineStats:
    total_packets: int = 0
    modbus_adus: int = 0
    rule_alerts: int = 0
    fsm_alerts: int = 0
    telemetry_alerts: int = 0
    invariant_alerts: int = 0
    raw_alerts_total: int = 0
    confirmed_incidents: int = 0
    runtime_s: float = 0.0
    alerts_by_type: Dict[str, int] = field(default_factory=lambda: defaultdict(int))


@dataclass
class PipelineResult:
    stats: PipelineStats
    raw_alerts: List[Alert] = field(default_factory=list)
    confirmed_alerts: List[Alert] = field(default_factory=list)
    detected: bool = False


class HybridDetectionPipeline:
    """
    Unified streaming inspection pipeline executing all 4 detection engines
    with temporal incident correlation and physical invariant monitoring.
    """

    def __init__(
        self,
        rule_profiles: Optional[Dict[str, DeviceProfile]] = None,
        rule_config: Optional[RuleEngineConfig] = None,
        fsm_config: Optional[FSMConfig] = None,
        telemetry_config: Optional[TransportTelemetryConfig] = None,
        invariant_profiles: Optional[Dict[int, InvariantProfile]] = None,
        invariant_config: Optional[CrossRegisterMonitorConfig] = None,
        correlator_config: Optional[IncidentCorrelatorConfig] = None,
    ):
        self.rule_profiles = rule_profiles or {}
        self.rule_engine = ModbusRuleEngine(profiles=self.rule_profiles, config=rule_config)
        self.fsm_engine = ModbusFSMEngine(config=fsm_config or FSMConfig(enable_stall_aware_timeout=True))
        self.telemetry_detector = TransportTelemetryDetector(config=telemetry_config)
        self.invariant_monitor = CrossRegisterInvariantMonitor(
            profiles=invariant_profiles or {},
            config=invariant_config or CrossRegisterMonitorConfig(),
        )
        self.correlator = IncidentCorrelator(config=correlator_config)

        # Pipeline streaming stats
        self.stats = PipelineStats()
        self.raw_alerts: List[Alert] = []
        self.confirmed_alerts: List[Alert] = []

    def set_invariant_profiles(self, profiles: Dict[int, InvariantProfile]) -> None:
        """Update or install mined cross-register & physical invariant profiles."""
        self.invariant_monitor.profiles = profiles

    def set_cross_ied_invariants(self, invariants: List[PairwiseRelationInvariant]) -> None:
        """Update or install mined cross-IED affine / physical invariants."""
        self.invariant_monitor.set_cross_ied_invariants(invariants)

    def set_device_profiles(self, profiles: Dict[str, DeviceProfile]) -> None:
        """Update or install syntactic baseline device profiles."""
        self.rule_engine.profiles = profiles

    def calibrate_from_packets(self, packets: List[ModbusPacket]) -> None:
        """
        Unsupervised calibration from a clean packet stream:
        1. Mines device profiles for syntactic rules.
        2. Calibrates FSM transition graphs, timeouts, and TID sequence modes.
        3. Mines physical invariants (univariate bounds, pairwise relations, causal laws).
        """
        # 1. Device profiles for Rules
        self.rule_profiles = build_device_profiles(packets)
        self.rule_engine.profiles = self.rule_profiles

        # 2. FSM calibration
        self.fsm_engine.calibrate_from_packets(packets)

        # 3. Per-device physical & cross-IED invariant mining
        miner = AutomatedInvariantMiner(min_samples=10)
        by_dev = miner.mine_by_device_from_packets(packets)
        merged_profiles: Dict[Any, InvariantProfile] = dict(by_dev)
        uid_counts: Dict[int, List[InvariantProfile]] = defaultdict(list)
        for (_, uid), prof in by_dev.items():
            uid_counts[uid].append(prof)
        for uid, plist in uid_counts.items():
            if len(plist) == 1:
                merged_profiles[uid] = plist[0]
        self.invariant_monitor.profiles = merged_profiles
        self.set_cross_ied_invariants(miner.mine_cross_ied_invariants(packets))

    def evaluate_packet(self, packet: ModbusPacket, correlate: bool = True) -> List[Alert]:
        """
        Processes a single Modbus ADU / packet across all 4 detection engines.
        Returns newly generated raw alerts for this packet.
        """
        self.stats.total_packets += 1
        if packet.function_code is not None:
            self.stats.modbus_adus += 1

        new_alerts: List[Alert] = []

        # 1. Rule Engine
        r_als = self.rule_engine.evaluate_packet(packet)
        if r_als:
            self.stats.rule_alerts += len(r_als)
            new_alerts.extend(r_als)

        # 2. FSM Engine (update wire clock before evaluating)
        self.fsm_engine.observe_wire_timestamp(packet.timestamp)
        f_als = self.fsm_engine.evaluate_packet(packet)
        if f_als:
            self.stats.fsm_alerts += len(f_als)
            new_alerts.extend(f_als)

        # 3. Transport Telemetry
        t_als = self.telemetry_detector.evaluate_packet(packet)
        if t_als:
            self.stats.telemetry_alerts += len(t_als)
            new_alerts.extend(t_als)

        # 4. Cross-Register & Physical Invariant Monitor
        i_als = self.invariant_monitor.evaluate_packet(packet)
        if i_als:
            self.stats.invariant_alerts += len(i_als)
            new_alerts.extend(i_als)

        if new_alerts:
            self.stats.raw_alerts_total += len(new_alerts)
            for al in new_alerts:
                self.stats.alerts_by_type[al.attack_type] += 1
                self.raw_alerts.append(al)
                if correlate:
                    confirmed = self.correlator.process_alert(al)
                    if confirmed:
                        self.confirmed_alerts.extend(confirmed)
                        self.stats.confirmed_incidents += len(confirmed)

        return new_alerts

    def _scan_transport_frames(self, pcap_path: str, max_packets: Optional[int] = None) -> List[Alert]:
        """
        Scans raw Ethernet/IP frames from PCAP to observe transport-layer anomalies
        (ICMP floods, SYN floods, ARP spoofing) that operate below or outside established Modbus ADUs.
        """
        alerts: List[Alert] = []
        if not os.path.exists(pcap_path) or os.path.getsize(pcap_path) < 24:
            return alerts

        try:
            with open(pcap_path, "rb") as f:
                hdr = f.read(24)
                endian, time_divisor = _parse_global_header(hdr)
                u_rec = struct.Struct(f"{endian}IIII").unpack
                u_h = struct.Struct("!H").unpack_from
                u_hh = struct.Struct("!HH").unpack_from

                pkt_idx = 0
                while True:
                    if max_packets is not None and pkt_idx >= max_packets:
                        break
                    pkt_hdr = f.read(16)
                    if len(pkt_hdr) < 16:
                        break
                    sec, frac, inc_len, orig_len = u_rec(pkt_hdr)
                    data = f.read(inc_len)
                    if len(data) < inc_len:
                        break
                    pkt_idx += 1
                    ts = float(sec) + (float(frac) / time_divisor)

                    if inc_len < 14:
                        continue
                    eth_type = u_h(data, 12)[0]
                    io = 14
                    while eth_type in (0x8100, 0x88A8) and io + 4 <= inc_len:
                        eth_type = u_h(data, io + 2)[0]
                        io += 4

                    # ARP
                    if eth_type == 0x0806 and io + 28 <= inc_len:
                        op = u_h(data, io + 6)[0]
                        smac = data[io + 8 : io + 14].hex(":")
                        sip = socket.inet_ntoa(data[io + 14 : io + 18])
                        tmac = data[io + 18 : io + 24].hex(":")
                        tip = socket.inet_ntoa(data[io + 24 : io + 28])
                        a_als = self.telemetry_detector.process_arp_packet(ts, op, smac, sip, tmac, tip)
                        if a_als:
                            alerts.extend(a_als)
                        continue

                    # IPv4
                    if eth_type == 0x0800 and io + 20 <= inc_len:
                        proto = data[io + 9]
                        ihl = (data[io] & 0x0F) * 4
                        sip = socket.inet_ntoa(data[io + 12 : io + 16])
                        dip = socket.inet_ntoa(data[io + 16 : io + 20])

                        # ICMP
                        if proto == 1:
                            i_als = self.telemetry_detector.process_icmp_packet(ts, sip, dip)
                            if i_als:
                                alerts.extend(i_als)
                            continue

                        # TCP transport telemetry
                        if proto == 6 and io + ihl + 20 <= inc_len:
                            to = io + ihl
                            sp, dp = u_hh(data, to)
                            tcp_flags = data[to + 13]
                            if sp == 502 or dp == 502:
                                t_als = self.telemetry_detector.process_tcp_packet(ts, sip, dip, sp, dp, tcp_flags)
                                if t_als:
                                    alerts.extend(t_als)
        except Exception:
            pass

        return alerts

    def process_pcap(self, pcap_path: str, max_packets: Optional[int] = None) -> PipelineResult:
        """
        Streams a complete PCAP file through the pipeline.
        Returns a PipelineResult with comprehensive metrics and confirmed incidents.
        """
        t0 = time.time()

        # Phase 1: Fast raw transport scan (catches ICMP floods, SYN floods, ARP spoofing)
        trans_alerts = self._scan_transport_frames(pcap_path, max_packets=max_packets)
        if trans_alerts:
            self.stats.telemetry_alerts += len(trans_alerts)
            self.stats.raw_alerts_total += len(trans_alerts)
            for al in trans_alerts:
                self.stats.alerts_by_type[al.attack_type] += 1
                self.raw_alerts.append(al)

        # Phase 2: Modbus TCP ADU reassembly & multi-engine inspection
        for idx, packet in enumerate(stream_pcap(pcap_path)):
            if max_packets is not None and idx >= max_packets:
                break
            self.evaluate_packet(packet, correlate=False)

        # Chronological correlation across all combined L3/L4 and L7 alerts
        self.raw_alerts.sort(key=lambda a: a.timestamp)
        self.correlator.reset()
        self.confirmed_alerts.clear()
        self.stats.confirmed_incidents = 0
        for al in self.raw_alerts:
            confirmed = self.correlator.process_alert(al)
            if confirmed:
                self.confirmed_alerts.extend(confirmed)
                self.stats.confirmed_incidents += len(confirmed)

        self.stats.runtime_s = round(time.time() - t0, 3)

        detected = bool(self.stats.confirmed_incidents > 0)
        return PipelineResult(
            stats=self.stats,
            raw_alerts=self.raw_alerts,
            confirmed_alerts=self.confirmed_alerts,
            detected=detected,
        )

    def reset(self) -> None:
        """Reset internal streaming states between sessions."""
        self.rule_engine.reset()
        self.fsm_engine.reset()
        self.telemetry_detector.reset()
        self.invariant_monitor.reset()
        self.correlator.reset()
        self.stats = PipelineStats()
        self.raw_alerts.clear()
        self.confirmed_alerts.clear()
