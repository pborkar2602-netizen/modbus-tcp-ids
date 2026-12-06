"""
L3/L4 Transport Telemetry Anomaly Detector.
Detects volumetric transport floods, connection exhaustion, and channel jamming:
- TCP SYN floods (tcp_exhaustion)
- ICMP / ping floods (dos_flooding)
- TCP RST bursts (dos_flooding)
- TCP retransmission surges (dos_flooding)

Source Citations & Rationale:
- Report §2.4 (p. 5), Slide 7, Dobrády et al. 2026 (TCP resource exhaustion).
- Synopsis §1.1 (p. 4), Table 3 (p. 10), Report §2.1 (p. 4) (DoS flooding).
- Frazão et al. 2020: tcpSYNFloodDDoS, pingFloodDDoS scenarios.
"""

import math
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple

from backend.schemas.contracts import Alert, ModbusPacket


@dataclass
class TransportTelemetryConfig:
    window_s: float = 2.0
    syn_flood_rate_threshold: float = 15.0  # SYNs/sec (calibrated: clean peaks are 0.5-8.5 SYNs/s; real attacks flood at >= 20.0 SYNs/s)
    icmp_flood_rate_threshold: float = 50.0  # ICMP pkts/sec
    rst_burst_rate_threshold: float = math.inf  # Disabled by default; transient socket teardowns emit 100+ RSTs/s
    retx_burst_rate_threshold: float = 30.0  # Retransmissions/sec
    retx_ratio_threshold: float = 0.40  # >= 40% of packets in window are retx
    alert_cooldown_s: float = 5.0


class TransportTelemetryDetector:
    """
    Stateful observer for L3/L4 transport signals across Modbus and OT network links.
    Maintains O(1) sliding windows per target endpoint.
    """

    def __init__(
        self,
        config: Optional[TransportTelemetryConfig] = None,
        arp_profile: Optional[Dict[str, str]] = None,
    ):
        self.config = config or TransportTelemetryConfig()

        # Sliding windows: target -> deque of timestamps
        self._syn_windows: Dict[Tuple[str, int], Deque[float]] = {}
        self._icmp_windows: Dict[str, Deque[float]] = {}
        self._rst_windows: Dict[str, Deque[float]] = {}
        self._retx_windows: Dict[str, Deque[float]] = {}
        self._total_pkt_windows: Dict[str, Deque[float]] = {}

        # ARP binding cache: ip -> established_mac
        # When seeded with a clean baseline arp_profile, strictly protect baseline assets
        # instead of opportunistically learning ephemeral testbed VM MAC churn.
        self._static_arp_mode: bool = arp_profile is not None
        self._ip_to_mac: Dict[str, str] = (
            {ip: mac.lower() for ip, mac in arp_profile.items()} if arp_profile else {}
        )

        # Alert cooldown tracking: (attack_type, target_key) -> last_alert_time
        self._last_alert_time: Dict[Tuple[str, str], float] = {}

    def reset(self) -> None:
        """Reset internal streaming windows between evaluation sessions."""
        self._syn_windows.clear()
        self._icmp_windows.clear()
        self._rst_windows.clear()
        self._retx_windows.clear()
        self._total_pkt_windows.clear()
        self._last_alert_time.clear()

    def evaluate_packet(self, packet: Any) -> List[Alert]:
        """
        Adapts a parsed ModbusPacket to the TCP transport telemetry layer.
        """
        flags = getattr(packet, "tcp_flags", 0x18)  # Default PSH+ACK for established Modbus ADUs
        return self.process_tcp_packet(
            packet.timestamp,
            packet.src_ip,
            packet.dst_ip,
            packet.src_port,
            packet.dst_port,
            flags,
            is_retx=getattr(packet, "is_retransmission", False),
        )

    def _purge_window(self, win: Deque[float], cutoff: float) -> None:
        while win and win[0] < cutoff:
            win.popleft()

    def process_tcp_packet(
        self,
        timestamp: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        tcp_flags: int,
        is_retx: bool = False,
    ) -> List[Alert]:
        """
        Processes a raw TCP packet observation.
        tcp_flags bitmask: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20.
        """
        alerts: List[Alert] = []
        cutoff = timestamp - self.config.window_s

        is_syn = bool(tcp_flags & 0x02)
        is_ack = bool(tcp_flags & 0x10)
        is_rst = bool(tcp_flags & 0x04)

        # Track total TCP packets per destination for ratio calculations
        if dst_ip not in self._total_pkt_windows:
            self._total_pkt_windows[dst_ip] = deque()
        tot_win = self._total_pkt_windows[dst_ip]
        self._purge_window(tot_win, cutoff)
        tot_win.append(timestamp)

        # 1. TCP SYN Flood (pure SYN handshake without ACK)
        if is_syn and not is_ack:
            target_key = (dst_ip, dst_port)
            if target_key not in self._syn_windows:
                self._syn_windows[target_key] = deque()
            syn_win = self._syn_windows[target_key]
            self._purge_window(syn_win, cutoff)
            syn_win.append(timestamp)

            rate = len(syn_win) / self.config.window_s
            if rate >= self.config.syn_flood_rate_threshold:
                cooldown_key = ("tcp_exhaustion", f"{dst_ip}:{dst_port}")
                last_time = self._last_alert_time.get(cooldown_key)
                if last_time is None or (timestamp - last_time) >= self.config.alert_cooldown_s:
                    self._last_alert_time[cooldown_key] = timestamp
                    severity = "critical" if rate >= (self.config.syn_flood_rate_threshold * 2.0) else "high"
                    confidence = min(0.99, 0.85 + 0.14 * (rate / (self.config.syn_flood_rate_threshold * 2.0)))
                    alerts.append(
                        Alert(
                            id=f"alt-synflood-{int(timestamp)}-{uuid.uuid4().hex[:6]}",
                            timestamp=timestamp,
                            severity=severity,
                            confidence=confidence,
                            risk_score=90.0 if severity == "critical" else 80.0,
                            engines_triggered=["rule"],
                            engine_scores={"rule": 1.0},
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            unit_id=1,
                            function_code=1,
                            attack_type="tcp_exhaustion",
                            explanation=(
                                f"Volumetric TCP SYN flood detected targeting port {dst_port}. "
                                f"High rate of unacknowledged SYN frames exhausts connection buffers on industrial endpoint."
                            ),
                            evidence=[
                                f"syn_rate={rate:.1f} pkts/s",
                                f"syn_count={len(syn_win)}",
                                f"window_sec={self.config.window_s}",
                                f"target={dst_ip}:{dst_port}",
                            ],
                            recommended_action="Enable TCP SYN cookies and drop anomalous SYN bursts at upstream OT firewall.",
                            status="open",
                        )
                    )

        # 2. TCP RST Burst
        if is_rst:
            if dst_ip not in self._rst_windows:
                self._rst_windows[dst_ip] = deque()
            rst_win = self._rst_windows[dst_ip]
            self._purge_window(rst_win, cutoff)
            rst_win.append(timestamp)

            rate = len(rst_win) / self.config.window_s
            if rate >= self.config.rst_burst_rate_threshold:
                cooldown_key = ("dos_flooding", f"rst:{dst_ip}")
                last_time = self._last_alert_time.get(cooldown_key)
                if last_time is None or (timestamp - last_time) >= self.config.alert_cooldown_s:
                    self._last_alert_time[cooldown_key] = timestamp
                    alerts.append(
                        Alert(
                            id=f"alt-rstburst-{int(timestamp)}-{uuid.uuid4().hex[:6]}",
                            timestamp=timestamp,
                            severity="medium",
                            confidence=0.88,
                            risk_score=70.0,
                            engines_triggered=["rule"],
                            engine_scores={"rule": 1.0},
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            unit_id=1,
                            function_code=1,
                            attack_type="dos_flooding",
                            explanation=(
                                f"Abnormal burst of TCP RST packets observed towards {dst_ip}. "
                                f"Indicates connection disruption, socket abortion, or port scan activity."
                            ),
                            evidence=[
                                f"rst_rate={rate:.1f} pkts/s",
                                f"rst_count={len(rst_win)}",
                                f"window_sec={self.config.window_s}",
                                f"target={dst_ip}",
                            ],
                            recommended_action="Inspect source host for port scanning, TCP connection resets, or abnormal client crashes.",
                            status="open",
                        )
                    )

        # 3. TCP Retransmission Burst
        if is_retx:
            if dst_ip not in self._retx_windows:
                self._retx_windows[dst_ip] = deque()
            retx_win = self._retx_windows[dst_ip]
            self._purge_window(retx_win, cutoff)
            retx_win.append(timestamp)

            retx_rate = len(retx_win) / self.config.window_s
            total_in_win = max(1, len(tot_win))
            retx_ratio = len(retx_win) / total_in_win

            if (
                retx_rate >= self.config.retx_burst_rate_threshold
                and retx_ratio >= self.config.retx_ratio_threshold
            ):
                cooldown_key = ("dos_flooding", f"retx:{dst_ip}")
                last_time = self._last_alert_time.get(cooldown_key)
                if last_time is None or (timestamp - last_time) >= self.config.alert_cooldown_s:
                    self._last_alert_time[cooldown_key] = timestamp
                    alerts.append(
                        Alert(
                            id=f"alt-retxburst-{int(timestamp)}-{uuid.uuid4().hex[:6]}",
                            timestamp=timestamp,
                            severity="medium",
                            confidence=0.85,
                            risk_score=65.0,
                            engines_triggered=["rule"],
                            engine_scores={"rule": 1.0},
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            unit_id=1,
                            function_code=1,
                            attack_type="dos_flooding",
                            explanation=(
                                f"High-density TCP retransmission burst detected towards {dst_ip}. "
                                f"Severe packet loss or collision suggests transport-layer flooding or link degradation."
                            ),
                            evidence=[
                                f"retx_rate={retx_rate:.1f} pkts/s",
                                f"retx_ratio={retx_ratio:.2%}",
                                f"retx_count={len(retx_win)}",
                                f"window_sec={self.config.window_s}",
                                f"target={dst_ip}",
                            ],
                            recommended_action="Check network switch port statistics for duplex mismatches, buffer overruns, or interference.",
                            status="open",
                        )
                    )

        return alerts

    def process_icmp_packet(
        self,
        timestamp: float,
        src_ip: str,
        dst_ip: str,
    ) -> List[Alert]:
        """Processes an ICMP packet observation (IP protocol 1)."""
        alerts: List[Alert] = []
        cutoff = timestamp - self.config.window_s

        if dst_ip not in self._icmp_windows:
            self._icmp_windows[dst_ip] = deque()
        icmp_win = self._icmp_windows[dst_ip]
        self._purge_window(icmp_win, cutoff)
        icmp_win.append(timestamp)

        rate = len(icmp_win) / self.config.window_s
        if rate >= self.config.icmp_flood_rate_threshold:
            cooldown_key = ("dos_flooding", f"icmp:{dst_ip}")
            last_time = self._last_alert_time.get(cooldown_key)
            if last_time is None or (timestamp - last_time) >= self.config.alert_cooldown_s:
                self._last_alert_time[cooldown_key] = timestamp
                severity = "critical" if rate >= (self.config.icmp_flood_rate_threshold * 2.0) else "high"
                alerts.append(
                    Alert(
                        id=f"alt-icmpflood-{int(timestamp)}-{uuid.uuid4().hex[:6]}",
                        timestamp=timestamp,
                        severity=severity,
                        confidence=0.96,
                        risk_score=85.0,
                        engines_triggered=["rule"],
                        engine_scores={"rule": 1.0},
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        unit_id=1,
                        function_code=1,
                        attack_type="dos_flooding",
                        explanation=(
                            f"Volumetric ICMP ping flood detected targeting industrial host {dst_ip}. "
                            f"Link saturation prevents critical Modbus polling from reaching devices."
                        ),
                        evidence=[
                            f"icmp_rate={rate:.1f} pkts/s",
                            f"icmp_count={len(icmp_win)}",
                            f"window_sec={self.config.window_s}",
                            f"target={dst_ip}",
                        ],
                        recommended_action="Rate-limit or block inbound ICMP echo requests on OT network perimeter switches.",
                        status="open",
                    )
                )

        return alerts

    def process_arp_packet(
        self,
        timestamp: float,
        op: int,
        src_mac: str,
        src_ip: str,
        target_mac: str,
        target_ip: str,
    ) -> List[Alert]:
        """
        Processes an ARP packet observation (Request or Reply).
        Detects rogue MAC address conflicts claiming previously established IP bindings (ARP spoofing / MITM).
        """
        if src_ip in ("0.0.0.0", "255.255.255.255", "") or not src_mac:
            return []

        alerts: List[Alert] = []
        existing_mac = self._ip_to_mac.get(src_ip)
        if existing_mac is not None and existing_mac.lower() != src_mac.lower():
            # Conflict detected: rogue MAC claiming established IP
            cooldown_key = ("mitm", src_ip)
            last_ts = self._last_alert_time.get(cooldown_key)
            if last_ts is None or (timestamp - last_ts) >= self.config.alert_cooldown_s:
                self._last_alert_time[cooldown_key] = timestamp
                alerts.append(
                    Alert(
                        id=f"alt-arpconflict-{int(timestamp)}-{uuid.uuid4().hex[:6]}",
                        timestamp=timestamp,
                        severity="critical",
                        confidence=0.99,
                        risk_score=95.0,
                        engines_triggered=["rule"],
                        engine_scores={"rule": 1.0},
                        src_ip=src_ip,
                        dst_ip=target_ip if target_ip else src_ip,
                        unit_id=1,
                        function_code=1,
                        attack_type="mitm",
                        explanation=(
                            f"ARP poisoning / Man-in-the-Middle attack detected: rogue MAC address {src_mac} "
                            f"claimed IP {src_ip} which was previously bound to legitimate hardware address {existing_mac}."
                        ),
                        evidence=[
                            f"arp_conflict: ip={src_ip}, rogue_mac={src_mac}, established_mac={existing_mac}, op={op}",
                            f"target_ip={target_ip}",
                        ],
                        recommended_action="Isolate rogue MAC port on managed switch and enforce dynamic ARP inspection (DAI).",
                        status="open",
                    )
                )
        elif not self._static_arp_mode and existing_mac is None:
            self._ip_to_mac[src_ip] = src_mac.lower()

        return alerts
