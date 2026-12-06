"""
Unit Tests for L3/L4 Transport Telemetry Anomaly Detector.
Verifies detection of:
- TCP SYN floods (tcp_exhaustion)
- ICMP / ping floods (dos_flooding)
- TCP RST bursts (dos_flooding)
- TCP retransmission surges (dos_flooding)
- Zero false alarms under normal baseline traffic.
"""

import pytest
from backend.detectors.transport_telemetry import (
    TransportTelemetryConfig,
    TransportTelemetryDetector,
)


def test_clean_traffic_zero_alerts():
    """Verify nominal traffic rates produce zero transport alerts."""
    detector = TransportTelemetryDetector()

    # 1 packet per second for 10 seconds: nominal polling
    for i in range(10):
        t = 1000.0 + i * 1.0
        # Normal SYN handshake once at t=1000
        if i == 0:
            alerts = detector.process_tcp_packet(
                timestamp=t,
                src_ip="192.168.1.10",
                dst_ip="192.168.1.50",
                src_port=50201,
                dst_port=502,
                tcp_flags=0x02,  # SYN
            )
            assert len(alerts) == 0
        else:
            alerts = detector.process_tcp_packet(
                timestamp=t,
                src_ip="192.168.1.10",
                dst_ip="192.168.1.50",
                src_port=50201,
                dst_port=502,
                tcp_flags=0x18,  # PSH+ACK
            )
            assert len(alerts) == 0

    # Occasional ICMP ping check (1 every 5s)
    alerts = detector.process_icmp_packet(1005.0, "192.168.1.10", "192.168.1.50")
    assert len(alerts) == 0


def test_syn_flood_detection():
    """Verify volumetric TCP SYN flood triggers tcp_exhaustion alert and observes cooldown."""
    config = TransportTelemetryConfig(
        window_s=1.0,
        syn_flood_rate_threshold=50.0,
        alert_cooldown_s=2.0,
    )
    detector = TransportTelemetryDetector(config=config)

    # Inject 60 SYNs within 0.5s -> 120 SYNs/sec
    emitted = []
    for i in range(60):
        t = 1000.0 + i * 0.008
        alts = detector.process_tcp_packet(
            timestamp=t,
            src_ip="10.0.0.99",
            dst_ip="192.168.1.50",
            src_port=10000 + i,
            dst_port=502,
            tcp_flags=0x02,  # SYN
        )
        emitted.extend(alts)

    # Should emit exactly 1 alert due to cooldown
    assert len(emitted) == 1
    alert = emitted[0]
    assert alert.attack_type == "tcp_exhaustion"
    assert alert.dst_ip == "192.168.1.50"
    assert "target=192.168.1.50:502" in alert.evidence[3]
    assert "syn_rate=" in alert.evidence[0]

    # After cooldown expires (t=1003.0), another flood emits a second alert
    emitted2 = []
    for i in range(60):
        t = 1003.0 + i * 0.008
        alts = detector.process_tcp_packet(
            timestamp=t,
            src_ip="10.0.0.99",
            dst_ip="192.168.1.50",
            src_port=20000 + i,
            dst_port=502,
            tcp_flags=0x02,
        )
        emitted2.extend(alts)

    assert len(emitted2) == 1
    assert emitted2[0].attack_type == "tcp_exhaustion"


def test_icmp_ping_flood_detection():
    """Verify ICMP ping flood triggers dos_flooding alert."""
    config = TransportTelemetryConfig(
        window_s=1.0,
        icmp_flood_rate_threshold=40.0,
    )
    detector = TransportTelemetryDetector(config=config)

    emitted = []
    for i in range(50):
        t = 2000.0 + i * 0.01  # 50 pkts in 0.5s
        alts = detector.process_icmp_packet(
            timestamp=t,
            src_ip="10.0.0.88",
            dst_ip="192.168.1.100",
        )
        emitted.extend(alts)

    assert len(emitted) == 1
    alert = emitted[0]
    assert alert.attack_type == "dos_flooding"
    assert alert.dst_ip == "192.168.1.100"
    assert "icmp_rate=" in alert.evidence[0]


def test_rst_burst_detection():
    """Verify rapid TCP RST spike triggers dos_flooding alert."""
    config = TransportTelemetryConfig(
        window_s=1.0,
        rst_burst_rate_threshold=25.0,
    )
    detector = TransportTelemetryDetector(config=config)

    emitted = []
    for i in range(30):
        t = 3000.0 + i * 0.02
        alts = detector.process_tcp_packet(
            timestamp=t,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.50",
            src_port=50201,
            dst_port=502,
            tcp_flags=0x04,  # RST
        )
        emitted.extend(alts)

    assert len(emitted) == 1
    alert = emitted[0]
    assert alert.attack_type == "dos_flooding"
    assert "rst_rate=" in alert.evidence[0]


def test_retx_burst_detection():
    """Verify high retransmission rate + ratio triggers dos_flooding alert."""
    config = TransportTelemetryConfig(
        window_s=1.0,
        retx_burst_rate_threshold=20.0,
        retx_ratio_threshold=0.50,
    )
    detector = TransportTelemetryDetector(config=config)

    emitted = []
    for i in range(30):
        t = 4000.0 + i * 0.02
        # Retransmitted segment
        alts = detector.process_tcp_packet(
            timestamp=t,
            src_ip="192.168.1.10",
            dst_ip="192.168.1.50",
            src_port=50201,
            dst_port=502,
            tcp_flags=0x18,
            is_retx=True,
        )
        emitted.extend(alts)

    assert len(emitted) == 1
    alert = emitted[0]
    assert alert.attack_type == "dos_flooding"
    assert "retx_rate=" in alert.evidence[0]
    assert "retx_ratio=" in alert.evidence[1]


def test_arp_spoofing_detection():
    """Verify rogue MAC claiming established IP generates critical mitm alert."""
    detector = TransportTelemetryDetector()

    # Normal ARP announcements establish baseline
    als1 = detector.process_arp_packet(
        timestamp=100.0,
        op=2,
        src_mac="00:11:22:33:44:55",
        src_ip="192.168.1.50",
        target_mac="ff:ff:ff:ff:ff:ff",
        target_ip="192.168.1.1",
    )
    assert len(als1) == 0

    # Same MAC sends regular ARP - normal
    als2 = detector.process_arp_packet(
        timestamp=101.0,
        op=1,
        src_mac="00:11:22:33:44:55",
        src_ip="192.168.1.50",
        target_mac="00:00:00:00:00:00",
        target_ip="192.168.1.1",
    )
    assert len(als2) == 0

    # Rogue MAC claims the same IP (ARP Poisoning / Spoofing)
    als3 = detector.process_arp_packet(
        timestamp=102.0,
        op=2,
        src_mac="de:ad:be:ef:00:01",
        src_ip="192.168.1.50",
        target_mac="00:11:22:33:44:00",
        target_ip="192.168.1.1",
    )
    assert len(als3) == 1
    alt = als3[0]
    assert alt.attack_type == "mitm"
    assert alt.severity == "critical"
    assert "rogue_mac=de:ad:be:ef:00:01" in alt.evidence[0]
    assert "established_mac=00:11:22:33:44:55" in alt.evidence[0]


def test_static_arp_profile_ignores_unmonitored_ips():
    """Verify static ARP seeding protects known assets while ignoring unmonitored ephemeral IP churn."""
    detector = TransportTelemetryDetector(
        arp_profile={"172.27.224.70": "00:0C:29:9D:9E:9E"}
    )

    # Unmonitored ephemeral IP (e.g., 172.27.224.99) changing MACs emits 0 alerts
    als1 = detector.process_arp_packet(
        timestamp=100.0,
        op=2,
        src_mac="00:0c:29:61:e9:87",
        src_ip="172.27.224.99",
        target_mac="ff:ff:ff:ff:ff:ff",
        target_ip="172.27.224.70",
    )
    als2 = detector.process_arp_packet(
        timestamp=101.0,
        op=2,
        src_mac="00:0c:29:61:e9:9b",
        src_ip="172.27.224.99",
        target_mac="ff:ff:ff:ff:ff:ff",
        target_ip="172.27.224.70",
    )
    assert len(als1) == 0
    assert len(als2) == 0

    # Spoofing a monitored baseline asset triggers critical mitm immediately even on first seen packet
    als3 = detector.process_arp_packet(
        timestamp=102.0,
        op=2,
        src_mac="00:0c:29:e6:14:0d",
        src_ip="172.27.224.70",
        target_mac="00:80:f4:09:51:3b",
        target_ip="172.27.224.250",
    )
    assert len(als3) == 1
    assert als3[0].attack_type == "mitm"
    assert "established_mac=00:0c:29:9d:9e:9e" in als3[0].evidence[0]
