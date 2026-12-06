"""
Deterministic Modbus Security Knowledge Base & MITRE ATT&CK for ICS Mapper.

Maps normalized Alert classifications, protocol rule violations, FSM state faults,
physical invariants, and CUSUM residuals into structured forensic context,
MITRE ATT&CK for ICS technique IDs, and OT-safe surgical containment guidance.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List

from backend.mitigation.quarantine_gateway import QuarantinePolicy
from backend.schemas.contracts import Alert, AttackType


@dataclass(frozen=True)
class KBEnrichment:
    attack_type: str
    mitre_ics_id: str
    mitre_ics_tactic: str
    mitre_ics_technique: str
    protocol_forensic_summary: str
    recommended_policy: QuarantinePolicy
    remediation_steps: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


_KNOWLEDGE_CATALOG: Dict[AttackType, KBEnrichment] = {
    "device_spoofing": KBEnrichment(
        attack_type="device_spoofing",
        mitre_ics_id="T0855",
        mitre_ics_tactic="Impair Process Control",
        mitre_ics_technique="Unauthorized Command Message",
        protocol_forensic_summary=(
            "Traffic originates from an unauthorized master IP outside the baseline SCADA/HMI allowlist (Rule R1) "
            "or exhibits forged Unit ID ownership."
        ),
        recommended_policy="FULL_HOST_QUARANTINE",
        remediation_steps=[
            "Verify whether source IP corresponds to a rogue workstation or authorized engineering maintenance lap.",
            "Apply FULL_HOST_QUARANTINE if source IP is absent from protected IED allowlist.",
            "Audit switch port MAC bindings (802.1X / static ARP) on port 502 VLAN.",
        ],
    ),
    "register_probing": KBEnrichment(
        attack_type="register_probing",
        mitre_ics_id="T0846",
        mitre_ics_tactic="Discovery",
        mitre_ics_technique="Remote System Discovery",
        protocol_forensic_summary=(
            "Client issued out-of-profile function codes (Rule R2), anomalous register address scans (Rule R3), "
            "or reserved Modbus diagnostics/encapsulated commands (Rule R5)."
        ),
        recommended_policy="SELECTIVE_WRITE_BLOCK",
        remediation_steps=[
            "Block state-mutating writes from the scanning host via SELECTIVE_WRITE_BLOCK.",
            "Inspect HMI/engineering workstation processes for automated Modbus enumerators.",
        ],
    ),
    "reconnaissance": KBEnrichment(
        attack_type="reconnaissance",
        mitre_ics_id="T0846",
        mitre_ics_tactic="Discovery",
        mitre_ics_technique="Remote System Discovery",
        protocol_forensic_summary=(
            "Systematic polling cadence deviation (Rule R7) or multi-register/unit sweep indicative of "
            "OT topology discovery prior to payload delivery."
        ),
        recommended_policy="SELECTIVE_WRITE_BLOCK",
        remediation_steps=[
            "Contain potential lateral-movement staging with SELECTIVE_WRITE_BLOCK.",
            "Review bastion and engineering jump-host authentication logs.",
        ],
    ),
    "function_code_misuse": KBEnrichment(
        attack_type="function_code_misuse",
        mitre_ics_id="T0855",
        mitre_ics_tactic="Impair Process Control",
        mitre_ics_technique="Unauthorized Command Message",
        protocol_forensic_summary=(
            "Observed restricted Modbus function codes or diagnostic sub-functions outside device baseline."
        ),
        recommended_policy="SELECTIVE_WRITE_BLOCK",
        remediation_steps=[
            "Enforce allowlisted function codes at the inline gateway.",
            "Verify PLC keyswitch is set to RUN (not PROGRAM/REMOTE) where applicable.",
        ],
    ),
    "unauthorized_write_burst": KBEnrichment(
        attack_type="unauthorized_write_burst",
        mitre_ics_id="T0836",
        mitre_ics_tactic="Impair Process Control",
        mitre_ics_technique="Modify Parameter",
        protocol_forensic_summary=(
            "Burst of FC 05/06/15/16 coil or holding-register write requests exceeding calibrated baseline ceilings "
            "(Rule R4 / brute-force write attempt)."
        ),
        recommended_policy="SELECTIVE_WRITE_BLOCK",
        remediation_steps=[
            "Immediately engage SELECTIVE_WRITE_BLOCK to neutralize FC 05/06/15/16 writes while keeping telemetry reads live.",
            "Restore PLC setpoints from signed golden project backup.",
        ],
    ),
    "false_data_injection": KBEnrichment(
        attack_type="false_data_injection",
        mitre_ics_id="T0856",
        mitre_ics_tactic="Evasion / Impair Process Control",
        mitre_ics_technique="Spoof Reporting Message",
        protocol_forensic_summary=(
            "Physical telemetry violates cross-register algebraic equations, actuator-sensor regime bounds, "
            "physical slew-rate limits, or cumulative Huber-Winsorized CUSUM drift bounds."
        ),
        recommended_policy="SELECTIVE_WRITE_BLOCK",
        remediation_steps=[
            "Cross-check field transmitter readings locally via out-of-band I/O or historian before operator actuation.",
            "Apply SELECTIVE_WRITE_BLOCK on upstream relay/HMI path if compromised master is rewriting holding registers.",
        ],
    ),
    "length_manipulation": KBEnrichment(
        attack_type="length_manipulation",
        mitre_ics_id="T0866",
        mitre_ics_tactic="Initial Access / Execution",
        mitre_ics_technique="Exploitation of Remote Services",
        protocol_forensic_summary=(
            "MBAP Header Length field or PDU byte_count conflicts with deterministic Modbus ADU framing specification "
            "(Rule R9 / parser desynchronization risk)."
        ),
        recommended_policy="FULL_HOST_QUARANTINE",
        remediation_steps=[
            "Isolate offending host via FULL_HOST_QUARANTINE (unless protected IED triggers safety interlock).",
            "Inspect Layer 0 overlap/length counters for transport or framing exploit probes.",
        ],
    ),
    "replay_attack": KBEnrichment(
        attack_type="replay_attack",
        mitre_ics_id="T0843",
        mitre_ics_tactic="Lateral Movement / Impair Process Control",
        mitre_ics_technique="Program Download / Frame Replay",
        protocol_forensic_summary=(
            "Asynchronous FSM detected duplicate active/recent MBAP Transaction IDs, stale replay cadences, "
            "or illegal request-response sequences."
        ),
        recommended_policy="SELECTIVE_WRITE_BLOCK",
        remediation_steps=[
            "Validate master sequence counter / TID progression on active TCP flow.",
            "Engage SELECTIVE_WRITE_BLOCK to stop replayed write commands.",
        ],
    ),
    "delay_response": KBEnrichment(
        attack_type="delay_response",
        mitre_ics_id="T0814",
        mitre_ics_tactic="Inhibit Response Function",
        mitre_ics_technique="Denial of Service (Timing Manipulation)",
        protocol_forensic_summary=(
            "Transaction round-trip latency shifted >= 500 ms above calibrated rolling median/IQR (RTTDriftDetector) "
            "or breached stall-aware FSM timeout."
        ),
        recommended_policy="FULL_HOST_QUARANTINE",
        remediation_steps=[
            "Inspect intermediate OT switch/bridge for transparent MITM proxy or ARP spoofing interception.",
            "Compare wire capture RTT between tap and PLC edge port.",
        ],
    ),
    "tcp_exhaustion": KBEnrichment(
        attack_type="tcp_exhaustion",
        mitre_ics_id="T0814",
        mitre_ics_tactic="Inhibit Response Function",
        mitre_ics_technique="Denial of Service",
        protocol_forensic_summary=(
            "Transport Telemetry detected port-502 TCP SYN-to-ACK exhaustion or RST storm threatening PLC socket slots."
        ),
        recommended_policy="FULL_HOST_QUARANTINE",
        remediation_steps=[
            "Quarantine flooding source IP immediately via FULL_HOST_QUARANTINE (safety interlock blocks IED IPs).",
            "Enable SYN cookies / connection rate policing at substation firewall.",
        ],
    ),
    "dos_flooding": KBEnrichment(
        attack_type="dos_flooding",
        mitre_ics_id="T0814",
        mitre_ics_tactic="Inhibit Response Function",
        mitre_ics_technique="Denial of Service",
        protocol_forensic_summary=(
            "Volumetric query or ICMP echo flooding saturating RTU polling bandwidth or CPU interrupts."
        ),
        recommended_policy="FULL_HOST_QUARANTINE",
        remediation_steps=[
            "Quarantine flooding source IP immediately via FULL_HOST_QUARANTINE.",
            "Rate-limit ICMP / redundant Modbus queries at L3 substation perimeter.",
        ],
    ),
    "mitm": KBEnrichment(
        attack_type="mitm",
        mitre_ics_id="T0830",
        mitre_ics_tactic="Collection / Impair Process Control",
        mitre_ics_technique="Adversary-in-the-Middle",
        protocol_forensic_summary=(
            "Detected gratuitous ARP MAC-to-IP rebinding, conflicting overlapping TCP retransmission bytes, "
            "or physical/timing inconsistency matching inline path interception."
        ),
        recommended_policy="FULL_HOST_QUARANTINE",
        remediation_steps=[
            "Verify ARP tables on SCADA HMI and substation PLCs against static MAC golden inventory.",
            "Quarantine rogue intercepting host while preserving protected PLC communications.",
        ],
    ),
    "unclassified_anomaly": KBEnrichment(
        attack_type="unclassified_anomaly",
        mitre_ics_id="T0831",
        mitre_ics_tactic="Impair Process Control",
        mitre_ics_technique="Manipulation of Control",
        protocol_forensic_summary=(
            "Composite deviation across Modbus framing, payload, or transport timing signals outside calibrated baseline."
        ),
        recommended_policy="SELECTIVE_WRITE_BLOCK",
        remediation_steps=[
            "Escalate raw alert evidence to ICS SOC analyst and inspect preceding 10 packets on the flow.",
            "Prefer SELECTIVE_WRITE_BLOCK to prevent state manipulation without blinding HMI telemetry.",
        ],
    ),
}

# Mapping for dataset-level CIC Modbus 2023 class strings onto internal taxonomy + MITRE IDs
CIC_CLASS_TO_ATTACK_TYPE: Dict[str, AttackType] = {
    "baseline_replay": "replay_attack",
    "brute_force_write": "unauthorized_write_burst",
    "delay_response": "delay_response",
    "false_data_injection": "false_data_injection",
    "frame_stacking": "length_manipulation",
    "length_manipulation": "length_manipulation",
    "payload_injection": "false_data_injection",
    "query_flooding": "dos_flooding",
    "reconnaissance": "reconnaissance",
}


class ModbusKnowledgeBase:
    """Stateless, deterministic enrichment engine backed by cataloged Modbus & MITRE-ICS taxonomy."""

    @staticmethod
    def catalog_attack_types() -> List[AttackType]:
        return list(_KNOWLEDGE_CATALOG.keys())

    @staticmethod
    def map_cic_class(cic_class: str) -> KBEnrichment:
        mapped = CIC_CLASS_TO_ATTACK_TYPE.get(cic_class, "unclassified_anomaly")
        return _KNOWLEDGE_CATALOG[mapped]

    @staticmethod
    def enrich_alert(alert: Alert, is_protected_source: bool = False) -> Dict[str, Any]:
        entry = _KNOWLEDGE_CATALOG.get(alert.attack_type, _KNOWLEDGE_CATALOG["unclassified_anomaly"])
        # Tailor recommendation if source IP is an authorized HMI vs unauthorized external host
        has_r1 = any("R1" in str(ev) for ev in alert.evidence)
        policy: QuarantinePolicy = entry.recommended_policy
        if is_protected_source:
            policy = "SELECTIVE_WRITE_BLOCK"
        elif has_r1 and alert.attack_type in ("device_spoofing", "dos_flooding", "tcp_exhaustion", "mitm"):
            policy = "FULL_HOST_QUARANTINE"

        return {
            "alert_id": alert.id,
            "attack_type": alert.attack_type,
            "mitre_ics_id": entry.mitre_ics_id,
            "mitre_ics_tactic": entry.mitre_ics_tactic,
            "mitre_ics_technique": entry.mitre_ics_technique,
            "protocol_forensic_summary": entry.protocol_forensic_summary,
            "recommended_policy": policy,
            "safety_interlock_note": (
                "Source IP matches Protected Critical Asset allowlist; full quarantine forbidden to prevent self-DoS."
                if is_protected_source
                else "Safe for surgical containment."
            ),
            "remediation_steps": list(entry.remediation_steps),
        }
