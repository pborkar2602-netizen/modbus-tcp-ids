"""
Rule Engine Configuration Dataclass
Defines conservative default detection thresholds derived from device profiles and first principles.

STATUS: All thresholds are explicitly UNCALIBRATED conservative defaults.
Citations:
- Modbus_Project_Synopsis_Set2_Jamila_Papers.docx §5.3 Module 3 (Rules R1-R8)
- Prajwal_STC_Seminar_Report_Modbus.docx §3.2.3 (Rule Engine architecture)
"""

import dataclasses
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Union


@dataclass
class RuleEngineConfig:
    """
    Configuration parameters and thresholds for rule-based Modbus anomaly detection.
    All thresholds are conservative defaults chosen from first principles and device profiles.
    STATUS: UNCALIBRATED (to be calibrated on benchmark empirical datasets).
    """

    # Modbus write function codes: FC 05, 06, 15, 16 (Spec V1.1b3 §6.5, §6.6, §6.11, §6.12)
    write_function_codes: Set[int] = field(default_factory=lambda: {5, 6, 15, 16})

    # R5: Write burst detection threshold (unauthorized_write_burst)
    # First principle: normal master issues periodic reads; rapid succession of writes is anomalous.
    write_burst_window_s: float = 2.0  # Sliding window duration in seconds [UNCALIBRATED]
    write_burst_max_count: int = 5     # Max writes allowed in window before alerting [UNCALIBRATED]

    # R6: Scan / Reconnaissance detection threshold (reconnaissance)
    # First principle: scanning sweeps multiple register addresses or unit IDs in short timeframes.
    scan_window_s: float = 5.0         # Sliding window duration in seconds [UNCALIBRATED]
    scan_max_distinct: int = 5         # Max distinct addresses or unit IDs in window before alerting [UNCALIBRATED]

    # R7: Request-rate flood detection threshold (dos_flooding)
    # First principle: Modbus request frequency significantly exceeding baseline peak capacity indicates flooding.
    rate_window_s: float = 2.0         # Sliding window duration in seconds [UNCALIBRATED]
    rate_multiplier: float = 3.0       # Multiplier over profile max_requests_per_second [UNCALIBRATED]
    rate_floor_rps: float = 10.0       # Minimum rate floor in req/s to prevent false alerts on low-rate profiles [UNCALIBRATED]

    # R8: Protected register ranges per memory family (unauthorized_write_burst)
    # Mapping of memory family (e.g. 'holding_registers', 'coils') to lists of (start_addr, end_addr) inclusive tuples (Synopsis §5.3)
    protected_ranges: Dict[str, List[Tuple[int, int]]] = field(default_factory=dict)

    # When False, retransmitted packets (pkt.is_retransmission == True) are ignored by sliding-window rate rules (R5, R6, R7)
    count_retransmissions: bool = False

    # Per-(rule, source) alert cooldown to prevent packet-level flooding
    alert_cooldown_s: float = 5.0      # Cooldown interval in seconds [UNCALIBRATED]

    # Per-rule severity mappings (AlertSeverity: low, medium, high, critical)
    rule_severities: Dict[str, str] = field(
        default_factory=lambda: {
            "R1": "high",       # device_spoofing
            "R2": "high",       # unauthorized_write_burst
            "R3": "medium",     # function_code_misuse
            "R4": "medium",     # register_probing
            "R5": "high",       # unauthorized_write_burst
            "R6": "medium",     # reconnaissance
            "R7": "high",       # dos_flooding
            "R8": "critical",   # unauthorized_write_burst (protected register write)
            "R9": "high",       # length_manipulation
        }
    )

    # Per-rule confidence heuristics [0.0 - 1.0]
    # STATUS: UNCALIBRATED heuristic values to be replaced by multi-engine fusion
    rule_confidences: Dict[str, float] = field(
        default_factory=lambda: {
            "R1": 0.90,
            "R2": 0.95,
            "R3": 0.85,
            "R4": 0.80,
            "R5": 0.90,
            "R6": 0.85,
            "R7": 0.92,
            "R8": 0.98,
            "R9": 0.95,
        }
    )

    # Per-rule composite risk score heuristics [0.0 - 100.0]
    # STATUS: UNCALIBRATED heuristic values to be replaced by multi-engine fusion
    rule_risk_scores: Dict[str, float] = field(
        default_factory=lambda: {
            "R1": 75.0,
            "R2": 85.0,
            "R3": 60.0,
            "R4": 50.0,
            "R5": 85.0,
            "R6": 65.0,
            "R7": 90.0,
            "R8": 98.0,
            "R9": 85.0,
        }
    )

    def to_dict(self) -> dict:
        """Converts config fields to a serializable dictionary."""
        d = {}
        for f in dataclasses.fields(self):
            val = getattr(self, f.name)
            if isinstance(val, set):
                val = sorted(list(val))
            d[f.name] = val
        return d

    def to_json(self, path: Optional[Union[str, Path]] = None, indent: int = 2) -> str:
        """Serializes config to JSON string, optionally writing to disk."""
        s = json.dumps(self.to_dict(), indent=indent)
        if path is not None:
            Path(path).write_text(s, encoding="utf-8")
        return s

    @classmethod
    def from_json(cls, path_or_str: Union[str, Path]) -> "RuleEngineConfig":
        """
        Loads configuration from a JSON file path or raw JSON string.
        - Ignores metadata/provenance keys starting with '_'.
        - Validates all other keys against dataclass field names; raises ValueError if an unknown key is present.
        - Uses default values for any fields omitted in the JSON.
        """
        p = Path(path_or_str)
        if p.is_file():
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
        else:
            s = str(path_or_str).strip()
            if s.startswith("{") and s.endswith("}"):
                data = json.loads(s)
            else:
                raise FileNotFoundError(f"Config file not found: {path_or_str}")

        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object, got {type(data).__name__}")

        valid_fields = {f.name: f for f in dataclasses.fields(cls)}
        kwargs = {}

        for k, v in data.items():
            if k.startswith("_"):
                continue  # Ignore metadata / provenance fields
            if k not in valid_fields:
                raise ValueError(f"Unknown configuration key: {k}")

            if k == "write_function_codes" and isinstance(v, (list, tuple)):
                v = set(v)
            elif k == "protected_ranges" and isinstance(v, dict):
                v = {fam: [tuple(pair) for pair in pairs] for fam, pairs in v.items()}
            kwargs[k] = v

        return cls(**kwargs)
