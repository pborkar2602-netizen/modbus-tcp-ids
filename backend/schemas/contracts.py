"""
Core Data Contracts for AI-Based Modbus Anomaly Detection and Mitigation System.
Built using Pydantic V2 strictly aligned with the Capstone base documents and user design amendments.
"""

from typing import List, Literal, Optional, Union, Any, Dict
from pydantic import BaseModel, Field, model_validator, field_validator


# ==============================================================================
# 1. ModbusPacket Schema
# Source: Prajwal_STC_Seminar_Report_Modbus.docx §1.1, §3.2.1;
#         Prajwal_STC_v2.pptx.pdf Slide 4 (Modbus Basics: MBAP + PDU).
# Exception Rule: General knowledge, not from project documents (standard Modbus convention:
#                 exception FC = request FC + 0x80).
# ==============================================================================

class ModbusPacket(BaseModel):
    """
    Structured representation of a decoded Modbus TCP/RTU frame.
    All fields reflect standard MBAP header and PDU fields.
    """
    timestamp: float = Field(
        ...,
        description="POSIX capture timestamp in seconds with fractional precision"
    )
    src_ip: str = Field(..., description="Source IPv4 address of transmitting host")
    dst_ip: str = Field(..., description="Destination IPv4 address of recipient")
    src_port: int = Field(..., ge=1, le=65535, description="Source TCP port")
    dst_port: int = Field(..., ge=1, le=65535, description="Destination TCP port (502 = Modbus)")
    transaction_id: int = Field(..., ge=0, le=65535, description="MBAP Transaction Identifier")
    unit_id: int = Field(..., ge=0, le=255, description="MBAP Unit/Slave Identifier (0-255)")
    function_code: int = Field(..., ge=1, le=255, description="Modbus Function Code")
    is_request: bool = Field(..., description="True if packet is client request; False if server response")
    is_exception: bool = Field(
        ...,
        description="True if server returned an exception response (FC >= 128 / 0x80)"
    )
    payload_len: int = Field(..., ge=0, description="Length of data payload in bytes")
    start_address: Optional[int] = Field(
        default=None,
        ge=0,
        le=65535,
        description="Target register/coil start offset (if extractable from PDU)"
    )
    quantity: Optional[int] = Field(
        default=None,
        ge=1,
        le=65535,
        description="Count of coils/registers requested/written (if extractable from PDU)"
    )
    is_mock: bool = Field(
        default=False,
        description="Tag indicating whether packet originates from synthetic mock generator"
    )
    is_retransmission: bool = Field(
        default=False,
        description="Tag indicating whether packet is an application/TCP retransmission [Proposed]"
    )
    mbap_length: Optional[int] = Field(
        default=None,
        ge=0,
        le=65535,
        description="Declared MBAP header length field [Proposed]"
    )
    length_inconsistent: bool = Field(
        default=False,
        description="Tag indicating whether declared MBAP length violates PDU layout/bounds [Proposed]"
    )
    decoded_values: Optional[List[Union[int, float, bool]]] = Field(
        default=None,
        description="Decoded register values (16-bit ints), coil statuses (booleans), or write payload values extracted from PDU"
    )
    adus_per_segment: int = Field(
        default=1,
        ge=1,
        description="Count of complete Modbus ADUs packed within the containing TCP segment"
    )
    byte_count_inconsistent: bool = Field(
        default=False,
        description="Tag indicating whether PDU byte_count field conflicts with actual payload length or quantity"
    )

    @model_validator(mode="after")
    def verify_modbus_exception_rule(self) -> "ModbusPacket":
        """
        Exception validation rule:
        General knowledge, not from project documents (standard Modbus convention: exception FC = request FC + 0x80).
        - When a server returns an exception, function_code >= 128.
        - A client request (is_request=True) cannot be an exception response.
        """
        if self.function_code >= 128:
            if self.is_request:
                raise ValueError(
                    f"Invalid Modbus state: Client request cannot carry an exception function code ({self.function_code} >= 128)."
                )
            if not self.is_exception:
                raise ValueError(
                    f"Modbus specification violation: Function code {self.function_code} >= 128 requires is_exception=True."
                )
        elif self.is_exception:
            raise ValueError(
                f"Modbus specification violation: Normal function code {self.function_code} (< 128) cannot have is_exception=True."
            )
        return self


# ==============================================================================
# 2. Alert Schema
# Derived from base documents + user design additions:
# - Severity: Prajwal_STC_v2.pptx.pdf Slide 19 ("HIGH SEVERITY"), Synopsis Table 4
# - Confidence: Synopsis §1.3 (p. 5), Report §3.2.4 (p. 11), Slide 18
# - Engines: Synopsis Table 2 (Rule, ML, FSM), Report §3.2.3, Slide 18
# - Attack Types: Derived from base documents, plus user design addition 'unclassified_anomaly'
# ==============================================================================

AlertSeverity = Literal["low", "medium", "high", "critical"]
DetectionEngine = Literal["rule", "ml", "fsm"]
AlertStatus = Literal["open", "isolated"]

AttackType = Literal[
    "device_spoofing",           # Synopsis §1.1 (p. 4), Report §1.2 (p. 2), Slide 7
    "register_probing",          # Synopsis §1.1 (p. 4), Report §3.2.4 (p. 11), Slide 7
    "replay_attack",             # Synopsis §1.1 (p. 4), Report §3.2.4 (p. 11), Slide 7
    "function_code_misuse",      # Synopsis §1.1 (p. 4), Report §3.2.4 (p. 11), Slide 7, Slide 19
    "unauthorized_write_burst",  # Slide 19, Report §3.2.3 (p. 10)
    "false_data_injection",      # Report §3.2.4 (p. 11), Slide 19, Zhang et al. 2024
    "tcp_exhaustion",            # Report §2.4 (p. 5), Slide 7, Dobrády et al. 2026
    "dos_flooding",              # Synopsis §1.1 (p. 4), Table 3 (p. 10), Report §2.1 (p. 4)
    "mitm",                      # Synopsis Table 3 (p. 10), Report Table 1 (p. 6)
    "reconnaissance",            # Report §3.2.4 (p. 11), Slide 7, CIC Modbus 2023, Ghosh et al. 2023
    "length_manipulation",       # CIC Modbus 2023 length parameters attack / "Length manipulation" attack logs [Proposed]
    "delay_response",            # CIC Modbus 2023 delay_response attack class
    "unclassified_anomaly"       # User design addition (rationale: synopsis/report claims detection of unseen attacks)
]

class Alert(BaseModel):
    """
    Explainable Alert contract representing a validated anomaly.
    Integrates multi-engine consensus, contextual evidence, and remediation actions.
    """
    id: str = Field(..., description="Unique alert identifier (e.g. UUID4)")
    timestamp: float = Field(..., description="POSIX timestamp when anomaly was flagged")
    severity: AlertSeverity = Field(..., description="Severity classification (low, medium, high, critical)")
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Multi-engine confidence score in range [0.0, 1.0]"
    )
    risk_score: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description="Composite risk metric [0.0, 100.0] derived from severity and asset criticality"
    )
    engines_triggered: List[DetectionEngine] = Field(
        ...,
        min_length=1,
        description="List of detection engines that flagged this event [rule, ml, fsm]"
    )
    src_ip: str = Field(..., description="Source IP address of offending host")
    dst_ip: str = Field(..., description="Target destination IP address (PLC)")
    unit_id: int = Field(..., ge=0, le=255, description="Targeted Modbus unit/slave ID")
    function_code: int = Field(..., ge=1, le=255, description="Modbus function code involved in anomaly")
    attack_type: AttackType = Field(..., description="Classified attack type from taxonomy")
    explanation: str = Field(..., description="Human-readable root cause explanation from Modbus knowledge base")
    evidence: List[str] = Field(
        ...,
        min_length=1,
        description="Extracted empirical evidence strings"
    )
    recommended_action: Optional[str] = Field(
        default=None,
        description="Suggested operator action (v2 deck Slide 19: 'Explainable Alerts & Controlled Response')"
    )
    engine_scores: Optional[Dict[str, float]] = Field(
        default=None,
        description="Optional individual engine anomaly scores {rule: 0-1, ml: 0-1, fsm: 0-1} for comparison view"
    )

    @field_validator("engine_scores")
    @classmethod
    def validate_engine_scores(cls, scores: Optional[Dict[str, float]]) -> Optional[Dict[str, float]]:
        if scores is not None:
            for eng, score in scores.items():
                if score < 0.0 or score > 1.0:
                    raise ValueError(f"Engine score for '{eng}' must be in [0.0, 1.0], got {score}")
        return scores
    status: AlertStatus = Field(
        default="open",
        description="Remediation status: 'open' or 'isolated' via simulated inline gateway"
    )
    is_mock: bool = Field(
        default=False,
        description="Tag indicating whether alert was synthesized by mock server"
    )


# ==============================================================================
# 3. DeviceProfile Schema
# Source: Modbus_Project_Synopsis_Set2_Jamila_Papers.docx Table 2 & §5.1;
#         Prajwal_STC_Seminar_Report_Modbus.docx §3.2.2 & Table 3.1.
# ==============================================================================

class DeviceProfile(BaseModel):
    """
    Device-specific behavioral baseline profile.
    Captures normal polling cadence, function codes, and register access limits.
    """
    device_ip: str = Field(..., description="IP address of profiled Modbus device")
    unit_id: int = Field(..., ge=0, le=255, description="Unit ID of device")
    is_master: bool = Field(..., description="True if device operates as Modbus client/master")
    allowed_function_codes: List[int] = Field(
        default_factory=list,
        description="Function codes observed during baseline calibration"
    )
    function_code_distribution: Dict[int, int] = Field(
        default_factory=dict,
        description="Histogram of observed function codes {fc: count} (Synopsis §5.1)"
    )
    known_masters: List[str] = Field(
        default_factory=list,
        description="Authorized master IP addresses for this device [Proposed] (Synopsis §3.3, Report §3.2.2)"
    )
    address_ranges: Dict[str, List[int]] = Field(
        default_factory=dict,
        description="Per-family address boundaries {family: [min, max]} [Proposed]. Keys: coils, discrete_inputs, input_registers, holding_registers."
    )
    allowed_read_address_min: Optional[int] = Field(
        default=None,
        description="Legacy: Minimum read register address observed during baseline"
    )
    allowed_read_address_max: Optional[int] = Field(
        default=None,
        description="Legacy: Maximum read register address observed during baseline"
    )
    allowed_write_address_min: Optional[int] = Field(
        default=None,
        description="Legacy: Minimum write register address observed during baseline"
    )
    allowed_write_address_max: Optional[int] = Field(
        default=None,
        description="Legacy: Maximum write register address observed during baseline"
    )
    mean_polling_interval_ms: float = Field(
        default=0.0,
        ge=0.0,
        description="Empirical average inter-request polling interval in milliseconds"
    )
    std_polling_interval_ms: float = Field(
        default=0.0,
        ge=0.0,
        description="Standard deviation of polling interval in milliseconds"
    )
    max_requests_per_second: float = Field(
        default=0.0,
        ge=0.0,
        description="Peak normal request frequency observed per second"
    )
    total_samples_observed: int = Field(
        default=0,
        ge=0,
        description="Count of calibration packets used to compute baseline"
    )
    last_seen_timestamp: float = Field(
        default=0.0,
        description="POSIX timestamp of latest observed packet from this device"
    )
    is_calibrated: bool = Field(
        default=False,
        description="True once the configured calibration packet threshold has been satisfied"
    )
    is_mock: bool = Field(
        default=False,
        description="Tag indicating whether profile was generated as mock data"
    )

    @field_validator("address_ranges")
    @classmethod
    def validate_address_ranges(cls, ranges: Dict[str, List[int]]) -> Dict[str, List[int]]:
        valid_keys = {"coils", "discrete_inputs", "input_registers", "holding_registers"}
        for key, val in ranges.items():
            if key not in valid_keys:
                raise ValueError(
                    f"Unknown address range family '{key}'. Must be one of {sorted(list(valid_keys))}."
                )
            if not isinstance(val, (list, tuple)) or len(val) != 2:
                raise ValueError(
                    f"Address range for '{key}' must be [min, max], got {val}."
                )
            min_val, max_val = val
            if not isinstance(min_val, int) or not isinstance(max_val, int):
                raise ValueError(
                    f"Address range boundaries for '{key}' must be integers, got {val}."
                )
            if not (0 <= min_val <= max_val <= 65535):
                raise ValueError(
                    f"Address range boundaries for '{key}' must satisfy 0 <= min <= max <= 65535, got [{min_val}, {max_val}]."
                )
        return ranges


# ==============================================================================
# 4. StreamMessage Envelope
# ==============================================================================

StreamMessageType = Literal["packet", "alert", "stats", "isolation"]

class StreamMessage(BaseModel):
    """
    WebSocket message envelope for streaming events from backend to SOC dashboard.
    """
    type: StreamMessageType = Field(..., description="Category of event payload")
    timestamp: float = Field(..., description="Emission POSIX timestamp")
    payload: Union[ModbusPacket, Alert, Dict[str, Any]] = Field(
        ...,
        description="Event payload conforming to schema corresponding to message type"
    )
    is_mock: bool = Field(
        default=False,
        description="Global envelope tag indicating mock data stream"
    )


# ==============================================================================
# 5. Modbus Memory Family Mapping
# Confirmed request layouts from Modbus Application Protocol Specification V1.1b3:
# - FC 01 (§6.1 Read Coils), FC 05 (§6.5 Write Single Coil), FC 15 (§6.11 Write Multiple Coils) -> coils
# - FC 02 (§6.2 Read Discrete Inputs) -> discrete_inputs
# - FC 04 (§6.4 Read Input Registers) -> input_registers
# - FC 03 (§6.3 Read Holding Registers), FC 06 (§6.6 Write Single Register), FC 16 (§6.12 Write Multiple Registers) -> holding_registers
# Function codes without a confirmed request layout have no family (return None).
# ==============================================================================

MODBUS_FC_FAMILY_MAP: Dict[int, str] = {
    1: "coils",
    5: "coils",
    15: "coils",
    2: "discrete_inputs",
    4: "input_registers",
    3: "holding_registers",
    6: "holding_registers",
    16: "holding_registers",
}

VALID_ADDRESS_FAMILIES = {"coils", "discrete_inputs", "input_registers", "holding_registers"}


def get_function_code_family(function_code: int) -> Optional[str]:
    """
    Map Modbus function code to its memory family per Modbus Application Protocol Specification V1.1b3.
    Returns 'coils', 'discrete_inputs', 'input_registers', 'holding_registers', or None if no confirmed family.
    """
    return MODBUS_FC_FAMILY_MAP.get(function_code)
