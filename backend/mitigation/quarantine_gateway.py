"""
OT-Safe Inline Surgical Containment Gateway for Modbus TCP Networks.

Implements two containment modes with a hard Anti-Self-DoS Protected-Asset Interlock:
  1. FULL_HOST_QUARANTINE: Drops all frames from unauthorized external source IPs.
  2. SELECTIVE_WRITE_BLOCK: Permits read-only polling (FC 01-04 with valid frame layout)
     to maintain SCADA operator visibility while deterministically blocking all
     state-mutating commands (FC 05, 06, 15, 16) and malformed/exception frames in O(1) time.
  3. Protected-Asset Safety Interlock: Automatically registers Modbus servers / IEDs
     observed emitting clean responses during baseline calibration and deterministically
     refuses quarantine targeting any protected IED IP, preventing spoofed-IP self-DoS.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Literal, Optional, Set, Tuple

from backend.schemas.contracts import ModbusPacket

QuarantinePolicy = Literal["FULL_HOST_QUARANTINE", "SELECTIVE_WRITE_BLOCK"]

READ_ONLY_FCS = frozenset({1, 2, 3, 4})
WRITE_MUTATING_FCS = frozenset({5, 6, 15, 16})
MODBUS_EXCEPTION_ILLEGAL_FUNCTION = 0x01


def build_modbus_exception_adu(
    transaction_id: int,
    unit_id: int,
    function_code: int,
    exception_code: int = MODBUS_EXCEPTION_ILLEGAL_FUNCTION,
) -> bytes:
    """Constructs a standard 9-byte Modbus TCP Exception ADU (FC | 0x80, ExcCode)."""
    exc_fc = (int(function_code) & 0x7F) | 0x80
    return struct.pack(">HHHBBB", transaction_id & 0xFFFF, 0, 3, unit_id & 0xFF, exc_fc, exception_code & 0xFF)


@dataclass
class QuarantineEntry:
    src_ip: str
    policy: QuarantinePolicy
    alert_id: Optional[str] = None
    reason: str = "Operator-approved containment"
    timestamp: float = field(default_factory=time.time)


@dataclass
class QuarantineDecision:
    applied: bool
    src_ip: str
    policy: QuarantinePolicy
    blocked_by_safety_interlock: bool = False
    reason: str = ""
    mechanism: str = "ot_surgical_containment_gateway"
    timestamp: float = field(default_factory=time.time)


class OTQuarantineGateway:
    """O(1) deterministic Modbus TCP inline enforcement gateway."""

    def __init__(self, initial_protected_assets: Optional[Iterable[str]] = None) -> None:
        self.protected_assets: Set[str] = set(initial_protected_assets or ())
        self.quarantined_hosts: Dict[str, QuarantineEntry] = {}
        self.allowed_packets: int = 0
        self.dropped_full_packets: int = 0
        self.dropped_write_packets: int = 0
        self.safety_interlock_refusals: int = 0

    def reset(self, clear_protected: bool = False) -> None:
        self.quarantined_hosts.clear()
        self.allowed_packets = 0
        self.dropped_full_packets = 0
        self.dropped_write_packets = 0
        self.safety_interlock_refusals = 0
        if clear_protected:
            self.protected_assets.clear()

    def calibrate_protected_assets(
        self,
        clean_packets: Iterable[ModbusPacket],
        extra_protected_ips: Optional[Iterable[str]] = None,
    ) -> Set[str]:
        """
        Registers every Modbus server / PLC / IED emitting valid responses during clean
        baseline traffic (or explicitly allowlisted) into the immutable protected-asset set.
        """
        for pkt in clean_packets:
            if not pkt.is_request and not pkt.is_exception and not pkt.length_inconsistent:
                if pkt.src_ip:
                    self.protected_assets.add(str(pkt.src_ip))
            elif pkt.is_request and pkt.dst_ip:
                # Server destination IPs receiving clean Modbus polls are also critical PLCs/IEDs
                self.protected_assets.add(str(pkt.dst_ip))

        if extra_protected_ips:
            for ip in extra_protected_ips:
                if ip:
                    self.protected_assets.add(str(ip))

        return set(self.protected_assets)

    def isolate(
        self,
        src_ip: str,
        policy: QuarantinePolicy = "FULL_HOST_QUARANTINE",
        alert_id: Optional[str] = None,
        reason: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> QuarantineDecision:
        now = float(timestamp) if timestamp is not None else time.time()
        ip = str(src_ip)
        if ip in self.protected_assets:
            self.safety_interlock_refusals += 1
            return QuarantineDecision(
                applied=False,
                src_ip=ip,
                policy=policy,
                blocked_by_safety_interlock=True,
                reason="blocked_by_protected_asset_safety_interlock",
                mechanism="anti_self_dos_safety_interlock",
                timestamp=now,
            )

        entry = QuarantineEntry(
            src_ip=ip,
            policy=policy,
            alert_id=alert_id,
            reason=reason or f"Operator-approved {policy}",
            timestamp=now,
        )
        self.quarantined_hosts[ip] = entry
        return QuarantineDecision(
            applied=True,
            src_ip=ip,
            policy=policy,
            blocked_by_safety_interlock=False,
            reason=entry.reason,
            mechanism=f"inline_gateway:{policy.lower()}",
            timestamp=now,
        )

    def release(self, src_ip: str) -> bool:
        return self.quarantined_hosts.pop(str(src_ip), None) is not None

    def inspect_packet(self, packet: ModbusPacket) -> Tuple[bool, Optional[str]]:
        """
        Evaluates one ModbusPacket in O(1) dict/set time.
        Returns (allowed, drop_reason_or_None).
        """
        entry = self.quarantined_hosts.get(packet.src_ip)
        if entry is None:
            self.allowed_packets += 1
            return True, None

        if entry.policy == "FULL_HOST_QUARANTINE":
            self.dropped_full_packets += 1
            return False, "dropped_full_host_quarantine"

        # SELECTIVE_WRITE_BLOCK: allow well-formed read polling (FC 1-4), block writes & malformed frames
        fc = int(packet.function_code)
        if (
            fc in READ_ONLY_FCS
            and not packet.is_exception
            and not packet.length_inconsistent
            and not packet.byte_count_inconsistent
        ):
            self.allowed_packets += 1
            return True, None

        self.dropped_write_packets += 1
        return False, "dropped_selective_write_block"

    def inspect_wire_adu(self, src_ip: str, adu: bytes) -> Tuple[bool, Optional[bytes], Optional[str]]:
        """
        L7 inline proxy inspection on a raw Modbus TCP ADU.
        Under SELECTIVE_WRITE_BLOCK, returns a standard Modbus Exception Response
        (FC | 0x80, 0x01 Illegal Function) so persistent TCP sockets remain ACKed
        and read polling avoids TCP head-of-line blocking.
        """
        if len(adu) < 8:
            self.dropped_write_packets += 1
            return False, None, "dropped_malformed_adu"

        tid, pid, length, uid, fc = struct.unpack(">HHHBB", adu[:8])
        entry = self.quarantined_hosts.get(str(src_ip))
        if entry is None:
            self.allowed_packets += 1
            return True, None, None

        if entry.policy == "FULL_HOST_QUARANTINE":
            self.dropped_full_packets += 1
            return False, None, "dropped_full_host_quarantine"

        layout_ok = pid == 0 and length >= 2 and (6 + length) == len(adu)
        if layout_ok and fc in READ_ONLY_FCS:
            self.allowed_packets += 1
            return True, None, None

        self.dropped_write_packets += 1
        exc_adu = build_modbus_exception_adu(tid, uid, fc, MODBUS_EXCEPTION_ILLEGAL_FUNCTION)
        return False, exc_adu, "rejected_selective_write_exception"

    def status_snapshot(self) -> Dict[str, Any]:
        hosts: List[Dict[str, Any]] = [
            {
                "src_ip": e.src_ip,
                "policy": e.policy,
                "alert_id": e.alert_id,
                "reason": e.reason,
                "timestamp": e.timestamp,
            }
            for e in self.quarantined_hosts.values()
        ]
        return {
            "protected_assets": sorted(self.protected_assets),
            "isolated_hosts": hosts,
            "allowed_packets": self.allowed_packets,
            "dropped_isolated_packets": self.dropped_full_packets + self.dropped_write_packets,
            "dropped_full_packets": self.dropped_full_packets,
            "dropped_write_packets": self.dropped_write_packets,
            "safety_interlock_refusals": self.safety_interlock_refusals,
        }


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_modbus_adu(sock: socket.socket) -> Optional[bytes]:
    """Reads one length-framed Modbus TCP ADU (MBAP 7-byte header + PDU)."""
    mbap = _recv_exact(sock, 7)
    if mbap is None:
        return None
    _, _, length, _ = struct.unpack(">HHHB", mbap)
    if length < 2 or length > 254:
        return mbap
    rem = _recv_exact(sock, length - 1)
    if rem is None:
        return None
    return mbap + rem


class ModbusTCPContainmentProxy:
    """
    L7 inline Modbus TCP proxy enforcing OTQuarantineGateway on live persistent TCP sockets.
    """

    def __init__(
        self,
        gateway: OTQuarantineGateway,
        upstream_host: str,
        upstream_port: int,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
    ) -> None:
        self.gateway = gateway
        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((listen_host, listen_port))
        self._srv.listen(16)
        self._srv.settimeout(0.2)
        self.listen_host, self.listen_port = self._srv.getsockname()[:2]
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client_sock, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client_sock, addr[0]), daemon=True)
            t.start()

    def _handle_client(self, client_sock: socket.socket, src_ip: str) -> None:
        upstream_sock: Optional[socket.socket] = None
        try:
            client_sock.settimeout(2.0)
            upstream_sock = socket.create_connection((self.upstream_host, self.upstream_port), timeout=2.0)
            upstream_sock.settimeout(2.0)
            while not self._stop.is_set():
                adu = read_modbus_adu(client_sock)
                if adu is None:
                    break
                allowed, exc_adu, _ = self.gateway.inspect_wire_adu(src_ip, adu)
                if not allowed:
                    if exc_adu is not None:
                        client_sock.sendall(exc_adu)
                        continue
                    break  # FULL_HOST_QUARANTINE terminates unauthorized TCP session
                upstream_sock.sendall(adu)
                resp = read_modbus_adu(upstream_sock)
                if resp is None:
                    break
                client_sock.sendall(resp)
        except OSError:
            pass
        finally:
            for s in (client_sock, upstream_sock):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
