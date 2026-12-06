"""
Modbus Device Baseline Profiler
Builds empirical behavioral profiles (DeviceProfile) from baseline Modbus traffic.

Source Citations:
- Modbus_Project_Synopsis_Set2_Jamila_Papers.docx Table 2 Module 2 & §5.1
- Prajwal_STC_Seminar_Report_Modbus.docx §3.2.2 & Table 3.1
"""

import os
import sys
import json
import argparse
import statistics
from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Optional, Tuple

from backend.schemas.contracts import DeviceProfile, ModbusPacket, get_function_code_family
from backend.parser.modbus_parser import stream_pcap

# Read function codes (Modbus Application Protocol Specification V1.1b3 §6.1-§6.4)
READ_FUNCTION_CODES = {1, 2, 3, 4}

# Write function codes (Modbus Application Protocol Specification V1.1b3 §6.5, §6.6, §6.11, §6.12)
WRITE_FUNCTION_CODES = {5, 6, 15, 16}


def build_device_profiles(
    packets: Iterable[ModbusPacket],
) -> Dict[Tuple[str, int], DeviceProfile]:
    """
    Builds empirical DeviceProfile instances from an iterable of Modbus packets.

    IMPORTANT ARCHITECTURAL RULE:
    Device key = (dst_ip, unit_id), computed from NON-retransmitted REQUESTS only
    (is_request True and is_retransmission False).
    Server responses carry destination = client master, so including responses
    would corrupt the device profile with client IP addresses.
    Retransmitted packets are ignored to prevent distortion of polling intervals and request rates.
    """
    # Intermediate state accumulators per device key (dst_ip, unit_id)
    device_masters: Dict[Tuple[str, int], set] = defaultdict(set)
    device_fc_counts: Dict[Tuple[str, int], Counter] = defaultdict(Counter)
    device_family_starts: Dict[Tuple[str, int], Dict[str, List[int]]] = defaultdict(
        lambda: defaultdict(list)
    )
    device_family_ends: Dict[Tuple[str, int], Dict[str, List[int]]] = defaultdict(
        lambda: defaultdict(list)
    )
    device_read_starts: Dict[Tuple[str, int], List[int]] = defaultdict(list)
    device_read_ends: Dict[Tuple[str, int], List[int]] = defaultdict(list)
    device_write_starts: Dict[Tuple[str, int], List[int]] = defaultdict(list)
    device_write_ends: Dict[Tuple[str, int], List[int]] = defaultdict(list)
    device_timestamps: Dict[Tuple[str, int], List[float]] = defaultdict(list)
    device_source_timestamps: Dict[Tuple[str, int], Dict[str, List[float]]] = defaultdict(
        lambda: defaultdict(list)
    )
    device_is_mock: Dict[Tuple[str, int], bool] = defaultdict(bool)

    total_requests = 0

    for pkt in packets:
        # Ignore length-inconsistent packets when building baseline profile
        if pkt.length_inconsistent:
            continue

        # Strictly process requests to identify target PLC/slave devices
        if not pkt.is_request:
            continue

        # Ignore retransmitted packets when building baseline profile
        if pkt.is_retransmission:
            continue

        total_requests += 1
        device_key = (pkt.dst_ip, pkt.unit_id)

        # Track authorized master source IP
        device_masters[device_key].add(pkt.src_ip)

        # Track function code distribution
        device_fc_counts[device_key][pkt.function_code] += 1

        # Track address ranges per function-code family as the union of [start_address, start_address + quantity - 1]
        # For single write function codes (FC 05/06), use the single address.
        if pkt.start_address is not None:
            if pkt.function_code in (5, 6):
                span_end = pkt.start_address
            elif pkt.quantity is not None and pkt.quantity > 0:
                span_end = pkt.start_address + pkt.quantity - 1
            else:
                span_end = pkt.start_address

            # Per-family tracking
            family = get_function_code_family(pkt.function_code)
            if family is not None:
                device_family_starts[device_key][family].append(pkt.start_address)
                device_family_ends[device_key][family].append(span_end)

            # Legacy tracking for backwards compatibility
            if pkt.function_code in READ_FUNCTION_CODES:
                device_read_starts[device_key].append(pkt.start_address)
                device_read_ends[device_key].append(span_end)
            elif pkt.function_code in WRITE_FUNCTION_CODES:
                device_write_starts[device_key].append(pkt.start_address)
                device_write_ends[device_key].append(span_end)

        # Track arrival timestamps for rate and interval calculations
        device_timestamps[device_key].append(pkt.timestamp)
        device_source_timestamps[device_key][pkt.src_ip].append(pkt.timestamp)

        if pkt.is_mock:
            device_is_mock[device_key] = True

    profiles: Dict[Tuple[str, int], DeviceProfile] = {}

    for device_key, fc_counter in device_fc_counts.items():
        dst_ip, unit_id = device_key
        masters = sorted(list(device_masters[device_key]))
        allowed_fcs = sorted(list(fc_counter.keys()))
        fc_dist = dict(sorted(fc_counter.items()))

        # Per-family address ranges
        address_ranges: Dict[str, List[int]] = {}
        for fam, s_list in sorted(device_family_starts[device_key].items()):
            e_list = device_family_ends[device_key][fam]
            if s_list and e_list:
                address_ranges[fam] = [min(s_list), max(e_list)]

        read_starts = device_read_starts[device_key]
        read_ends = device_read_ends[device_key]
        read_min = min(read_starts) if read_starts else None
        read_max = max(read_ends) if read_ends else None

        write_starts = device_write_starts[device_key]
        write_ends = device_write_ends[device_key]
        write_min = min(write_starts) if write_starts else None
        write_max = max(write_ends) if write_ends else None

        # Compute polling intervals across (source, device) pairs without retransmissions
        all_intervals: List[float] = []
        for src_ip, ts_list in device_source_timestamps[device_key].items():
            sorted_ts = sorted(ts_list)
            for i in range(1, len(sorted_ts)):
                delta = sorted_ts[i] - sorted_ts[i - 1]
                if delta >= 0.0:
                    all_intervals.append(delta)

        if all_intervals:
            mean_interval_ms = float(statistics.mean(all_intervals) * 1000.0)
            std_interval_ms = (
                float(statistics.stdev(all_intervals) * 1000.0)
                if len(all_intervals) > 1
                else 0.0
            )
        else:
            mean_interval_ms = 0.0
            std_interval_ms = 0.0

        # Compute max requests per second using a 1.0-second sliding window without retransmissions
        timestamps = sorted(device_timestamps[device_key])
        max_rps = 0.0
        if timestamps:
            left = 0
            for right in range(len(timestamps)):
                while timestamps[right] - timestamps[left] > 1.0:
                    left += 1
                window_count = right - left + 1
                if window_count > max_rps:
                    max_rps = float(window_count)

        last_seen = max(timestamps) if timestamps else 0.0
        total_samples = len(timestamps)

        profile = DeviceProfile(
            device_ip=dst_ip,
            unit_id=unit_id,
            is_master=False,
            allowed_function_codes=allowed_fcs,
            function_code_distribution=fc_dist,
            known_masters=masters,
            address_ranges=address_ranges,
            allowed_read_address_min=read_min,
            allowed_read_address_max=read_max,
            allowed_write_address_min=write_min,
            allowed_write_address_max=write_max,
            mean_polling_interval_ms=round(mean_interval_ms, 2),
            std_polling_interval_ms=round(std_interval_ms, 2),
            max_requests_per_second=float(max_rps),
            total_samples_observed=total_samples,
            last_seen_timestamp=last_seen,
            is_calibrated=True,
            is_mock=device_is_mock[device_key],
        )
        profiles[device_key] = profile

    return profiles


def save_profile(profile: DeviceProfile, out_path: str) -> None:
    """Serializes a single DeviceProfile to JSON."""
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(profile.model_dump_json(indent=2))


def load_profile(path: str) -> DeviceProfile:
    """Deserializes a single DeviceProfile from JSON."""
    with open(path, "r", encoding="utf-8") as f:
        return DeviceProfile.model_validate_json(f.read())


def save_profiles(
    profiles: Dict[Tuple[str, int], DeviceProfile], out_path: str
) -> None:
    """
    Serializes a dictionary of device profiles.
    If multiple profiles exist and out_path is provided, writes a JSON list or dict.
    If a single profile exists, saves that profile directly.
    """
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    if len(profiles) == 1:
        single = next(iter(profiles.values()))
        save_profile(single, out_path)
    else:
        serializable = {
            f"{k[0]}:{k[1]}": p.model_dump(mode="json")
            for k, p in profiles.items()
        }
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(serializable, f, indent=2)


def main() -> None:
    """CLI entry point for profiling Modbus PCAP files."""
    parser = argparse.ArgumentParser(
        description="Extract baseline DeviceProfile from Modbus/TCP PCAP capture."
    )
    parser.add_argument("pcap", help="Path to input .pcap file")
    parser.add_argument(
        "--out",
        default="data/processed/profiles/profile.json",
        help="Path to output JSON profile file (default: data/processed/profiles/profile.json)",
    )
    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        print(f"Error: PCAP file not found: {args.pcap}", file=sys.stderr)
        sys.exit(1)

    print(f"Profiling Modbus baseline traffic from: {args.pcap}")
    packets = list(stream_pcap(args.pcap))
    print(f"Parsed {len(packets)} total Modbus frames.")

    profiles = build_device_profiles(packets)
    print(f"Discovered {len(profiles)} Modbus device(s) from requests:\n")

    for key, prof in profiles.items():
        print(f"=== Device Profile: {prof.device_ip} (Unit ID: {prof.unit_id}) ===")
        print(f"  Known Masters:             {prof.known_masters}")
        print(f"  Allowed Function Codes:    {prof.allowed_function_codes}")
        print(f"  Function Code Counts:      {prof.function_code_distribution}")
        print(f"  Address Ranges (Family):   {prof.address_ranges}")
        print(f"  Read Address Range:        [{prof.allowed_read_address_min}, {prof.allowed_read_address_max}]")
        print(f"  Write Address Range:       [{prof.allowed_write_address_min}, {prof.allowed_write_address_max}]")
        print(f"  Mean Polling Interval:     {prof.mean_polling_interval_ms:.2f} ms (± {prof.std_polling_interval_ms:.2f} ms)")
        print(f"  Max Requests / Second:     {prof.max_requests_per_second:.1f} req/s")
        print(f"  Total Requests Analyzed:   {prof.total_samples_observed}")
        print(f"  Is Calibrated:             {prof.is_calibrated}")
        print()

    save_profiles(profiles, args.out)
    print(f"Profile saved to: {args.out}")


if __name__ == "__main__":
    main()

