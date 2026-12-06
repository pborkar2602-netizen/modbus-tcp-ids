"""
Baseline Behavioral Profiling for New Modbus Datasets
Constructs empirical DeviceProfile instances using the bounded per-flow reassembler for:
1. Lemay & Fernandez: Modbus_polling_only_6RTU(2).pcap
2. Factory I/O (Zero-SWARM / OpenPLC): ZeroSWARM_Normal_data_v2b.pcap

Saves generated profiles to data/processed/profiles/ and prints field-by-field profile summary tables
with pre-written code-computed arithmetic checks.
"""

import os
import sys
import json
import numpy as np
from pathlib import Path
from collections import defaultdict
from typing import Dict, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.parser.assembler import stream_pcap as stream_assembler
from backend.profiler.profiler import build_device_profiles
from backend.schemas.contracts import DeviceProfile

PROFILES_DIR = REPO_ROOT / "data/processed/profiles"
REPORT_PATH = REPO_ROOT / "data/processed/new_datasets_profiles_report.txt"

LEMAY_BASELINE_PCAP = REPO_ROOT / "data/raw/lemay_fernandez/Modbus_polling_only_6RTU(2).pcap"
FACTORY_BASELINE_PCAP = REPO_ROOT / "data/raw/factory_io/ZeroSWARM_Normal_data_v2b.pcap"


def pydantic_to_dict(profile_obj):
    if hasattr(profile_obj, "model_dump"):
        return profile_obj.model_dump()
    return profile_obj.dict()


def build_master_device_fc_profiles(pkts):
    groups = defaultdict(list)
    for p in pkts:
        if p.is_request and not p.is_retransmission and not p.length_inconsistent:
            key = (p.src_ip, p.dst_ip, p.unit_id, p.function_code)
            groups[key].append(p)
    
    mdfc_profiles = {}
    for (master, dst_ip, unit_id, fc), group_pkts in sorted(groups.items()):
        timestamps = sorted(p.timestamp for p in group_pkts)
        deltas = np.diff(timestamps) if len(timestamps) > 1 else []
        mean_dt = float(np.mean(deltas) * 1000.0) if len(deltas) > 0 else 0.0
        std_dt = float(np.std(deltas) * 1000.0) if len(deltas) > 0 else 0.0
        addrs = [p.start_address for p in group_pkts if p.start_address is not None]
        mdfc_profiles[f"{master}->{dst_ip}:{unit_id}[FC{fc}]"] = {
            "master": master,
            "device_ip": dst_ip,
            "unit_id": unit_id,
            "function_code": fc,
            "count": len(group_pkts),
            "address_range": [min(addrs), max(addrs)] if addrs else None,
            "mean_polling_interval_ms": round(mean_dt, 2),
            "std_polling_interval_ms": round(std_dt, 2),
        }
    return mdfc_profiles

def profile_and_save(pcap_path: Path, tag: str) -> Dict[Tuple[str, int], DeviceProfile]:
    print(f"[{tag}] Profiling {pcap_path.name} with bounded assembler...", flush=True)
    pkts = list(stream_assembler(str(pcap_path)))
    profiles = build_device_profiles(pkts)

    out_path = PROFILES_DIR / f"profile_{tag}_assembler.json"
    serializable = {f"{k[0]}_{k[1]}": pydantic_to_dict(v) for k, v in profiles.items()}

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(serializable, f, indent=2)
    print(f"[{tag}] Saved profile with {len(profiles)} device(s) to {out_path.name}", flush=True)

    # Save per-(master, device, FC) profiles
    mdfc = build_master_device_fc_profiles(pkts)
    mdfc_path = PROFILES_DIR / f"profile_{tag}_mdfc.json"
    with open(mdfc_path, "w", encoding="utf-8") as f:
        json.dump(mdfc, f, indent=2)
    print(f"[{tag}] Saved {len(mdfc)} (master, device, FC) profile(s) to {mdfc_path.name}", flush=True)

    return profiles, pkts


def format_profiles_report(title: str, profiles: Dict[Tuple[str, int], DeviceProfile], pkts) -> str:
    lines = []
    lines.append("=" * 110)
    lines.append(f"BASELINE DEVICE PROFILE REPORT: {title.upper()}")
    lines.append("=" * 110)
    lines.append(f"Discovered Unique Physical/Logical Devices: {len(profiles)}")
    lines.append("-" * 110)

    # Pre-computation of arithmetic check variables
    total_samples = 0
    device_total_fcs = 0

    for dev_key, prof in sorted(profiles.items()):
        dst_ip, unit_id = dev_key
        lines.append(f"\n[Device Target: {dst_ip} | Unit ID: {unit_id}]")
        lines.append(f"  Authorized Masters (known_masters):     {prof.known_masters}")
        lines.append(f"  Total Request Samples (observed):       {prof.total_samples_observed}")
        lines.append(f"  Allowed Function Codes:                 {prof.allowed_function_codes}")
        lines.append(f"  Function Code Distribution:             {dict(prof.function_code_distribution)}")
        lines.append(f"  Address Ranges by Memory Family:        {prof.address_ranges}")
        lines.append(f"  Legacy Read Range [min, max]:           [{prof.allowed_read_address_min}, {prof.allowed_read_address_max}]")
        lines.append(f"  Legacy Write Range [min, max]:          [{prof.allowed_write_address_min}, {prof.allowed_write_address_max}]")
        lines.append(f"  Mean Polling Interval:                  {prof.mean_polling_interval_ms:.4f} ms")
        std_ms = prof.std_polling_interval_ms if prof.std_polling_interval_ms is not None else 0.0
        lines.append(f"  Std Dev Polling Interval:               {std_ms:.4f} ms")
        lines.append(f"  Max Request Rate (1s sliding window):   {prof.max_requests_per_second:.4f} req/s")

        total_samples += prof.total_samples_observed
        device_total_fcs += sum(prof.function_code_distribution.values())

    # Code-computed Arithmetic Check
    lines.append("\n" + "-" * 110)
    lines.append("CODE-COMPUTED ARITHMETIC INTEGRITY CHECKS:")
    # Check 1: total samples equals sum of FC distribution
    chk1 = (total_samples == device_total_fcs)
    lines.append(f"  1. sum(profile.total_samples_observed) [{total_samples}] == sum(profile.fc_distribution) [{device_total_fcs}] -> {chk1}")

    # Check 2: total samples matches non-retransmitted, non-LI requests in parsed packet stream
    expected_requests = sum(
        1 for p in pkts
        if p.is_request and not p.is_retransmission and not p.length_inconsistent
    )
    chk2 = (total_samples == expected_requests)
    lines.append(f"  2. sum(profile.total_samples_observed) [{total_samples}] == stream non-retx requests [{expected_requests}] -> {chk2}")
    lines.append("=" * 110)

    assert chk1, "Arithmetic Check 1 FAILED: total samples != fc distribution sum"
    assert chk2, "Arithmetic Check 2 FAILED: total samples != expected requests in packet stream"

    return "\n".join(lines)


def main():
    PROFILES_DIR.mkdir(parents=True, exist_ok=True)
    all_reports = []

    # 1. Lemay & Fernandez
    if LEMAY_BASELINE_PCAP.exists():
        lemay_profs, lemay_pkts = profile_and_save(LEMAY_BASELINE_PCAP, "lemay")
        lemay_rep = format_profiles_report("Lemay & Fernandez SCADA (Modbus_polling_only_6RTU)", lemay_profs, lemay_pkts)
        all_reports.append(lemay_rep)
    else:
        all_reports.append(f"[ERROR] Missing {LEMAY_BASELINE_PCAP}")

    # 2. Factory I/O
    if FACTORY_BASELINE_PCAP.exists():
        fact_profs, fact_pkts = profile_and_save(FACTORY_BASELINE_PCAP, "factory_io")
        fact_rep = format_profiles_report("Factory I/O OpenPLC (ZeroSWARM_Normal_data_v2b)", fact_profs, fact_pkts)
        all_reports.append(fact_rep)
    else:
        all_reports.append(f"[ERROR] Missing {FACTORY_BASELINE_PCAP}")

    full_output = "\n\n".join(all_reports)
    print("\n" + full_output)

    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        f.write(full_output)
    print(f"\nWritten full report to {REPORT_PATH}")


if __name__ == "__main__":
    main()
