#!/usr/bin/env python3
"""
Frazao Dataset File Parser and Inventory.

Parses Frazao PCAP filenames against the official published naming format:
  <interface>dump-<attack>-<subtype>-<attack duration>-<capture duration>_<run>.pcap
Example:
  eth2dump-mitm-change-15m-0,5h_1.pcap

Writes:
  data/processed/frazao_files.csv
"""

import os
import re
import csv
from pathlib import Path
from collections import Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
FRAZAO_RAW_DIR = REPO_ROOT / "data" / "raw" / "frazao"
OUTPUT_CSV = REPO_ROOT / "data" / "processed" / "frazao_files.csv"

# Official format regex:
# <interface>dump - <attack> - <subtype> - <attack_duration>m - <capture_duration>h _ <run>.pcap
OFFICIAL_REGEX = re.compile(
    r"^(?P<interface>[a-zA-Z0-9]+)dump-"
    r"(?P<attack>[a-zA-Z0-9]+)-"
    r"(?P<subtype>[a-zA-Z0-9]+)-"
    r"(?P<atk_dur>[0-9]+)m-"
    r"(?P<cap_dur>[0-9]+(?:,[0-9]+)?)h_"
    r"(?P<run>[0-9]+)\.pcap$"
)


def main():
    if not FRAZAO_RAW_DIR.exists():
        print(f"Error: Frazao directory {FRAZAO_RAW_DIR} does not exist.")
        return

    # Find all pcaps excluding __MACOSX
    all_pcaps = sorted([
        p for p in FRAZAO_RAW_DIR.rglob("*.pcap")
        if "__MACOSX" not in p.parts
    ])

    print(f"Total Frazao PCAP files discovered: {len(all_pcaps)}")

    rows = []
    unparsed_files = []
    scenario_counts = Counter()

    for p in all_pcaps:
        rel_path = p.relative_to(FRAZAO_RAW_DIR).as_posix()
        fname = p.name
        size_bytes = p.stat().st_size
        parent_scenario = p.parent.name
        scenario_counts[parent_scenario] += 1

        match = OFFICIAL_REGEX.match(fname)
        if match:
            gd = match.groupdict()
            cap_hr_str = gd["cap_dur"].replace(",", ".")
            rows.append({
                "path": rel_path,
                "scenario": gd["attack"],
                "subtype": gd["subtype"],
                "attack_minutes": int(gd["atk_dur"]),
                "capture_hours": float(cap_hr_str),
                "run": int(gd["run"]),
                "size_bytes": size_bytes,
            })
        else:
            # Does not conform cleanly to official 5-part schema: do NOT guess
            unparsed_files.append((rel_path, fname, parent_scenario))
            rows.append({
                "path": rel_path,
                "scenario": parent_scenario,
                "subtype": "",
                "attack_minutes": "",
                "capture_hours": "",
                "run": "",
                "size_bytes": size_bytes,
            })

    # Ensure output dir exists
    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "path", "scenario", "subtype", "attack_minutes",
        "capture_hours", "run", "size_bytes"
    ]
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nWrote {len(rows)} records to {OUTPUT_CSV}")

    print("\nCounts per scenario:")
    for sc in sorted(scenario_counts.keys()):
        print(f"  {sc}: {scenario_counts[sc]}")
    total_scenarios = sum(scenario_counts.values())
    print(f"Total across all scenarios: {total_scenarios}")

    print(f"\nFiles cleanly matching official format: {len(rows) - len(unparsed_files)}")
    print(f"Files NOT matching official format (unparsed, not guessed): {len(unparsed_files)}")
    print("\nListing of non-conforming filenames:")
    for rel_path, fname, sc in unparsed_files:
        print(f"  [{sc}] {fname} -> {rel_path}")


if __name__ == "__main__":
    main()
