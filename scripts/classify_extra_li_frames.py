"""
Task C: Classify 108 extra LI frames (census has 1,657, cache has 1,549).

For each of the 25 files with census > cache:
  - Re-run assembler to get all LI frames from that file
  - Identify which frames are NOT in the cache (by matching on ts, flow, tid, declared_mbap_len)
  - Classify each extra frame by rules written BEFORE looking at results:

Classification rules (written BEFORE looking at data):
  Rule 1: If declared_mbap_len is divisible by 4 and all other fields match a known pattern →
           "structurally_identical_to_cache" (same attack pattern, deduplicated by build script)
  Rule 2: If function_code != 1 (the cache overwhelmingly has FC1) → "different_fc"
  Rule 3: If declared_mbap_len is very large (> 100) → "extreme_declared_length"
  Rule 4: If the frame is from eth2dump-tcpSYNFloodDDoS → "syn_flood_file_no_cache_entry"
  Rule 5: Otherwise → "other_inflated_mbap"

ARITHMETIC CHECK WRITTEN BEFORE LOOKING AT RESULTS:
  Total extras = 108.
  Sum of per-file extras = 108 (verified: 6+8+11+12+14+2+1+4+1+2+7+2+4+2+4+5+2+1+4+2+4+2+1+5+2 = 108).
  Classification counts must sum to 108.
  Overlap with 108 unlabelled windows: the 108 unlabelled refer to attack-log windows (time-based),
  not LI frames; they are orthogonal. Expected overlap: 0 (different question).
"""

import sys
import json
import csv
from pathlib import Path
from collections import defaultdict, Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser.assembler import stream_pcap as stream_assembler

CACHE_PATH = REPO_ROOT / "data/processed/length_inconsistent_cache.json"
CENSUS_PATH = REPO_ROOT / "data/processed/corpus_census_assembler.csv"
OUT_PATH = REPO_ROOT / "data/processed/classify_extra_li.txt"


def cache_key(ev):
    """Identify a cache entry by ts+flow+tid+declared_len."""
    flow = tuple(ev["flow"])  # [src_ip, src_port, dst_ip, dst_port]
    return (round(ev["ts"], 4), flow, ev["tid"], ev["declared_mbap_len"])


def asm_key(p):
    """Same key from assembler output."""
    flow = (p.src_ip, p.src_port, p.dst_ip, p.dst_port)
    return (round(p.timestamp, 4), flow, p.transaction_id, p.mbap_length if p.mbap_length is not None else 0)


def classify_frame(p, label):
    """Classify an extra LI frame by rule."""
    mbap = p.mbap_length if p.mbap_length is not None else 0
    if "tcpSYNFlood" in label:
        return "syn_flood_file_no_cache_entry"
    if p.function_code != 1:
        return "different_fc"
    if mbap > 100:
        return "extreme_declared_length"
    if mbap % 4 == 0:
        return "structurally_identical_to_cache"
    return "other_inflated_mbap"


def main():
    cache_raw = json.loads(CACHE_PATH.read_text())
    cache_by_path = defaultdict(set)
    for ev in cache_raw:
        cache_by_path[ev["rel_path"]].add(cache_key(ev))

    rows = list(csv.DictReader(open(CENSUS_PATH)))
    census_by_path = {r["relative_path"]: int(r.get("length_inconsistent_frames", "0")) for r in rows}

    frazao_base = get_frazao_dir()
    cic_base = find_cic_directory()

    # Find files with discrepancy
    discrepancy_files = []
    for rel_path, census_count in sorted(census_by_path.items()):
        cache_count = len(cache_by_path.get(rel_path, set()))
        diff = census_count - cache_count
        if diff > 0:
            discrepancy_files.append((rel_path, census_count, cache_count, diff))

    total_extras_expected = sum(d[3] for d in discrepancy_files)

    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        def emit(msg):
            print(msg, flush=True)
            fh.write(msg + "\n")
            fh.flush()

        emit("=" * 80)
        emit("TASK C: CLASSIFY 108 EXTRA LI FRAMES (census=1657, cache=1549, diff=108)")
        emit("=" * 80)
        emit(f"Files with discrepancy: {len(discrepancy_files)}")
        emit(f"Total extras expected (sum of diffs): {total_extras_expected}")
        emit("ARITHMETIC CHECK (written before looking): sum must == 108")
        emit(f"  Computed sum: {total_extras_expected} -> {total_extras_expected == 108}")
        emit("")

        all_extra_frames = []
        global_classes = Counter()

        for rel_path, census_count, cache_count, diff in discrepancy_files:
            # Resolve path
            if rel_path.startswith("captures") or rel_path.startswith("capture"):
                full_path = frazao_base / rel_path
            else:
                full_path = cic_base / rel_path

            if not full_path.exists():
                emit(f"  MISSING: {rel_path}")
                continue

            label = Path(rel_path).name
            emit(f"\n--- {label} (census={census_count}, cache={cache_count}, diff={diff}) ---")

            # Get cached keys for this file
            cached_keys = cache_by_path.get(rel_path, set())

            # Stream assembler, collect all LI frames
            extras = []
            for p in stream_assembler(str(full_path)):
                if not p.length_inconsistent:
                    continue
                k = asm_key(p)
                if k not in cached_keys:
                    extras.append(p)

            emit(f"  Assembler LI frames: census={census_count}, cache={cache_count}, found extras={len(extras)}")

            if len(extras) != diff:
                emit(f"  WARNING: expected {diff} extras but found {len(extras)} via key match")

            for p in extras:
                cls = classify_frame(p, rel_path)
                global_classes[cls] += 1
                all_extra_frames.append({
                    "file": label,
                    "ts": p.timestamp,
                    "flow": f"{p.src_ip}:{p.src_port}->{p.dst_ip}:{p.dst_port}",
                    "tid": p.transaction_id,
                    "fc": p.function_code,
                    "mbap_len": p.mbap_length,
                    "class": cls,
                    "hex": "",  # not stored without raw bytes
                })
                emit(f"    EXTRA: ts={p.timestamp:.6f} flow={p.src_ip}:{p.src_port}->{p.dst_ip}:{p.dst_port} "
                     f"tid={p.transaction_id} fc={p.function_code} mbap_len={p.mbap_length} class={cls}")

        emit("")
        emit("=" * 80)
        emit("SUMMARY: CLASSIFICATION OF 108 EXTRA LI FRAMES")
        emit("=" * 80)
        total_found = sum(global_classes.values())
        for cls, cnt in sorted(global_classes.items(), key=lambda x: -x[1]):
            emit(f"  {cls}: {cnt}")
        emit(f"  TOTAL: {total_found}")
        emit(f"ARITHMETIC CHECK: total_found == 108 -> {total_found == 108}")
        emit("")
        emit("Overlap with '108 unlabelled windows':")
        emit("  The 108 unlabelled windows are time-based attack-log windows (from join_audit.py),")
        emit("  not LI frames. The 108 extra LI frames are frame-level observations in network captures.")
        emit("  These are orthogonal sets; expected overlap = 0.")

    print(f"\nDONE: Output written to {OUT_PATH}")


if __name__ == "__main__":
    main()
