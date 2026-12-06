"""Correlate all 1,549 length_inconsistent events with ground-truth attack logs.

Full join for ALL 1,549 length_inconsistent events across the corpus:
- Matches CIC TargetIP within 1s and 5s
- Matches external by time with attacker log
- Evaluates shift 0 (pcap epoch read as UTC) and shift +3 h (the CIC page states ADT,
  UTC-3). Measured: shift 0 matches 1,441 / 1,549, shift +3 h matches 0
  (scripts/join_audit.py; docs/DECISIONS.md 2026-11-12).
- Reports matched fraction with 'Length' and fraction matching TransactionID
- Lists first 30 unmatched with gap and nearest log name
- Computes gap histogram
- Explains the 2 sample misses (vethc76bd3f-6 #186465, veth3614724-4 #1037904)
"""

import os
import sys
import time
import json
import struct
import socket
import csv
import datetime
from pathlib import Path
from collections import defaultdict, Counter
from concurrent.futures import ProcessPoolExecutor, as_completed

# Repo root
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_cic_dir, get_frazao_dir
from scripts.corpus_census import find_cic_directory
from scripts.reclassify_truncated_adus import (
    parse_pcap_truncated_events,
    load_attack_logs,
    log_progress,
)

CACHE_FILE = REPO_ROOT / "data" / "processed" / "length_inconsistent_cache.json"

def get_all_length_inconsistent_events(cic_dir, frazao_dir):
    """Extract or load cached 1,549 length_inconsistent events."""
    if CACHE_FILE.exists():
        log_progress(f"Loading cached events from {CACHE_FILE}...")
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            events = json.load(f)
        log_progress(f"Loaded {len(events)} cached length_inconsistent events.")
        return events

    log_progress("Extracting truncated events from PCAP files...")
    census_csv = REPO_ROOT / "data" / "processed" / "corpus_census.csv"
    with open(census_csv, "r", encoding="utf-8") as f:
        trunc_rows = [r for r in csv.DictReader(f) if int(r["skipped_truncated_adu"]) > 0]

    all_events = []
    num_workers = min(4, os.cpu_count() or 1)
    with ProcessPoolExecutor(max_workers=num_workers) as executor:
        tasks = []
        for r in trunc_rows:
            base = cic_dir if r["dataset"] == "cic" else frazao_dir
            full_path = str(base / r["relative_path"])
            tasks.append(executor.submit(
                parse_pcap_truncated_events, full_path, r["dataset"], r["scenario"], r["relative_path"]
            ))
        completed = 0
        for fut in as_completed(tasks):
            all_events.extend(fut.result())
            completed += 1
            if completed % 10 == 0 or completed == len(trunc_rows):
                log_progress(f"PCAP scan progress: {completed}/{len(trunc_rows)} files completed. Extracted {len(all_events)} events.")

    length_events = [ev for ev in all_events if ev["class"] == "length_inconsistent"]
    log_progress(f"Extracted {len(length_events)} length_inconsistent events.")

    # Convert payload bytes to hex for json caching
    serializable = []
    for ev in length_events:
        c = dict(ev)
        if isinstance(c.get("payload"), bytes):
            c["payload_hex"] = c["payload"].hex()
            del c["payload"]
        serializable.append(c)

    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(serializable, f)
    log_progress(f"Cached {len(serializable)} events to {CACHE_FILE}.")
    return serializable

# The original 2023-03-21 log stores timestamps as "MM:SS.f" (e.g. "07:40.5"),
# which strptime rejects on every row. The recovered file reconstructs full
# timestamps (scripts/verify_cic_xlsx.py) and is substituted here.
CORRUPT_0321_NAME = "03-21-2023-1-original.csv"
RECOVERED_0321 = REPO_ROOT / "data" / "processed" / "cic_log_0321_recovered.csv"


def _parse_ts(ts_str):
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(ts_str, fmt)
        except ValueError:
            pass
    return None


def load_all_attack_logs(cic_dir: Path, verbose: bool = True):
    """Load all CIC attack logs including 2-column external attacker CSVs.

    Fails loudly: every skipped row is counted per file and per reason, and
    the process exits non-zero if any file loads fewer rows than it has.
    Returns (logs, per_file_stats).
    """
    logs = []
    stats = []
    log_files = sorted(
        list(cic_dir.glob("attack/**/attack logs/**/*.csv"))
        + list(cic_dir.glob("attack/**/attacker logs/**/*.csv"))
    )
    for lf in log_files:
        src = RECOVERED_0321 if lf.name == CORRUPT_0321_NAME else lf
        rows = 0
        loaded = 0
        skipped = Counter()
        first_bad = None
        first_dt = None
        last_dt = None
        with open(src, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.reader(f)
            next(reader, None)  # header
            for row in reader:
                rows += 1
                if len(row) < 2:
                    skipped["short_row"] += 1
                    first_bad = first_bad or row
                    continue
                ts_str = row[0].strip()
                if len(row) >= 4:
                    tgt_ip = row[1].strip()
                    atk_name = row[2].strip()
                    tx_id = int(row[3].strip()) if row[3].strip().isdigit() else None
                elif len(row) == 3:
                    tgt_ip = row[1].strip()
                    atk_name = row[2].strip()
                    tx_id = None
                else:
                    # External attacker log: Timestamp,Attack
                    tgt_ip = "185.175.0.4"  # Target is always victim IED
                    atk_name = row[1].strip()
                    tx_id = None
                dt = _parse_ts(ts_str)
                if dt is None:
                    skipped["bad_timestamp"] += 1
                    first_bad = first_bad or row
                    continue
                loaded += 1
                first_dt = dt if first_dt is None or dt < first_dt else first_dt
                last_dt = dt if last_dt is None or dt > last_dt else last_dt
                logs.append({
                    "file": lf.name,
                    "dt": dt,
                    "target_ip": tgt_ip,
                    "attack": atk_name,
                    "tx_id": tx_id,
                })
        stats.append({
            "file": lf.name,
            "path": lf,
            "source": src,
            "rows": rows,
            "loaded": loaded,
            "skipped": sum(skipped.values()),
            "reasons": dict(skipped),
            "first_bad": first_bad,
            "first": first_dt,
            "last": last_dt,
        })

    bad = [s for s in stats if s["skipped"] > 0 or s["loaded"] < s["rows"]]
    if verbose or bad:
        print_load_table(stats)
    if bad:
        for s in bad:
            print(f"LOAD FAILURE: {s['file']} rows={s['rows']} loaded={s['loaded']} "
                  f"skipped={s['reasons']} first_bad_row={s['first_bad']!r}", file=sys.stderr)
        sys.exit(1)
    logs.sort(key=lambda x: x["dt"])
    return logs, stats


def print_load_table(stats):
    fmt = "{:<3} {:<42} {:>6} {:>6} {:>7}  {:<23}  {:<23}"
    print(fmt.format("#", "file", "rows", "loaded", "skipped", "first_ts", "last_ts"))
    for i, s in enumerate(stats, 1):
        name = s["file"] + (" [recovered]" if s["source"] == RECOVERED_0321 else "")
        f_ = s["first"].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if s["first"] else "-"
        l_ = s["last"].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if s["last"] else "-"
        print(fmt.format(i, name, s["rows"], s["loaded"], s["skipped"], f_, l_))
    R = sum(s["rows"] for s in stats)
    L = sum(s["loaded"] for s in stats)
    K = sum(s["skipped"] for s in stats)
    print(fmt.format("", "TOTAL", R, L, K, "", ""))
    print(f"CHECK files={len(stats)}; sum(rows)={R} == sum(loaded)+sum(skipped)={L}+{K}={L+K}: {R == L + K}; "
          f"per-file rows==loaded+skipped: {all(s['rows'] == s['loaded'] + s['skipped'] for s in stats)}")


def build_log_index(logs):
    """Index logs by target_ip for fast temporal lookup (bisection)."""
    by_ip = defaultdict(list)
    all_logs = []
    for l in logs:
        by_ip[l["target_ip"]].append(l)
        all_logs.append(l)
    
    for ip in by_ip:
        by_ip[ip].sort(key=lambda x: x["dt"])
    all_logs.sort(key=lambda x: x["dt"])
    return by_ip, all_logs

def find_nearest_in_list(target_dt, cand_logs, max_scan=50):
    """Binary search nearest datetime in sorted list of log entries."""
    if not cand_logs:
        return None, 999999.0
    import bisect
    # Extract dts
    # Binary search for position
    lo = 0
    hi = len(cand_logs)
    while lo < hi:
        mid = (lo + hi) // 2
        if cand_logs[mid]["dt"] < target_dt:
            lo = mid + 1
        else:
            hi = mid
    
    idx = lo
    best_entry = None
    best_delta = 999999.0
    
    start = max(0, idx - max_scan)
    end = min(len(cand_logs), idx + max_scan)
    for i in range(start, end):
        delta = abs((cand_logs[i]["dt"] - target_dt).total_seconds())
        if delta < best_delta:
            best_delta = delta
            best_entry = cand_logs[i]
            if delta < 0.001:
                break
    return best_entry, best_delta

def run_correlation():
    t0 = time.time()
    cic_dir = find_cic_directory()
    frazao_dir = get_frazao_dir()

    events = get_all_length_inconsistent_events(cic_dir, frazao_dir)
    log_progress(f"Total length_inconsistent events to correlate: {len(events)}")

    logs, _ = load_all_attack_logs(cic_dir)
    log_progress(f"Loaded {len(logs)} attack log entries.")
    by_ip, all_logs = build_log_index(logs)

    # Shift 0 vs shift +3 h (CIC page says ADT/UTC-3; data matches at shift 0 only)
    for offset_label, offset_delta in [("Direct UTC (+0h)", datetime.timedelta(0)), ("UTC (+3h)", datetime.timedelta(hours=3))]:
        print("\n" + "=" * 90)
        print(f"EVALUATING TIMESTAMPS: {offset_label}")
        print("=" * 90)
        
        results = []
        for ev in events:
            # Timestamp conversion
            ev_dt = datetime.datetime.utcfromtimestamp(ev["ts"]) + offset_delta
            flow = ev["flow"] # [src_ip, src_port, dst_ip, dst_port]
            src_ip = flow[0]
            dst_ip = flow[2]
            scenario = ev["scenario"]
            tid = ev["tid"]

            if scenario == "external":
                # External scenario matches by time against all external attacker logs
                cand_logs = all_logs
            else:
                # CIC compromised-scada / compromised-ied matches TargetIP
                # TargetIP is typically dst_ip (for requests) or src_ip (for responses)
                cand_logs = by_ip.get(dst_ip, [])
                if not cand_logs:
                    cand_logs = by_ip.get(src_ip, [])

            best_entry, best_delta = find_nearest_in_list(ev_dt, cand_logs)
            
            atk_name = best_entry["attack"] if best_entry else "None"
            log_file = best_entry["file"] if best_entry else "None"
            log_tx = best_entry["tx_id"] if best_entry else None

            is_length_atk = ("Length" in atk_name)
            is_within_1s = (best_delta <= 1.0)
            is_within_5s = (best_delta <= 5.0)
            tx_match = (log_tx is not None and log_tx == tid) or (tid == 0 and is_length_atk)

            results.append({
                "ev": ev,
                "ev_dt": ev_dt,
                "best_entry": best_entry,
                "best_delta": best_delta,
                "atk_name": atk_name,
                "log_file": log_file,
                "log_tx": log_tx,
                "is_length_atk": is_length_atk,
                "is_within_1s": is_within_1s,
                "is_within_5s": is_within_5s,
                "tx_match": tx_match,
            })

        # Scenario breakdown
        scenarios = sorted(list(set(r["ev"]["scenario"] for r in results)))
        
        print(f"\n--- Scenario Breakdown ({offset_label}) ---")
        hdr = f"{'Scenario':<22} | {'Total':>6} | {'Matched <1s (Len)':>18} | {'Matched <5s (Len)':>18} | {'TID Matched':>14}"
        print(hdr)
        print("-" * len(hdr))
        
        for sc in scenarios:
            sc_res = [r for r in results if r["ev"]["scenario"] == sc]
            tot = len(sc_res)
            m1 = sum(1 for r in sc_res if r["is_within_1s"] and r["is_length_atk"])
            m5 = sum(1 for r in sc_res if r["is_within_5s"] and r["is_length_atk"])
            tx_m = sum(1 for r in sc_res if r["is_within_5s"] and r["tx_match"])
            print(f"{sc:<22} | {tot:>6} | {m1:>10} ({m1/tot*100:5.1f}%) | {m5:>10} ({m5/tot*100:5.1f}%) | {tx_m:>7} ({tx_m/tot*100:5.1f}%)")
        print("-" * len(hdr))
        tot_all = len(results)
        tot_m1 = sum(1 for r in results if r["is_within_1s"] and r["is_length_atk"])
        tot_m5 = sum(1 for r in results if r["is_within_5s"] and r["is_length_atk"])
        tot_tx = sum(1 for r in results if r["is_within_5s"] and r["tx_match"])
        print(f"{'CORPUS TOTAL':<22} | {tot_all:>6} | {tot_m1:>10} ({tot_m1/tot_all*100:5.1f}%) | {tot_m5:>10} ({tot_m5/tot_all*100:5.1f}%) | {tot_tx:>7} ({tot_tx/tot_all*100:5.1f}%)")

        # Gap Histogram
        print(f"\n--- Time Gap Histogram ({offset_label}) ---")
        hist_bins = [
            ("< 0.05s", lambda d: d < 0.05),
            ("0.05s - 0.5s", lambda d: 0.05 <= d < 0.5),
            ("0.5s - 1.0s", lambda d: 0.5 <= d < 1.0),
            ("1.0s - 5.0s", lambda d: 1.0 <= d < 5.0),
            ("5.0s - 60s", lambda d: 5.0 <= d < 60.0),
            ("1m - 1h", lambda d: 60.0 <= d < 3600.0),
            ("> 1h (Unmatched date/IED)", lambda d: d >= 3600.0),
        ]
        for b_name, b_fn in hist_bins:
            cnt = sum(1 for r in results if b_fn(r["best_delta"]))
            len_cnt = sum(1 for r in results if b_fn(r["best_delta"]) and r["is_length_atk"])
            print(f"  {b_name:<30}: {cnt:>5} events ({cnt/tot_all*100:5.1f}%) | [with 'Length': {len_cnt:>5}]")

        # First 30 Unmatched Events (delta > 5s or not length attack)
        unmatched = [r for r in results if not (r["is_within_5s"] and r["is_length_atk"])]
        print(f"\n--- First 30 Unmatched / Divergent Events ({offset_label}, Total: {len(unmatched)}) ---")
        unm_hdr = f"{'#':<3} | {'PCAP File':<20} | {'Frame':<7} | {'PCAP Time':<23} | {'Target IP':<13} | {'TID':<5} | {'Gap (Delta)':<14} | {'Nearest Log':<18} | {'Nearest Attack Name'}"
        print(unm_hdr)
        print("-" * len(unm_hdr))
        for idx, r in enumerate(unmatched[:30], 1):
            fn = r["ev"]["fn"]
            pcap_f = r["ev"]["file_name"]
            pcap_t = r["ev_dt"].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
            tgt_ip = r["ev"]["flow"][2]
            tid = r["ev"]["tid"]
            gap_str = f"{r['best_delta']:+.3f}s" if r["best_delta"] < 86400 else f"{r['best_delta']/3600:+.1f}h"
            print(f"{idx:<3} | {pcap_f:<20} | #{fn:<6} | {pcap_t:<23} | {tgt_ip:<13} | {tid:<5} | {gap_str:<14} | {r['log_file']:<18} | {r['atk_name']}")
        print("-" * len(unm_hdr))

if __name__ == "__main__":
    run_correlation()
