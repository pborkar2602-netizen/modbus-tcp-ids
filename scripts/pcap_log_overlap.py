"""Pcap-window vs attack-log-window overlap for CIC attack captures (shift 0).

For every CIC attack pcap listed in data/processed/corpus_census.csv this
scans pcap record headers only (no payload parsing) to get the first and last
packet timestamps, interpreted as UTC (shift 0). It then compares each pcap
window with the [first, last] window of every attack/attacker log CSV of the
same scenario (logs loaded through the fail-loud loader). The same comparison
at shift +3 h is printed as a count for reference.

Pcap windows are cached in data/processed/cic_attack_pcap_windows.json.
Progress lines go to stderr with timestamps.
"""
import sys
import csv
import json
import struct
import datetime
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scripts.corpus_census import find_cic_directory
from scripts.correlate_all_truncated import load_all_attack_logs

CACHE = REPO_ROOT / "data" / "processed" / "cic_attack_pcap_windows.json"
CHUNK = 64 * 1024 * 1024


def stamp(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", file=sys.stderr, flush=True)


def pcap_window(path):
    """Return (first_ts, last_ts, n_records) from classic pcap record headers."""
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = gh[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise RuntimeError(f"not classic pcap: {path} magic={magic.hex()}")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        div = 1e9 if nano else 1e6
        hdr = struct.Struct(endian + "IIII")
        first = last = None
        n = 0
        buf = b""
        pos = 0
        while True:
            if len(buf) - pos < 16:
                more = f.read(CHUNK)
                buf = buf[pos:] + more
                pos = 0
                if len(buf) < 16:
                    break
            sec, frac, incl, _ = hdr.unpack_from(buf, pos)
            ts = sec + frac / div
            if first is None:
                first = ts
            last = ts
            n += 1
            need = 16 + incl
            if len(buf) - pos >= need:
                pos += need
            else:
                skip = need - (len(buf) - pos)
                buf = b""
                pos = 0
                f.seek(skip, 1)
        return first, last, n


def main():
    cic_dir = find_cic_directory()
    with open(REPO_ROOT / "data" / "processed" / "corpus_census.csv", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["dataset"] == "cic" and r["relative_path"].startswith("attack/")]

    windows = json.load(open(CACHE, encoding="utf-8")) if CACHE.exists() else {}
    todo = [r for r in rows if r["relative_path"] not in windows]
    stamp(f"{len(rows)} attack pcaps; {len(todo)} to scan")
    with ProcessPoolExecutor(max_workers=4) as ex:
        futs = {ex.submit(pcap_window, str(cic_dir / r["relative_path"])): r for r in todo}
        for i, fu in enumerate(as_completed(futs), 1):
            r = futs[fu]
            first, last, n = fu.result()
            windows[r["relative_path"]] = {"first": first, "last": last, "records": n}
            stamp(f"scanned {i}/{len(todo)} {r['relative_path']} records={n}")
    CACHE.write_text(json.dumps(windows, indent=1), encoding="utf-8")

    bad_n = [(r["relative_path"], windows[r["relative_path"]]["records"], int(r["packets"]))
             for r in rows if windows[r["relative_path"]]["records"] != int(r["packets"])]
    print(f"CHECK records scanned == census packets for all {len(rows)} pcaps: {not bad_n} {bad_n[:5]}")

    logs, stats = load_all_attack_logs(cic_dir, verbose=False)
    log_win = []
    for s in stats:
        scen = Path(s["path"]).relative_to(cic_dir).parts[1]
        log_win.append((scen, s["file"], s["first"], s["last"]))

    def overlaps(rel, shift_h):
        w = windows[rel]
        scen = Path(rel).parts[1]
        a = datetime.datetime.utcfromtimestamp(w["first"]) + datetime.timedelta(hours=shift_h)
        b = datetime.datetime.utcfromtimestamp(w["last"]) + datetime.timedelta(hours=shift_h)
        return a, b, [lf for (sc, lf, f0, f1) in log_win if sc == scen and f0 <= b and f1 >= a]

    print("\n== C. CIC attack pcap windows vs same-scenario log windows, shift 0 (UTC) ==")
    fmt = "{:<3} {:<88} {:<19} {:<19} {:>4} {:>4}  {}"
    print(fmt.format("#", "pcap", "first_utc", "last_utc", "ov0", "ov3", "overlapping logs (shift 0)"))
    no0 = []
    per_scen = {}
    n0 = n3 = 0
    for i, r in enumerate(sorted(rows, key=lambda r: r["relative_path"]), 1):
        rel = r["relative_path"]
        a, b, ov = overlaps(rel, 0)
        _, _, ov3 = overlaps(rel, 3)
        scen = Path(rel).parts[1]
        d = per_scen.setdefault(scen, [0, 0, 0])
        d[0] += 1
        if ov:
            d[1] += 1; n0 += 1
        else:
            d[2] += 1; no0.append(rel)
        if ov3:
            n3 += 1
        print(fmt.format(i, rel, a.strftime("%Y-%m-%d %H:%M:%S"), b.strftime("%Y-%m-%d %H:%M:%S"),
                         len(ov), len(ov3), ", ".join(ov)))
    print("\nper scenario (total, overlapping >=1 log at shift 0, overlapping none):")
    for k in sorted(per_scen):
        print(f"  {k:<18} {per_scen[k]}")
    tot = sum(v[0] for v in per_scen.values())
    print(f"CHECK pcaps={len(rows)} == sum(per-scenario)={tot}; overlap0+none0={n0}+{len(no0)}={n0 + len(no0)}: "
          f"{len(rows) == tot == n0 + len(no0)}; overlapping at shift +3h: {n3}")
    print("pcaps overlapping no log window at shift 0:")
    for rel in no0:
        print("  " + rel)


if __name__ == "__main__":
    main()
