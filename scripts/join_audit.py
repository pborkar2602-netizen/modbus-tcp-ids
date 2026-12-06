"""Loader accounting + join audit for the 1,549 length_inconsistent events.

1. Loads all CIC attack/attacker log CSVs through the fail-loud loader
   (03-21-2023-1-original.csv is replaced by the recovered file) and prints
   rows / loaded / skipped / first / last per file.
2. Joins the 1,549 cached events against the logs at shift 0 and shift +3 h.
   Match = nearest log row for the target IP within 5 s whose attack name
   contains "Length".
3. Prints the unmatched events at shift 0 grouped by target, date and hour,
   and the latest log timestamp per target on each event date.

Every table is followed by a code-computed arithmetic check.
"""
import sys
import json
import datetime
from pathlib import Path
from collections import Counter, defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scripts.corpus_census import find_cic_directory
from scripts.correlate_all_truncated import (
    load_all_attack_logs, build_log_index, find_nearest_in_list, CACHE_FILE,
)


def join(events, by_ip, all_logs, shift_h):
    out = []
    delta = datetime.timedelta(hours=shift_h)
    for ev in events:
        ev_dt = datetime.datetime.utcfromtimestamp(ev["ts"]) + delta
        src_ip, dst_ip = ev["flow"][0], ev["flow"][2]
        if ev["scenario"] == "external":
            cand = all_logs
        else:
            cand = by_ip.get(dst_ip) or by_ip.get(src_ip, [])
        best, gap = find_nearest_in_list(ev_dt, cand)
        ok = best is not None and gap <= 5.0 and "Length" in best["attack"]
        out.append((ev, ev_dt, ok, gap))
    return out


def stamp(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", file=sys.stderr, flush=True)


def main():
    cic_dir = find_cic_directory()
    events = json.load(open(CACHE_FILE, encoding="utf-8"))

    print("== B2. Loader accounting (all attack/attacker log CSVs) ==")
    stamp("loading logs")
    logs, stats = load_all_attack_logs(cic_dir, verbose=True)
    stamp("logs loaded")
    print(f"loaded log entries: {len(logs)}")
    by_ip, all_logs = build_log_index(logs)

    res = {s: join(events, by_ip, all_logs, s) for s in (0, 3)}
    stamp("join done")

    print("\n== B3. Matched fraction per scenario (<=5 s, attack name contains 'Length') ==")
    scen = sorted({e["scenario"] for e in events})
    fmt = "{:<20} {:>6} {:>14} {:>14} {:>14}"
    print(fmt.format("scenario", "total", "match_shift0", "match_shift+3h", "match_either"))
    T = M0 = M3 = ME = 0
    for sc in scen:
        idx = [i for i, e in enumerate(events) if e["scenario"] == sc]
        t = len(idx)
        m0 = sum(res[0][i][2] for i in idx)
        m3 = sum(res[3][i][2] for i in idx)
        me = sum(res[0][i][2] or res[3][i][2] for i in idx)
        print(fmt.format(sc, t, f"{m0} ({m0/t*100:.1f}%)", f"{m3} ({m3/t*100:.1f}%)", f"{me} ({me/t*100:.1f}%)"))
        T += t; M0 += m0; M3 += m3; ME += me
    print(fmt.format("TOTAL", T, f"{M0} ({M0/T*100:.1f}%)", f"{M3} ({M3/T*100:.1f}%)", f"{ME} ({ME/T*100:.1f}%)"))
    both = sum(res[0][i][2] and res[3][i][2] for i in range(len(events)))
    print(f"CHECK total={T} == len(events)={len(events)}: {T == len(events)}; "
          f"either={ME} == shift0+shift3-both = {M0}+{M3}-{both} = {M0 + M3 - both}: {ME == M0 + M3 - both}")

    unm = [r for r in res[0] if not r[2]]
    print(f"\n== B3. Unmatched at shift 0 by target, date, hour (n={len(unm)}) ==")
    grp = Counter()
    for ev, dt, ok, gap in unm:
        tgt = ev["flow"][2]
        grp[(tgt, dt.strftime("%Y-%m-%d"), dt.strftime("%H"), ev["scenario"])] += 1
    fmt2 = "{:<14} {:<10} {:>4} {:<20} {:>5}"
    print(fmt2.format("target", "date", "hour", "scenario", "count"))
    for k in sorted(grp):
        print(fmt2.format(*k, grp[k]))
    per_tgt = Counter()
    for k, v in grp.items():
        per_tgt[k[0]] += v
    print("per target:", dict(sorted(per_tgt.items())))
    print(f"CHECK sum(groups)={sum(grp.values())} == unmatched={len(unm)} == total-matched={T}-{M0}={T - M0}: "
          f"{sum(grp.values()) == len(unm) == T - M0}; per-target sum={sum(per_tgt.values())}")

    print("\n== Log coverage on each unmatched date: rows per target and last timestamp ==")
    dates = sorted({k[1] for k in grp})
    fmt3 = "{:<10} {:<14} {:>6} {:<23} {:<23}"
    print(fmt3.format("date", "target", "rows", "first_ts", "last_ts"))
    for d in dates:
        day = [l for l in logs if l["dt"].strftime("%Y-%m-%d") == d]
        tg = defaultdict(list)
        for l in day:
            tg[l["target_ip"]].append(l["dt"])
        for ip in sorted(set(tg) | {k[0] for k in grp if k[1] == d}):
            v = tg.get(ip, [])
            f_ = min(v).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if v else "-"
            l_ = max(v).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if v else "-"
            print(fmt3.format(d, ip, len(v), f_, l_))
        print(f"CHECK {d}: sum(rows per target)={sum(len(v) for v in tg.values())} == rows on date={len(day)}: "
              f"{sum(len(v) for v in tg.values()) == len(day)}")
    first_unm = min(dt for _, dt, _, _ in unm) if unm else None
    print(f"earliest unmatched event time (shift 0): {first_unm}")


if __name__ == "__main__":
    main()
