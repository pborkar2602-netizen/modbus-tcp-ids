"""Evidence for the CIC join in scripts/join_audit.py.

K1. Prints the exact match rule (source of join() and find_nearest_in_list())
    plus the attack names that pass the "Length" substring test.
K2. Null controls: the same join at shifts -3 h, -1 h, -10 min, 0, +10 min,
    +1 h, +3 h, matched counts per scenario.
K3. External scenario chance level: for the external-attacker log(s), the
    fraction of randomly placed windows (seeded, n=1,000) inside the log's
    time span that (a) contain any log row within a 1 s window, (b) contain
    any log row within +-5 s, (c) satisfy the full match rule (nearest row
    within 5 s has "Length" in its attack name).

Usage: python -u scripts/join_controls.py <report_path>
Report is written as UTF-8; timestamped progress goes to stdout.
"""
import sys
import json
import random
import inspect
import datetime
from pathlib import Path
from collections import Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scripts.corpus_census import find_cic_directory
from scripts.correlate_all_truncated import (
    load_all_attack_logs, build_log_index, find_nearest_in_list, CACHE_FILE,
)
from scripts.join_audit import join

SEED = 20231113
N_SAMPLES = 1000
SHIFTS = [("-3 h", -3.0), ("-1 h", -1.0), ("-10 min", -10 / 60), ("0", 0.0),
          ("+10 min", 10 / 60), ("+1 h", 1.0), ("+3 h", 3.0)]


def stamp(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", flush=True)


def main(report_path):
    lines = []
    w = lines.append
    cic_dir = find_cic_directory()
    events = json.load(open(CACHE_FILE, encoding="utf-8"))
    stamp("loading logs")
    logs, stats = load_all_attack_logs(cic_dir, verbose=False)
    by_ip, all_logs = build_log_index(logs)
    stamp(f"logs loaded: {len(logs)}")

    # ---------------- K1 ----------------
    w("== K1. Match rule used by scripts/join_audit.py (source printed verbatim) ==")
    w(inspect.getsource(join).rstrip())
    w("")
    w(inspect.getsource(find_nearest_in_list).rstrip())
    w("")
    w("Summary derived from the source above:")
    w("- Event time = utcfromtimestamp(pcap epoch) + shift.")
    w("- Candidate rows: compromised-* events -> log rows whose TargetIP equals the event's dst IP;")
    w("  if none exist for that IP, rows whose TargetIP equals the event's src IP.")
    w("  external events -> ALL loaded log rows (every scenario), not only the external-attacker log.")
    w("- Nearest row by absolute time difference (bisect, then scan +-50 rows).")
    w("- Match = nearest row exists AND |gap| <= 5.0 s AND the substring 'Length' (case-sensitive)")
    w("  occurs in that row's attack name. Only the single nearest row is tested.")
    w("- TransactionID is NOT compared by the match rule.")
    names = Counter(l["attack"] for l in logs)
    len_names = {k: v for k, v in names.items() if "Length" in k}
    w(f"distinct attack names: {len(names)}; names containing 'Length': {len(len_names)}")
    for k, v in sorted(len_names.items()):
        w(f"  {k!r}: {v} rows")
    w(f"CHECK sum(rows of 'Length' names)={sum(len_names.values())}; "
      f"all-name rows={sum(names.values())} == loaded={len(logs)}: {sum(names.values()) == len(logs)}")

    # TID agreement among shift-0 matches (informational, not part of the rule)
    r0 = join(events, by_ip, all_logs, 0.0)
    tid_eq = tid_cmp = 0
    for ev, dt, ok, gap in r0:
        if not ok:
            continue
        cand = all_logs if ev["scenario"] == "external" else (by_ip.get(ev["flow"][2]) or by_ip.get(ev["flow"][0], []))
        best, _ = find_nearest_in_list(dt, cand)
        if best["tx_id"] is not None:
            tid_cmp += 1
            tid_eq += int(best["tx_id"] == ev["tid"])
    m0 = sum(ok for _, _, ok, _ in r0)
    w(f"informational, shift 0: matched={m0}; matched rows with a TransactionID column={tid_cmp}; "
      f"of those, TransactionID equal to the event's={tid_eq}; without TID column={m0 - tid_cmp}")

    # ---------------- K2 ----------------
    stamp("null controls")
    w("")
    w("== K2. Null controls: same join at shifted event times ==")
    scen = sorted({e["scenario"] for e in events})
    tot = Counter(e["scenario"] for e in events)
    fmt = "{:<8} " + " ".join(["{:>18}"] * len(scen)) + " {:>14}"
    w(fmt.format("shift", *[f"{s} (n={tot[s]})" for s in scen], f"TOTAL (n={len(events)})"))
    for label, sh in SHIFTS:
        res = r0 if sh == 0 else join(events, by_ip, all_logs, sh)
        per = Counter(ev["scenario"] for ev, _, ok, _ in res if ok)
        T = sum(per.values())
        w(fmt.format(label, *[per[s] for s in scen], f"{T} ({T / len(events) * 100:.1f}%)"))
        assert T == sum(ok for _, _, ok, _ in res)
    w(f"CHECK each row: sum(per-scenario) == TOTAL (asserted); scenario sizes sum "
      f"{sum(tot.values())} == {len(events)}: {sum(tot.values()) == len(events)}")

    # ---------------- K3 ----------------
    stamp("external chance level")
    w("")
    w("== K3. External scenario: chance level of the time-only match ==")
    ext_events = [(ev, dt) for ev, dt, ok, gap in r0 if ev["scenario"] == "external"]
    for ev, dt in ext_events:
        w(f"external event: {ev['file_name']} frame #{ev['fn']} time(shift 0)={dt} flow={ev['flow']}")
    ext_stats = [s for s in stats if Path(s["path"]).relative_to(cic_dir).parts[1] == "external"]
    ext_files = {s["file"] for s in ext_stats}
    w("external-attacker log files:")
    for s in ext_stats:
        w(f"  {s['file']}: rows={s['rows']} loaded={s['loaded']} first={s['first']} last={s['last']}")
    w(f"CHECK external rows total={sum(s['rows'] for s in ext_stats)} == loaded total={sum(s['loaded'] for s in ext_stats)}")
    ev_dates = {dt.date() for _, dt in ext_events}
    targets = [s for s in ext_stats if s["first"].date() in ev_dates or s["last"].date() in ev_dates]
    rng = random.Random(SEED)
    for s in targets:
        rows = [l for l in logs if l["file"] == s["file"]]
        span = (s["last"] - s["first"]).total_seconds()
        w(f"\nlog used for chance level: {s['file']} rows={len(rows)} span={span:.1f} s "
          f"({s['first']} .. {s['last']}); seed={SEED}; samples={N_SAMPLES}")
        a = b = c = 0
        for _ in range(N_SAMPLES):
            t = s["first"] + datetime.timedelta(seconds=rng.uniform(0, span))
            best, gap = find_nearest_in_list(t, rows)
            # (a) any row in the 1-second window [t, t+1)
            nb, _ = find_nearest_in_list(t + datetime.timedelta(seconds=0.5), rows)
            if nb is not None and 0 <= (nb["dt"] - t).total_seconds() < 1.0:
                a += 1
            if gap <= 5.0:
                b += 1
                if "Length" in best["attack"]:
                    c += 1
        w(f"(a) 1 s window [t, t+1) contains a log row: {a}/{N_SAMPLES} = {a / N_SAMPLES:.3f}")
        w(f"(b) a log row within +-5 s of t:            {b}/{N_SAMPLES} = {b / N_SAMPLES:.3f}")
        w(f"(c) full rule (nearest within 5 s is 'Length'): {c}/{N_SAMPLES} = {c / N_SAMPLES:.3f}")
        w(f"CHECK c <= b: {c <= b}; counts within 0..{N_SAMPLES}: {0 <= a <= N_SAMPLES and 0 <= b <= N_SAMPLES}")
        ln = sum("Length" in l["attack"] for l in rows)
        w(f"rows in this log with 'Length' in the name: {ln}/{len(rows)}")
    other = [l for l in all_logs if l["file"] not in ext_files and l["dt"].date() in ev_dates]
    w(f"non-external log rows on the external event dates {sorted(str(d) for d in ev_dates)}: {len(other)}")

    Path(report_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    stamp(f"report written: {report_path}")


if __name__ == "__main__":
    main(sys.argv[1])
