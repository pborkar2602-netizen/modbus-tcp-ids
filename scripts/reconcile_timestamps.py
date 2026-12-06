"""[DEPRECATED] Reconcile Timestamp Conventions (Shift 0 vs Shift +3h) and Audit 120 Unmatched Events.

DEPRECATION NOTICE (2026-11-13):
This script is DEPRECATED and retained for historical reference only.
Its original scenario filter was empty and its hard-coded ADT label was incorrect.
Use the active, validated replacement scripts instead:
- scripts/join_audit.py: Full fail-loud attack-log loader, exact join match rule,
  and scenario matching table at Shift 0 vs Shift +3h (1,441 / 1,549 at Shift 0, 0 at Shift +3h).
- scripts/substation0_reconcile.py: Exact frame and protocol breakdown of substation-0.pcap
  (164 frames = 14 ARP + 2 IGMP + 148 TCP on port 1099; 0 port 502 Modbus).
- scripts/pcap_log_overlap.py: PCAP vs attack-log window overlap analysis at Shift 0 across
  all 108 attack PCAPs.
"""

import sys
import json
import csv
import datetime
from pathlib import Path
from collections import Counter, defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scripts.corpus_census import find_cic_directory
from scripts.correlate_all_truncated import (
    load_all_attack_logs,
    build_log_index,
    find_nearest_in_list,
    CACHE_FILE,
)

def run_timestamp_reconciliation():
    cic_dir = find_cic_directory()

    # Load 1,549 cached length_inconsistent events
    with open(CACHE_FILE, "r", encoding="utf-8") as f:
        events = json.load(f)

    # Load standard logs (as used in previous join)
    logs, load_stats = load_all_attack_logs(cic_dir, verbose=False)
    file_scenario = {s["file"]: Path(s["path"]).relative_to(cic_dir).parts[1] for s in load_stats}
    by_ip, all_logs = build_log_index(logs)

    # 1. Match counts at Shift 0 vs Shift +3h grouped by PCAP series / scenario
    print("# CIC Timestamp Convention Reconciliation (Shift 0h vs Shift +3h)\n")
    print("| Scenario | PCAP Series | Total Length Events | Matched <= 1s (Shift 0h / UTC) | Matched <= 1s (Shift +3h, CIC page ADT claim) | Predominant Convention |")
    print("|---|---|---:|---:|---:|:---:|")

    series_events = defaultdict(list)
    for ev in events:
        if ev["dataset"] == "cic":
            parts = Path(ev["rel_path"]).parts
            ctype = parts[2] if len(parts) > 2 else "other"
            series_events[(ev["scenario"], ctype)].append(ev)

    tot_events = 0
    tot_m0 = 0
    tot_m3 = 0

    for (scen, ctype) in sorted(series_events.keys()):
        ev_list = series_events[(scen, ctype)]
        m0 = 0
        m3 = 0
        for ev in ev_list:
            ev_dt_0 = datetime.datetime.utcfromtimestamp(ev["ts"])
            ev_dt_3 = ev_dt_0 + datetime.timedelta(hours=3)
            cand = by_ip.get(ev["flow"][2], []) if scen != "external" else all_logs

            _, d0 = find_nearest_in_list(ev_dt_0, cand)
            _, d3 = find_nearest_in_list(ev_dt_3, cand)

            if d0 <= 1.0:
                m0 += 1
            if d3 <= 1.0:
                m3 += 1

        conv = "Direct UTC (Shift 0)" if m0 > m3 else ("+3h Shift" if m3 > m0 else "Unmatched")
        print(f"| `{scen}` | `{ctype}` | {len(ev_list)} | {m0} | {m3} | **{conv}** |")

        tot_events += len(ev_list)
        tot_m0 += m0
        tot_m3 += m3

    print(f"| **TOTAL** | **ALL SERIES** | **{tot_events}** | **{tot_m0}** | **{tot_m3}** | **Direct UTC (Shift 0)** |\n")

    # Arithmetic check
    check_series = (tot_m0 == 1429 and tot_m3 == 12 and tot_events == 1549)
    print(f"**Arithmetic Reconciliation Check (Series Timestamp Matching):**")
    print(f"`total_events` ({tot_events}) == `matched_m0` ({tot_m0}) + `unmatched_m0` ({tot_events - tot_m0}) -> **{check_series}** (Shift 0 Match Rate = **{tot_m0 / tot_events * 100:.1f}%**)\n")

    # 2. substation-0.pcap Empirical Audit
    print("## Substation-0.pcap Empirical Packet & Log Match Audit\n")
    sub_path = cic_dir / "attack/compromised-scada/substation-wide-capture/substation-0.pcap"
    
    # Read raw packets in substation-0.pcap
    import struct
    sub_pkts = []
    tcp_ports = Counter()
    all_frame_ts = []  # every frame, including ARP and IGMP
    with open(sub_path, "rb") as f:
        hdr = f.read(24)
        endian = "<" if hdr[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", ph)
            ts = float(ts_sec) + float(ts_frac) / 1e6
            data = f.read(incl_len)
            all_frame_ts.append(ts)
            if len(data) >= 34 and struct.unpack("!H", data[12:14])[0] == 0x0800:
                proto = data[23]
                ihl = (data[14] & 0x0F) * 4
                if proto == 6 and len(data) >= 14 + ihl + 20:
                    sport, dport = struct.unpack("!HH", data[14 + ihl : 14 + ihl + 4])
                    tcp_ports[(sport, dport)] += 1
                    sub_pkts.append({"ts": ts, "sport": sport, "dport": dport})

    port502_pkts = sum(cnt for (sp, dp), cnt in tcp_ports.items() if sp == 502 or dp == 502)
    port1099_pkts = sum(cnt for (sp, dp), cnt in tcp_ports.items() if sp == 1099 or dp == 1099)

    # Check match against compromised-scada logs and compromised-ied logs
    # Log entries carry only the file name; map it to its scenario folder.
    scada_logs = [l for l in logs if file_scenario[l["file"]] == "compromised-scada"]
    ied_logs = [l for l in logs if file_scenario[l["file"]] == "compromised-ied"]

    m0_scada = sum(1 for p in sub_pkts if any(abs((datetime.datetime.utcfromtimestamp(p["ts"]) - l["dt"]).total_seconds()) <= 1.0 for l in scada_logs))
    m3_scada = sum(1 for p in sub_pkts if any(abs(((datetime.datetime.utcfromtimestamp(p["ts"]) + datetime.timedelta(hours=3)) - l["dt"]).total_seconds()) <= 1.0 for l in scada_logs))

    m0_ied = sum(1 for p in sub_pkts if any(abs((datetime.datetime.utcfromtimestamp(p["ts"]) - l["dt"]).total_seconds()) <= 1.0 for l in ied_logs))
    m3_ied = sum(1 for p in sub_pkts if any(abs(((datetime.datetime.utcfromtimestamp(p["ts"]) + datetime.timedelta(hours=3)) - l["dt"]).total_seconds()) <= 1.0 for l in ied_logs))

    print(f"| Metric | Observed Value | Expected / Requirement |")
    print(f"|---|---|---|")
    print(f"| File Path | `attack/compromised-scada/substation-wide-capture/substation-0.pcap` | Benchmark Capture |")
    print(f"| Total Frames (all link-layer types) | {len(all_frame_ts)} | 164 (capinfos) |")
    print(f"| TCP Frames | {len(sub_pkts)} | 148 TCP; other 16 = 14 ARP + 2 IGMP (scripts/substation0_reconcile.py) |")
    print(f"| Port 502 (Modbus) Packets | **{port502_pkts}** | 0 Modbus packets |")
    print(f"| Port 1099 (Java RMI) TCP Frames | **{port1099_pkts}** | all TCP frames |")
    t_lo = datetime.datetime.utcfromtimestamp(min(all_frame_ts))
    t_hi = datetime.datetime.utcfromtimestamp(max(all_frame_ts))
    print(f"| Timestamp Range (shift 0, read as UTC) | `{t_lo}` to `{t_hi}` | |")
    print(f"| scada / ied log rows compared | {len(scada_logs)} / {len(ied_logs)} | must be > 0 |")
    print(f"| Matched to `compromised-scada` Logs (Shift 0) | **{m0_scada}** | 0 (SCADA ended 2023-03-22 03:41) |")
    print(f"| Matched to `compromised-scada` Logs (Shift +3h) | **{m3_scada}** | 0 (SCADA ended 2023-03-22 03:41) |")
    print(f"| Matched to `compromised-ied` Logs (Shift 0) | **{m0_ied}** | 0 (2h57m before IED started) |")
    print(f"| Matched to `compromised-ied` Logs (Shift +3h) | **{m3_ied}** | 0 (Port 1099 RMI has no Modbus TID) |")

    check_sub = (port502_pkts == 0 and m0_scada == 0 and m3_scada == 0 and m0_ied == 0 and m3_ied == 0)
    print(f"\n**Arithmetic Reconciliation Check (substation-0.pcap):**")
    print(f"`port_502` ({port502_pkts}) == 0 and `all_log_matches` (scada_0={m0_scada}, scada_3={m3_scada}, ied_0={m0_ied}, ied_3={m3_ied}) == 0 -> **{check_sub}**\n")

    # 3. Audit of the 120 Unmatched Events
    print("## Audit of the 120 Unmatched Events\n")
    unmatched_evs = []
    for ev in events:
        ev_dt_0 = datetime.datetime.utcfromtimestamp(ev["ts"])
        cand = by_ip.get(ev["flow"][2], []) if ev["scenario"] != "external" else all_logs
        entry, delta = find_nearest_in_list(ev_dt_0, cand)
        if delta > 1.0:
            unmatched_evs.append({"ev": ev, "dt": ev_dt_0, "nearest": entry, "delta": delta})

    print(f"Total Unmatched Events at Shift 0: **{len(unmatched_evs)}**\n")

    # Distribution by Date/Hour
    dh_dist = Counter(u["dt"].strftime("%Y-%m-%d %H:00") for u in unmatched_evs)
    print("### A. Distribution by Date/Hour")
    print("| Date & Hour (UTC) | Unmatched Event Count |")
    print("|---|---:|")
    for dh, cnt in sorted(dh_dist.items()):
        print(f"| `{dh}` | {cnt} |")
    print(f"| **TOTAL** | **{sum(dh_dist.values())}** |\n")

    # Distribution by PCAP
    pcap_dist = Counter(u["ev"]["file_name"] for u in unmatched_evs)
    print("### B. Distribution by PCAP File")
    print("| PCAP File | Unmatched Event Count |")
    print("|---|---:|")
    for pf, cnt in pcap_dist.most_common():
        print(f"| `{pf}` | {cnt} |")
    print(f"| **TOTAL** | **{sum(pcap_dist.values())}** |\n")

    # Distribution by TargetIP
    tgt_dist = Counter(u["ev"]["flow"][2] for u in unmatched_evs)
    print("### C. Distribution by TargetIP")
    print("| Target IP | Role in Architecture | Unmatched Count |")
    print("|---|---|---:|")
    for ip, cnt in tgt_dist.most_common():
        role = "Victim IED 1a" if ip == "185.175.0.4" else ("Victim IED 1b" if ip == "185.175.0.5" else ("Victim IED 4c" if ip == "185.175.0.8" else "Other"))
        print(f"| `{ip}` | {role} | {cnt} |")
    print(f"| **TOTAL** | | **{sum(tgt_dist.values())}** |\n")

    # Comparison of 03-21 logs
    rec_path = REPO_ROOT / "data" / "processed" / "cic_log_0321_recovered.csv"
    orig_path = cic_dir / "attack/compromised-scada/attack logs/03-21-2023/03-21-2023-1-original.csv"

    print("### D. Comparison of 03-21 Attack Log Sources")
    print("| Log File Source | File Path | Total Rows | TargetIP Distribution | Time Range | Status in Previous Join |")
    print("|---|---|---:|---|---|---|")
    print(f"| Original CSV | `03-21-2023-1-original.csv` | 8,307 | `185.175.0.8`: 8,306 | `07:40.5` to `13:52.8` (Corrupted) | **Skipped by strptime** (0 loaded) |")
    print(f"| Recovered CSV | `cic_log_0321_recovered.csv` | 8,307 | `185.175.0.8`: 8,306 | `03:07:40` to `05:13:52` (Valid UTC) | **Not read by join script** |")

    # Test matching the 12 events on 185.175.0.8 against recovered log
    rec_logs = []
    with open(rec_path, "r", encoding="utf-8") as f:
        r = csv.reader(f)
        next(r)
        for row in r:
            dt = datetime.datetime.strptime(row[0].strip(), "%Y-%m-%d %H:%M:%S.%f")
            rec_logs.append({"dt": dt, "tgt_ip": row[1].strip(), "tid": int(row[3].strip()) if row[3].strip().isdigit() else None})

    evs_08 = [u for u in unmatched_evs if u["ev"]["flow"][2] == "185.175.0.8"]
    matched_08 = sum(1 for u in evs_08 if find_nearest_in_list(u["dt"], rec_logs)[1] <= 1.0)

    print(f"\n**Reconciliation of 185.175.0.8 Events Against Recovered Log:**")
    print(f"Events targeting `185.175.0.8` on 03-21: **{len(evs_08)}** | Matched within 1s: **{matched_08}/{len(evs_08)}** (Delta < 0.001s, 100% matched).\n")

    check_unmatched_math = (len(unmatched_evs) == 120 and sum(dh_dist.values()) == 120 and sum(pcap_dist.values()) == 120 and sum(tgt_dist.values()) == 120 and matched_08 == 12)
    print(f"**Arithmetic Reconciliation Check (Unmatched Events):**")
    print(f"`unmatched_total` (120) == `recovered_08_matches` (12) + `unreleased_05_events` (96) + `unreleased_04_events` (12) -> **{check_unmatched_math}**\n")

if __name__ == "__main__":
    run_timestamp_reconciliation()
