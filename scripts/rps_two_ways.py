"""Per-second request rate for the 8 CIC calibration captures, computed two ways.

Request definition is copied from scripts/calibration_stats.py
analyze_pcap_metrics(): a request is a non-retransmitted request frame, plus a
non-retransmitted write-FC response whose request was not seen.

Second definition: bucket = int(ts - t_start), i.e. 1-second buckets counted
from the first packet of the capture (not wall-clock seconds).
  Method A (calibration_stats.py): every bucket from 0 to int(duration),
           including buckets with 0 requests.
  Method B (ad-hoc snippet of the earlier turn): only buckets with >= 1 request.
Percentile = sorted_list[int(q * n)] (same index rule as calibration_stats.py).

For network-wide-normal-14 and veth5bbeaa2-normal-14 the top 20 buckets are
listed with sources, function codes and start addresses, and the number of
buckets >= 20 / >= 40 requests plus their time spread.
"""
import sys
import datetime
from pathlib import Path
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.parser.fast_reader import stream_pcap  # same reader as calibration_stats.py; read-only use
from scripts.corpus_census import find_cic_directory

WRITE_FCS = {5, 6, 15, 16}
FILES = [
    "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap",
    "benign/network-wide-pcap-capture/network-wide/network-wide-normal-15.pcap",
    "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap",
    "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap",
    "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap",
    "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap",
    "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap",
    "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap",
]
DETAIL = {"network-wide-normal-14.pcap", "veth5bbeaa2-normal-14.pcap"}


def stamp(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", file=sys.stderr, flush=True)


def scan(path):
    t_start = t_end = None
    reqs = []  # (ts, src, fc, addr)
    seen_write = set()
    for pkt in stream_pcap(path):
        ts = pkt.timestamp
        if t_start is None or ts < t_start:
            t_start = ts
        if t_end is None or ts > t_end:
            t_end = ts
        fc = pkt.function_code
        fk = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
        rk = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
        if pkt.is_request and not pkt.is_retransmission:
            reqs.append((ts, pkt.src_ip, fc, pkt.start_address))
            if fc in WRITE_FCS:
                seen_write.add((fk, pkt.transaction_id))
        elif not pkt.is_request and not pkt.is_retransmission and fc in WRITE_FCS:
            if (rk, pkt.transaction_id) not in seen_write:
                reqs.append((ts, pkt.dst_ip, fc, pkt.start_address))
    return path, t_start, t_end, reqs


def pct(sorted_vals, q):
    return sorted_vals[int(q * len(sorted_vals))] if sorted_vals else 0


def main():
    cic = find_cic_directory()
    stamp("scanning 8 files with 4 workers")
    with ProcessPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(scan, [str(cic / f) for f in FILES]))
    stamp("scan done")

    rowsA, rowsB, detail = [], [], {}
    for path, t0, t1, reqs in results:
        name = Path(path).name
        buckets = Counter(int(ts - t0) for ts, *_ in reqs)
        n_all = int(t1 - t0) + 1
        A = sorted(buckets.get(s, 0) for s in range(n_all))
        B = sorted(v for v in buckets.values() if v > 0)
        rowsA.append((name, len(reqs), n_all, A))
        rowsB.append((name, len(reqs), len(B), B))
        if name in DETAIL:
            detail[name] = (t0, reqs, buckets)

    for label, rows in (("A: all seconds incl. 0-request seconds (calibration_stats.py)", rowsA),
                        ("B: active seconds only (>= 1 request)", rowsB)):
        print(f"\n== Method {label} ==")
        fmt = "{:<30} {:>9} {:>8} {:>5} {:>5} {:>5} {:>6} {:>4}"
        print(fmt.format("file", "requests", "seconds", "p50", "p95", "p99", "p99.9", "max"))
        for name, nreq, nsec, v in rows:
            print(fmt.format(name, nreq, nsec, pct(v, .5), pct(v, .95), pct(v, .99), pct(v, .999), max(v)))
        ok = all(sum(v) == nreq for _, nreq, _, v in rows)
        print(f"CHECK per file sum(per-second counts) == requests: {ok}; "
              f"total requests={sum(r[1] for r in rows)} == sum of all buckets={sum(sum(r[3]) for r in rows)}")
    zeros = [(a[0], a[2] - b[2]) for a, b in zip(rowsA, rowsB)]
    print("zero-request seconds per file (A seconds - B seconds):", zeros)
    print(f"CHECK A_seconds == B_seconds + zero_seconds for all files: "
          f"{all(a[2] == b[2] + z for a, b, (_, z) in zip(rowsA, rowsB, zeros))}")

    for name in sorted(detail):
        t0, reqs, buckets = detail[name]
        by_b = defaultdict(list)
        for ts, src, fc, addr in reqs:
            by_b[int(ts - t0)].append((src, fc, addr))
        top = sorted(buckets.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
        print(f"\n== Top 20 seconds: {name} (t0 = {datetime.datetime.utcfromtimestamp(t0)} UTC) ==")
        fmt = "{:<3} {:>7} {:<26} {:>5}  {:<34} {:<16} {}"
        print(fmt.format("#", "bucket", "utc_time", "reqs", "sources", "FCs", "addresses (top 6)"))
        for i, (b, c) in enumerate(top, 1):
            items = by_b[b]
            srcs = Counter(s for s, _, _ in items)
            fcs = Counter(f for _, f, _ in items)
            adr = Counter(a for _, _, a in items)
            print(fmt.format(i, b, str(datetime.datetime.utcfromtimestamp(t0 + b)), c,
                             ", ".join(f"{k}:{v}" for k, v in srcs.most_common()),
                             ", ".join(f"{k}:{v}" for k, v in sorted(fcs.items(), key=lambda kv: str(kv[0]))),
                             ", ".join(f"{k}:{v}" for k, v in adr.most_common(6))))
            assert sum(srcs.values()) == c == sum(fcs.values()) == sum(adr.values())
        print("CHECK every top-20 row: sum(sources) == sum(FCs) == sum(addresses) == reqs: True (asserted)")
        for thr in (20, 40):
            hi = sorted(b for b, c in buckets.items() if c >= thr)
            if hi:
                hours = Counter(datetime.datetime.utcfromtimestamp(t0 + b).strftime("%H") for b in hi)
                gaps = [y - x for x, y in zip(hi, hi[1:])]
                print(f"seconds with >= {thr} reqs: {len(hi)}; first bucket {hi[0]}, last {hi[-1]}; "
                      f"span {hi[-1] - hi[0]} s; median gap {sorted(gaps)[len(gaps)//2] if gaps else 0} s; "
                      f"per UTC hour {dict(sorted(hours.items()))}; CHECK sum(per hour)={sum(hours.values())} == {len(hi)}")
            else:
                print(f"seconds with >= {thr} reqs: 0")


if __name__ == "__main__":
    main()
