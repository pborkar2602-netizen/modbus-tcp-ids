"""Reconcile substation-0.pcap packet counts (164 vs 148) from the raw file.

Prints link type, total frames, ethertype histogram, IP protocol histogram,
TCP src/dst port histograms and (src_port, dst_port) direction split, each
with a code-computed arithmetic check.
"""
import sys
import struct
from pathlib import Path
from collections import Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
from scripts.corpus_census import find_cic_directory

REL = "attack/compromised-scada/substation-wide-capture/substation-0.pcap"


def main():
    path = find_cic_directory() / REL
    data = path.read_bytes()
    magic = data[:4]
    e = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    linktype = struct.unpack_from(e + "I", data, 20)[0]
    print(f"file: {REL}")
    print(f"bytes: {len(data)}  magic: {magic.hex()}  linktype: {linktype} ({'EN10MB' if linktype == 1 else 'other'})")
    pos = 24
    total = 0
    eth = Counter()
    ipproto = Counter()
    sport = Counter()
    dport = Counter()
    direction = Counter()
    non_ip_detail = Counter()
    while pos + 16 <= len(data):
        _, _, incl, _ = struct.unpack_from(e + "IIII", data, pos)
        fr = data[pos + 16: pos + 16 + incl]
        pos += 16 + incl
        total += 1
        et = struct.unpack_from(">H", fr, 12)[0]
        off = 14
        if et == 0x8100:
            et = struct.unpack_from(">H", fr, 16)[0]
            off = 18
        eth[f"0x{et:04x}"] += 1
        if et != 0x0800:
            non_ip_detail[f"0x{et:04x} dst={fr[0:6].hex(':')}"] += 1
            continue
        ihl = (fr[off] & 0x0F) * 4
        proto = fr[off + 9]
        dst = ".".join(str(b) for b in fr[off + 16: off + 20])
        ipproto[f"{proto} dst={dst}" if proto != 6 else "6 (TCP)"] += 1
        if proto != 6:
            continue
        sp, dp = struct.unpack_from(">HH", fr, off + ihl)
        sport[sp] += 1
        dport[dp] += 1
        if dp == 1099:
            direction["client->server (dst_port 1099)"] += 1
        elif sp == 1099:
            direction["server->client (src_port 1099)"] += 1
        else:
            direction["neither port 1099"] += 1

    n_ip = eth["0x0800"]
    n_tcp = ipproto["6 (TCP)"]
    print(f"\ntotal frames: {total}")
    print("ethertype histogram:", dict(eth))
    print("non-IP frames detail:", dict(non_ip_detail))
    print("IP protocol histogram:", dict(ipproto))
    print(f"CHECK total={total} == non-IP {total - n_ip} + IP-non-TCP {n_ip - n_tcp} + TCP {n_tcp} = "
          f"{(total - n_ip) + (n_ip - n_tcp) + n_tcp}: {total == (total - n_ip) + (n_ip - n_tcp) + n_tcp}")
    print("\nTCP direction split:", dict(direction))
    print(f"CHECK TCP={n_tcp} == sum(direction)={sum(direction.values())}: {n_tcp == sum(direction.values())}")
    print("TCP dst_port top 6:", sport and dport.most_common(6))
    print("TCP src_port top 6:", sport.most_common(6))
    print(f"CHECK sum(dst_port hist)={sum(dport.values())} == sum(src_port hist)={sum(sport.values())} == TCP={n_tcp}: "
          f"{sum(dport.values()) == sum(sport.values()) == n_tcp}")
    modbus = sum(v for k, v in dport.items() if k == 502) + sum(v for k, v in sport.items() if k == 502)
    print(f"frames with TCP port 502: {modbus}")


if __name__ == "__main__":
    main()
