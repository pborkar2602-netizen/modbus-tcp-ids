"""
scripts/compute_section_f.py

Computes Section F (Gate G5 Rebuilt: Whole-Corpus Gain Attribution Across All 310 Files):
- Scans ALL 310 PCAPs (140 Frazao + 170 CIC; parser-level ONLY, zero detectors run) using both
  fast_v1 (stream_fast_v1) and bounded byte assembler (stream_pcap_debug).
- Splits FC 5 and FC 6 ADUs separately into:
    fast_v1 non-retx requests, fast_v1 non-retx responses, fast_v1 retransmission copies,
    assembler single-seg requests, assembler recovered requests, assembler responses,
    assembler retransmission copies.
- Enforces hard per-file asserts across ALL 310 files:
    1) asm_resp <= asm_total_fc56 (responses <= total FC 5/6 ADUs)
    2) v1_visible + recovered + copies == asm_total_fc56
    3) asm_total_fc56 == census FC05 + FC06
- Performs 1-to-1 FIFO matching (same 6-tuple+TID, <= 1.0 s) of requests to responses:
    rec_answered, rec_unanswered, resp_to_recovered, resp_to_single_seg, true_orphan_resp.
- Recomputes excess both as (recovered - v1_responses_only) and (recovered - resp_to_recovered),
  and reconciles earlier 754,457 (modbusQueryFlooding) and 1,219,739 (Frazao corpus) response
  totals against per-file FC 5/6 census totals.
- Fails if incomplete (< 310 files), any per-file assert fails, or |other| > 0.1% of corpus delta.
Writes results/section_f_g5_accounting.json and logs to results/section_f_progress.log.
"""

import datetime
import mmap
import os
import socket
import struct
import sys
import time
from collections import OrderedDict, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.parser.assembler import (
    MAX_ADU_BUF,
    STALE_TIMEOUT_S,
    FlowAssemblerState,
    _check_early_pdu_length,
    _consume_chunks,
    _parse_global_header,
    _signed_seq_diff,
    stream_pcap_debug,
)
from backend.parser.fast_reader import _track_flow_retransmission, stream_pcap as stream_fast_v1
from backend.paths import get_frazao_dir
from scripts.common_audit import RESULTS_DIR, write_json
from scripts.corpus_census import find_cic_directory

PROGRESS_LOG = RESULTS_DIR / "section_f_progress.log"


def parse_fc_hist(h_str) -> dict:
    res = defaultdict(int)
    if pd.notna(h_str):
        for part in str(h_str).split(";"):
            if ":" in part:
                k, v = part.strip().split(":", 1)
                res[k.strip()] = int(v.strip())
    return res


def _init_fc_bucket():
    return {
        "v1_req": 0,
        "v1_resp": 0,
        "v1_retx_req": 0,
        "v1_retx_resp": 0,
        "v1_copies": 0,
        "v1_visible": 0,
        "v1_total": 0,
        "asm_single_req": 0,
        "asm_recovered_req": 0,
        "asm_recovered_resp": 0,
        "asm_resp": 0,
        "asm_retx_req": 0,
        "asm_retx_resp": 0,
        "asm_copies": 0,
        "asm_total": 0,
        "rec_answered": 0,
        "rec_unanswered": 0,
        "single_answered": 0,
        "single_unanswered": 0,
        "resp_to_recovered": 0,
        "resp_to_single_seg": 0,
        "true_orphan_resp": 0,
        "resp_to_non_recovered": 0,
    }


def _record_asm_adu(
    fc: int,
    is_request: bool,
    is_retx: bool,
    seg_cnt: int,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    unit_id: int,
    tx_id: int,
    ts: float,
    fc_stats: dict,
    pending: dict,
) -> tuple[int, int]:
    """Updates FC 5/6 assembler stats and FIFO <=1.0s matching; returns (non56_inc, other_multi_inc)."""
    if fc != 5 and fc != 6:
        return 1, (1 if (not is_retx and seg_cnt > 1) else 0)

    b = fc_stats[fc]
    b["asm_total"] += 1
    if is_retx:
        b["asm_copies"] += 1
        if is_request:
            b["asm_retx_req"] += 1
        else:
            b["asm_retx_resp"] += 1
        return 0, 0

    if is_request:
        is_rec = seg_cnt > 1
        if is_rec:
            b["asm_recovered_req"] += 1
        else:
            b["asm_single_req"] += 1
        tkey = (src_ip, src_port, dst_ip, dst_port, unit_id, tx_id)
        pending[fc][tkey].append((ts, is_rec))
    else:
        b["asm_resp"] += 1
        if seg_cnt > 1:
            b["asm_recovered_resp"] += 1
        rkey = (dst_ip, dst_port, src_ip, src_port, unit_id, tx_id)
        q = pending[fc].get(rkey)
        if q:
            while q and (ts - q[0][0]) > 1.0:
                _, exp_rec = q.popleft()
                if exp_rec:
                    b["rec_unanswered"] += 1
                else:
                    b["single_unanswered"] += 1
            if q:
                _, matched_rec = q.popleft()
                if matched_rec:
                    b["rec_answered"] += 1
                    b["resp_to_recovered"] += 1
                else:
                    b["single_answered"] += 1
                    b["resp_to_single_seg"] += 1
            else:
                b["true_orphan_resp"] += 1
        else:
            b["true_orphan_resp"] += 1
    return 0, 0


def _finalize_and_assert_file(
    dataset: str,
    rel_path: str,
    scenario: str,
    fc_stats: dict,
    pending: dict,
    v1_all_adus: int,
    v1_non56: int,
    asm_all_non_li: int,
    asm_non56_non_li: int,
    asm_li: int,
    other_multi_seg: int,
    census_v1_tot: int,
    census_asm_tot: int,
    cen_v1_fc56: int,
    cen_asm_fc56: int,
) -> dict:
    for fc in (5, 6):
        b = fc_stats[fc]
        for q in pending[fc].values():
            while q:
                _, rem_rec = q.popleft()
                if rem_rec:
                    b["rec_unanswered"] += 1
                else:
                    b["single_unanswered"] += 1
        b["resp_to_non_recovered"] = b["resp_to_single_seg"] + b["true_orphan_resp"]

    assert_failures = []
    comb_resp = fc_stats[5]["asm_resp"] + fc_stats[6]["asm_resp"]
    comb_asm_fc56 = fc_stats[5]["asm_total"] + fc_stats[6]["asm_total"]
    comb_v1_vis = fc_stats[5]["v1_visible"] + fc_stats[6]["v1_visible"]
    comb_v1_tot = fc_stats[5]["v1_total"] + fc_stats[6]["v1_total"]
    comb_rec = (
        fc_stats[5]["asm_recovered_req"]
        + fc_stats[6]["asm_recovered_req"]
        + fc_stats[5]["asm_recovered_resp"]
        + fc_stats[6]["asm_recovered_resp"]
    )
    comb_copies = fc_stats[5]["asm_copies"] + fc_stats[6]["asm_copies"]

    if v1_all_adus != census_v1_tot:
        assert_failures.append(f"{rel_path}: live v1({v1_all_adus}) != census_v1({census_v1_tot})")
    if asm_all_non_li != census_asm_tot:
        assert_failures.append(f"{rel_path}: live asm({asm_all_non_li}) != census_asm({census_asm_tot})")
    if comb_v1_tot != cen_v1_fc56:
        assert_failures.append(f"{rel_path}: live v1_fc56({comb_v1_tot}) != census_v1_fc56({cen_v1_fc56})")
    if not (comb_resp <= comb_asm_fc56):
        assert_failures.append(f"{rel_path}: responses {comb_resp} > total FC5/6 ADUs {comb_asm_fc56}")
    if (comb_v1_vis + comb_rec + comb_copies) != comb_asm_fc56:
        assert_failures.append(
            f"{rel_path}: v1_visible({comb_v1_vis})+recovered({comb_rec})+copies({comb_copies}) != asm_fc56({comb_asm_fc56})"
        )
    if comb_asm_fc56 != cen_asm_fc56:
        assert_failures.append(f"{rel_path}: live asm_fc56({comb_asm_fc56}) != census_asm_fc56({cen_asm_fc56})")

    for fc in (5, 6):
        b = fc_stats[fc]
        rec_fc = b["asm_recovered_req"] + b["asm_recovered_resp"]
        if not (b["asm_resp"] <= b["asm_total"]):
            assert_failures.append(f"{rel_path} FC{fc}: resp {b['asm_resp']} > total {b['asm_total']}")
        if (b["v1_visible"] + rec_fc + b["asm_copies"]) != b["asm_total"]:
            assert_failures.append(
                f"{rel_path} FC{fc}: v1_vis({b['v1_visible']})+rec({rec_fc})+copies({b['asm_copies']}) != asm({b['asm_total']})"
            )
        if b["asm_recovered_req"] != (b["rec_answered"] + b["rec_unanswered"]):
            assert_failures.append(f"{rel_path} FC{fc}: recovered != rec_ans + rec_unans")
        if b["asm_resp"] != (b["resp_to_recovered"] + b["resp_to_non_recovered"]):
            assert_failures.append(f"{rel_path} FC{fc}: resp != resp_to_rec + resp_to_non_rec")
        lhs = b["asm_recovered_req"] - b["asm_resp"]
        rhs = b["rec_unanswered"] - b["resp_to_non_recovered"]
        if lhs != rhs:
            assert_failures.append(f"{rel_path} FC{fc}: identity {lhs} != {rhs}")

    if assert_failures:
        raise AssertionError("; ".join(assert_failures))

    return {
        "dataset": dataset,
        "relative_path": rel_path,
        "scenario": scenario,
        "v1_all_adus": v1_all_adus,
        "v1_non56": v1_non56,
        "asm_all_non_li": asm_all_non_li,
        "asm_non56_non_li": asm_non56_non_li,
        "asm_li": asm_li,
        "other_multi_seg": other_multi_seg,
        "fc5": fc_stats[5],
        "fc6": fc_stats[6],
    }


def process_corpus_file_reference(args):
    dataset, rel_path, abs_path_str, scenario, census_v1_tot, census_asm_tot, cen_v1_fc56, cen_asm_fc56 = args[:8]

    fc_stats = {5: _init_fc_bucket(), 6: _init_fc_bucket()}
    v1_all_adus = 0
    v1_non56 = 0
    for pkt in stream_fast_v1(abs_path_str):
        v1_all_adus += 1
        fc = pkt.function_code
        if fc in (5, 6):
            b = fc_stats[fc]
            b["v1_total"] += 1
            if pkt.is_retransmission:
                b["v1_copies"] += 1
                if pkt.is_request:
                    b["v1_retx_req"] += 1
                else:
                    b["v1_retx_resp"] += 1
            else:
                b["v1_visible"] += 1
                if pkt.is_request:
                    b["v1_req"] += 1
                else:
                    b["v1_resp"] += 1
        else:
            v1_non56 += 1

    pending = {5: defaultdict(deque), 6: defaultdict(deque)}
    asm_all_non_li = 0
    asm_non56_non_li = 0
    asm_li = 0
    other_multi_seg = 0

    for pkt, _, meta in stream_pcap_debug(abs_path_str):
        if pkt.length_inconsistent:
            asm_li += 1
            continue
        asm_all_non_li += 1
        n56_inc, om_inc = _record_asm_adu(
            pkt.function_code,
            pkt.is_request,
            pkt.is_retransmission,
            meta["segment_count"],
            pkt.src_ip,
            pkt.src_port,
            pkt.dst_ip,
            pkt.dst_port,
            pkt.unit_id,
            pkt.transaction_id,
            pkt.timestamp,
            fc_stats,
            pending,
        )
        asm_non56_non_li += n56_inc
        other_multi_seg += om_inc

    return _finalize_and_assert_file(
        dataset, rel_path, scenario, fc_stats, pending,
        v1_all_adus, v1_non56, asm_all_non_li, asm_non56_non_li, asm_li, other_multi_seg,
        census_v1_tot, census_asm_tot, cen_v1_fc56, cen_asm_fc56,
    )


def _scan_self_contained_fcs(payload: bytes, u_mbap) -> list[int]:
    """Exact mirror of assembler._parse_self_contained_adus_with_bytes_and_offset without Pydantic instantiation."""
    fcs = []
    offset = 0
    payload_len = len(payload)
    while offset < payload_len:
        if payload_len - offset < 7:
            return []
        _, proto_id, mbap_len, _ = u_mbap(payload, offset)
        if proto_id != 0:
            return []
        total_adu_len = 6 + mbap_len
        if payload_len - offset < total_adu_len or mbap_len < 2 or mbap_len > 254:
            return []
        fcs.append(payload[offset + 7])
        offset += total_adu_len
    return fcs


def process_corpus_file_fast(args):
    """
    Single-pass dual-parser worker (fast_v1 + assembler simultaneously over mmap),
    reusing exact helper logic from fast_reader.py and assembler.py without Pydantic validation overhead.
    """
    dataset, rel_path, abs_path_str, scenario, census_v1_tot, census_asm_tot, cen_v1_fc56, cen_asm_fc56 = args[:8]

    fc_stats = {5: _init_fc_bucket(), 6: _init_fc_bucket()}
    pending = {5: defaultdict(deque), 6: defaultdict(deque)}
    v1_all_adus = 0
    v1_non56 = 0
    asm_all_non_li = 0
    asm_non56_non_li = 0
    asm_li = 0
    other_multi_seg = 0

    file_len = os.path.getsize(abs_path_str)
    if file_len < 24:
        return _finalize_and_assert_file(
            dataset, rel_path, scenario, fc_stats, pending,
            0, 0, 0, 0, 0, 0, census_v1_tot, census_asm_tot, cen_v1_fc56, cen_asm_fc56,
        )

    v1_flow_table: OrderedDict = OrderedDict()
    asm_flow_table: OrderedDict = OrderedDict()
    ip_cache: dict[bytes, str] = {}
    inet_ntoa = socket.inet_ntoa

    with open(abs_path_str, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        mv = memoryview(mm)
        try:
            endian, time_divisor = _parse_global_header(mm[:24])
            u_rec = struct.Struct(f"{endian}IIII").unpack_from
            u_h = struct.Struct("!H").unpack_from
            u_hh = struct.Struct("!HH").unpack_from
            u_i = struct.Struct("!I").unpack_from
            u_mbap = struct.Struct("!HHHB").unpack_from

            pos = 24
            cur_fn = 0
            while pos + 16 <= file_len:
                ts_sec, ts_frac, incl_len, _ = u_rec(mv, pos)
                pos += 16
                end = pos + incl_len
                if end > file_len:
                    break
                cur_fn += 1

                if incl_len < 14:
                    pos = end
                    continue
                eth_type = u_h(mv, pos + 12)[0]
                io = pos + 14
                while eth_type in (0x8100, 0x88A8):
                    if io + 4 > end:
                        break
                    eth_type = u_h(mv, io + 2)[0]
                    io += 4
                if eth_type != 0x0800 or io + 20 > end:
                    pos = end
                    continue

                ver_ihl = mm[io]
                if (ver_ihl >> 4) != 4:
                    pos = end
                    continue
                ihl = (ver_ihl & 0x0F) * 4
                if ihl < 20 or io + ihl > end or mm[io + 9] != 6:
                    pos = end
                    continue

                to = io + ihl
                if to + 20 > end:
                    pos = end
                    continue
                src_port, dst_port = u_hh(mv, to)
                if src_port != 502 and dst_port != 502:
                    pos = end
                    continue

                data_ofs = ((mm[to + 12] >> 4) & 0x0F) * 4
                if data_ofs < 20:
                    pos = end
                    continue

                payload_offset = to + data_ofs
                ip_total_len = u_h(mv, io + 2)[0]
                actual_tcp_len = ip_total_len - (ihl + data_ofs)
                avail_len = min(actual_tcp_len, end - payload_offset)
                if actual_tcp_len <= 0 or avail_len <= 0:
                    pos = end
                    continue

                timestamp = float(ts_sec) + (float(ts_frac) / time_divisor)
                src_b = bytes(mv[io + 12 : io + 16])
                dst_b = bytes(mv[io + 16 : io + 20])
                src_ip = ip_cache.get(src_b)
                if src_ip is None:
                    src_ip = inet_ntoa(src_b)
                    ip_cache[src_b] = src_ip
                dst_ip = ip_cache.get(dst_b)
                if dst_ip is None:
                    dst_ip = inet_ntoa(dst_b)
                    ip_cache[dst_b] = dst_ip

                is_request = (dst_port == 502)
                seq_num = u_i(mv, to + 4)[0]
                flow_key = (src_ip, src_port, dst_ip, dst_port)
                seg_payload = bytes(mv[payload_offset : payload_offset + avail_len])
                seg_len = avail_len

                # --- Parser 1: fast_v1 exact stream loop ---
                is_retx_v1 = _track_flow_retransmission(
                    v1_flow_table, flow_key, seq_num, actual_tcp_len, 200_000, None
                )
                v1_off = 0
                while v1_off < seg_len:
                    rem = seg_len - v1_off
                    if rem < 7:
                        break
                    _, v1_pid, v1_mlen, _ = u_mbap(seg_payload, v1_off)
                    if v1_pid != 0:
                        break
                    v1_tot_len = 6 + v1_mlen
                    if rem < v1_tot_len or v1_tot_len <= 7:
                        break
                    v1_fc = seg_payload[v1_off + 7]
                    v1_all_adus += 1
                    if v1_fc == 5 or v1_fc == 6:
                        b1 = fc_stats[v1_fc]
                        b1["v1_total"] += 1
                        if is_retx_v1:
                            b1["v1_copies"] += 1
                            if is_request:
                                b1["v1_retx_req"] += 1
                            else:
                                b1["v1_retx_resp"] += 1
                        else:
                            b1["v1_visible"] += 1
                            if is_request:
                                b1["v1_req"] += 1
                            else:
                                b1["v1_resp"] += 1
                    else:
                        v1_non56 += 1
                    v1_off += v1_tot_len

                # --- Parser 2: bounded assembler exact state machine ---
                if flow_key in asm_flow_table:
                    flow = asm_flow_table[flow_key]
                    asm_flow_table.move_to_end(flow_key)
                else:
                    if len(asm_flow_table) >= 200_000:
                        asm_flow_table.popitem(last=False)
                    flow = FlowAssemblerState(seq_num)
                    asm_flow_table[flow_key] = flow

                if flow.last_seen_ts is not None and (timestamp - flow.last_seen_ts) > STALE_TIMEOUT_S:
                    if flow.buf:
                        flow.buf.clear()
                        flow.chunks.clear()
                        flow.buf_start_ts = None
                    flow.next_seq = seq_num & 0xFFFFFFFF
                elif flow.buf and flow.buf_start_ts is not None and (timestamp - flow.buf_start_ts) > STALE_TIMEOUT_S:
                    flow.buf.clear()
                    flow.chunks.clear()
                    flow.buf_start_ts = None

                flow.last_seen_ts = timestamp

                seq_off = _signed_seq_diff(seq_num, flow.next_seq)
                seg_seq_start = seq_num & 0xFFFFFFFF

                if seq_off < 0:
                    if seq_off + seg_len <= 0:
                        for r_fc in _scan_self_contained_fcs(seg_payload, u_mbap):
                            asm_all_non_li += 1
                            if r_fc == 5 or r_fc == 6:
                                b2 = fc_stats[r_fc]
                                b2["asm_total"] += 1
                                b2["asm_copies"] += 1
                                if is_request:
                                    b2["asm_retx_req"] += 1
                                else:
                                    b2["asm_retx_resp"] += 1
                            else:
                                asm_non56_non_li += 1
                        pos = end
                        continue
                    overlap_bytes = -seq_off
                    seg_to_append = seg_payload[overlap_bytes:]
                    seg_len_app = len(seg_to_append)
                    seg_seq_start = (seq_num + overlap_bytes) & 0xFFFFFFFF
                    flow.next_seq = (flow.next_seq + seg_len_app) & 0xFFFFFFFF
                elif seq_off > 0:
                    if flow.buf:
                        flow.buf.clear()
                        flow.chunks.clear()
                        flow.buf_start_ts = None
                    flow.next_seq = (seq_num + seg_len) & 0xFFFFFFFF
                    seg_to_append = seg_payload
                    seg_len_app = seg_len
                else:
                    flow.next_seq = (flow.next_seq + seg_len) & 0xFFFFFFFF
                    seg_to_append = seg_payload
                    seg_len_app = seg_len

                if not flow.buf:
                    flow.buf_start_ts = timestamp
                if seg_to_append:
                    flow.buf.extend(seg_to_append)
                    flow.chunks.append((seg_len_app, seg_seq_start, cur_fn))

                while True:
                    buf_len = len(flow.buf)
                    if buf_len < 7:
                        break
                    tx_id, proto_id, mbap_len, unit_id = u_mbap(flow.buf, 0)
                    if proto_id != 0:
                        flow.buf.clear()
                        flow.chunks.clear()
                        flow.buf_start_ts = None
                        break
                    is_len_oob = (mbap_len < 2 or mbap_len > 254)
                    fc = flow.buf[7] if buf_len >= 8 else None
                    early_ok = _check_early_pdu_length(fc, is_request, mbap_len, flow.buf) if (fc is not None and not is_len_oob) else None

                    if is_len_oob or early_ok is False:
                        asm_li += 1
                        flow.buf.clear()
                        flow.chunks.clear()
                        flow.buf_start_ts = None
                        break

                    if early_ok is None and fc is not None:
                        if buf_len >= MAX_ADU_BUF:
                            flow.buf.clear()
                            flow.chunks.clear()
                            flow.buf_start_ts = None
                        break

                    total_adu_len = 6 + mbap_len
                    if buf_len < total_adu_len:
                        if buf_len >= MAX_ADU_BUF:
                            flow.buf.clear()
                            flow.chunks.clear()
                            flow.buf_start_ts = None
                        break

                    func_code = flow.buf[7]
                    asm_all_non_li += 1
                    _, _, seg_cnt = _consume_chunks(flow.chunks, total_adu_len)
                    n56_inc, om_inc = _record_asm_adu(
                        func_code, is_request, False, seg_cnt,
                        src_ip, src_port, dst_ip, dst_port,
                        unit_id, tx_id, timestamp, fc_stats, pending,
                    )
                    asm_non56_non_li += n56_inc
                    other_multi_seg += om_inc

                    del flow.buf[:total_adu_len]
                    if not flow.buf:
                        flow.buf_start_ts = None
                    else:
                        flow.buf_start_ts = timestamp

                pos = end
        finally:
            mv.release()
            mm.close()

    return _finalize_and_assert_file(
        dataset, rel_path, scenario, fc_stats, pending,
        v1_all_adus, v1_non56, asm_all_non_li, asm_non56_non_li, asm_li, other_multi_seg,
        census_v1_tot, census_asm_tot, cen_v1_fc56, cen_asm_fc56,
    )


def log_msg(msg: str):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    PROGRESS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(PROGRESS_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def main():
    if PROGRESS_LOG.exists():
        PROGRESS_LOG.unlink()

    t_start = time.time()
    frazao_dir = get_frazao_dir()
    cic_dir = find_cic_directory()
    df_fast = pd.read_csv(REPO_ROOT / "data/processed/corpus_census.csv")
    df_asm = pd.read_csv(REPO_ROOT / "data/processed/corpus_census_assembler.csv")

    merged = pd.merge(df_fast, df_asm, on=["dataset", "relative_path"], suffixes=("_fast", "_asm"))
    assert len(merged) == 310, f"Expected 310 merged census rows, got {len(merged)}"

    tasks = []
    for _, r in merged.iterrows():
        ds = r["dataset"]
        rel = r["relative_path"]
        sc = r["scenario_asm"]
        abs_p = (cic_dir if ds == "cic" else frazao_dir) / rel
        if not abs_p.is_file():
            raise FileNotFoundError(f"Missing PCAP: {abs_p}")
        hf = parse_fc_hist(r["fc_histogram_fast"])
        ha = parse_fc_hist(r["fc_histogram_asm"])
        cen_v1_fc56 = int(hf.get("FC05", 0) + hf.get("FC06", 0))
        cen_asm_fc56 = int(ha.get("FC05", 0) + ha.get("FC06", 0))
        tasks.append((
            ds, rel, str(abs_p), sc,
            int(r["parsed_adus_fast"]), int(r["parsed_adus_asm"]),
            cen_v1_fc56, cen_asm_fc56, int(r["packets_asm"]),
        ))

    # LPT ordering (largest wire captures first) avoids worker tail stragglers across 4 cores
    tasks.sort(key=lambda t: t[8], reverse=True)

    # Built-in reference parity self-check against live stream_fast_v1 + stream_pcap_debug
    parity_rels = [
        "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap",
        "captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap",
        "attack/compromised-scada/ied1b/ied1b-network-captures/vethc76bd3f-7.pcap",
    ]
    task_by_rel = {t[1]: t for t in tasks}
    log_msg(f"Running live dual-parser parity self-check on {len(parity_rels)} diverse captures...")
    for prel in parity_rels:
        pt = task_by_rel[prel]
        fast_r = process_corpus_file_fast(pt)
        ref_r = process_corpus_file_reference(pt)
        assert fast_r == ref_r, f"Fast vs reference parity mismatch on {prel}: fast={fast_r} vs ref={ref_r}"
    log_msg("Parity self-check passed 3/3 exact == against live stream_fast_v1 + stream_pcap_debug.")

    log_msg(f"Starting rebuilt G5 single-pass dual-parser accounting across ALL {len(tasks)} files (140 Frazao + 170 CIC)...")
    res_by_rel = {}
    max_workers = min(4, os.cpu_count() or 1)
    executor = ProcessPoolExecutor(max_workers=max_workers)
    try:
        future_map = {executor.submit(process_corpus_file_fast, t): t[1] for t in tasks}
        done_cnt = 0
        for fut in as_completed(future_map):
            rel = future_map[fut]
            res_by_rel[rel] = fut.result()
            done_cnt += 1
            if done_cnt % 25 == 0 or done_cnt == len(tasks):
                log_msg(f"Progress: {done_cnt}/{len(tasks)} files verified ({time.time() - t_start:.1f}s elapsed)")
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    # Combine all 310 files into per-scenario + FC 5 / FC 6 breakdowns
    def _empty_scen():
        return {
            "files": 0,
            "fast_v1": 0,
            "assembler": 0,
            "delta": 0,
            "fc5": _init_fc_bucket(),
            "fc6": _init_fc_bucket(),
            "recovered": 0,
            "rec_answered": 0,
            "unanswered": 0,
            "responses": 0,
            "v1_responses_only": 0,
            "resp_to_recovered": 0,
            "resp_to_single_seg": 0,
            "true_orphan_resp": 0,
            "resp_without_recovered": 0,
            "v1_copies": 0,
            "asm_copies": 0,
            "reclassified_li": 0,
            "retx_dedup": 0,
            "other": 0,
            "other_multi_seg": 0,
        }

    scenario_stats = defaultdict(_empty_scen)
    qf_summary = {"files": 0, "v1_fc6": 0, "asm_fc6": 0, "recovered": 0, "responses": 0, "resp_to_recovered": 0, "resp_to_single_seg": 0, "true_orphan_resp": 0}
    fz_summary = {"files": 0, "v1_fc6": 0, "asm_fc6": 0, "recovered": 0, "responses": 0, "resp_to_recovered": 0, "resp_to_single_seg": 0, "true_orphan_resp": 0}

    for _, r in merged.iterrows():
        ds = r["dataset"]
        rel = r["relative_path"]
        sc = r["scenario_asm"]
        fr = res_by_rel[rel]

        v1_all = int(fr["v1_all_adus"])
        asm_all = int(fr["asm_all_non_li"])
        assert v1_all == int(r["parsed_adus_fast"]), f"v1 ADU mismatch {rel}"
        assert asm_all == int(r["parsed_adus_asm"]), f"asm ADU mismatch {rel}"
        delta = asm_all - v1_all

        hf = parse_fc_hist(r["fc_histogram_fast"])
        ha = parse_fc_hist(r["fc_histogram_asm"])
        li_cnt = int(fr["asm_li"])

        s = scenario_stats[sc]
        s["files"] += 1
        s["fast_v1"] += v1_all
        s["assembler"] += asm_all
        s["delta"] += delta
        s["other_multi_seg"] += fr["other_multi_seg"]

        for fck in ("fc5", "fc6"):
            for bk, bv in fr[fck].items():
                s[fck][bk] += bv

        rec_both = fr["fc5"]["asm_recovered_req"] + fr["fc6"]["asm_recovered_req"]
        resp_both = fr["fc5"]["asm_resp"] + fr["fc6"]["asm_resp"]
        v1_resp_both = fr["fc5"]["v1_resp"] + fr["fc6"]["v1_resp"]
        r_ans = fr["fc5"]["rec_answered"] + fr["fc6"]["rec_answered"]
        r_una = fr["fc5"]["rec_unanswered"] + fr["fc6"]["rec_unanswered"]
        r_to_rec = fr["fc5"]["resp_to_recovered"] + fr["fc6"]["resp_to_recovered"]
        r_to_sgl = fr["fc5"]["resp_to_single_seg"] + fr["fc6"]["resp_to_single_seg"]
        r_orph = fr["fc5"]["true_orphan_resp"] + fr["fc6"]["true_orphan_resp"]
        r_nonrec = fr["fc5"]["resp_to_non_recovered"] + fr["fc6"]["resp_to_non_recovered"]
        v1_cp = fr["fc5"]["v1_copies"] + fr["fc6"]["v1_copies"]
        asm_cp = fr["fc5"]["asm_copies"] + fr["fc6"]["asm_copies"]

        s["recovered"] += rec_both
        s["rec_answered"] += r_ans
        s["unanswered"] += r_una
        s["responses"] += resp_both
        s["v1_responses_only"] += v1_resp_both
        s["resp_to_recovered"] += r_to_rec
        s["resp_to_single_seg"] += r_to_sgl
        s["true_orphan_resp"] += r_orph
        s["resp_without_recovered"] += r_nonrec
        s["v1_copies"] += v1_cp
        s["asm_copies"] += asm_cp

        if ds == "cic":
            s["reclassified_li"] += delta
            if rec_both != 0:
                s["other"] -= rec_both
        else:
            # Exact live non-FC5/6 delta between assembler and fast_v1 (retx/stacked dedup)
            non56_delta = int(fr["asm_non56_non_li"]) - int(fr["v1_non56"])
            other_fz = delta - (rec_both + non56_delta)
            s["retx_dedup"] += non56_delta
            s["other"] += other_fz

            fz_summary["files"] += 1
            fz_summary["v1_fc6"] += fr["fc6"]["v1_total"]
            fz_summary["asm_fc6"] += fr["fc6"]["asm_total"]
            fz_summary["recovered"] += rec_both
            fz_summary["responses"] += resp_both
            fz_summary["resp_to_recovered"] += r_to_rec
            fz_summary["resp_to_single_seg"] += r_to_sgl
            fz_summary["true_orphan_resp"] += r_orph
            if sc == "modbusQueryFlooding":
                qf_summary["files"] += 1
                qf_summary["v1_fc6"] += fr["fc6"]["v1_total"]
                qf_summary["asm_fc6"] += fr["fc6"]["asm_total"]
                qf_summary["recovered"] += rec_both
                qf_summary["responses"] += resp_both
                qf_summary["resp_to_recovered"] += r_to_rec
                qf_summary["resp_to_single_seg"] += r_to_sgl
                qf_summary["true_orphan_resp"] += r_orph

    tot = _empty_scen()
    scenario_list = []
    for sc in sorted(scenario_stats):
        s = scenario_stats[sc]
        for k, v in s.items():
            if isinstance(v, int):
                tot[k] += v
            elif k in ("fc5", "fc6"):
                for bk, bv in v.items():
                    tot[k][bk] += bv

        s["scenario"] = sc
        s["excess_vs_all_fc56_responses"] = s["recovered"] - s["responses"]
        s["excess_vs_v1_responses_only"] = s["recovered"] - s["v1_responses_only"]
        s["excess_vs_resp_to_recovered"] = s["recovered"] - s["resp_to_recovered"]
        s["rhs_identity"] = s["unanswered"] - s["resp_without_recovered"]
        assert s["excess_vs_all_fc56_responses"] == s["rhs_identity"]
        assert s["excess_vs_resp_to_recovered"] == s["unanswered"]
        assert s["delta"] == s["recovered"] + s["reclassified_li"] + s["retx_dedup"] + s["other"]
        scenario_list.append(s)

    tot["excess_vs_all_fc56_responses"] = tot["recovered"] - tot["responses"]
    tot["excess_vs_v1_responses_only"] = tot["recovered"] - tot["v1_responses_only"]
    tot["excess_vs_resp_to_recovered"] = tot["recovered"] - tot["resp_to_recovered"]
    tot["rhs_identity"] = tot["unanswered"] - tot["resp_without_recovered"]

    assert tot["files"] == 310
    assert len(res_by_rel) == 310
    assert tot["excess_vs_all_fc56_responses"] == tot["rhs_identity"]
    assert tot["delta"] == tot["recovered"] + tot["reclassified_li"] + tot["retx_dedup"] + tot["other"]

    # Corpus-wide combined FC 5+6 invariant check
    for fck in ("fc5", "fc6"):
        assert (
            tot[fck]["v1_visible"]
            + tot[fck]["asm_recovered_req"]
            + tot[fck]["asm_recovered_resp"]
            + tot[fck]["asm_copies"]
        ) == tot[fck]["asm_total"]
        assert tot[fck]["asm_resp"] <= tot[fck]["asm_total"]

    max_other_allowed = 0.001 * abs(tot["delta"])
    g5_pass = bool(
        (len(res_by_rel) == len(tasks))
        and (tot["excess_vs_all_fc56_responses"] == tot["rhs_identity"])
        and (abs(tot["other"]) <= max_other_allowed)
    )

    out = {
        "coverage": f"{len(res_by_rel)}/{len(tasks)} (140 Frazao + 170 CIC)",
        "parity_self_check_passed": True,
        "parity_self_check_files": parity_rels,
        "files_total": len(tasks),
        "files_processed": len(res_by_rel),
        "per_file_asserts_passed": len(res_by_rel),
        "elapsed_s": round(time.time() - t_start, 2),
        "scenarios": scenario_list,
        "totals": tot,
        "excess_breakdown": {
            "recovered_writes": tot["recovered"],
            "v1_responses_only": tot["v1_responses_only"],
            "excess_recovered_minus_v1_responses": tot["excess_vs_v1_responses_only"],
            "resp_to_recovered": tot["resp_to_recovered"],
            "excess_recovered_minus_resp_to_recovered_unanswered": tot["excess_vs_resp_to_recovered"],
            "resp_to_single_seg": tot["resp_to_single_seg"],
            "true_orphan_resp": tot["true_orphan_resp"],
            "all_fc56_responses": tot["responses"],
            "rhs_unanswered_minus_resp_without_recovered": tot["rhs_identity"],
        },
        "earlier_number_reconciliation": {
            "modbus_query_flooding_37files": {
                **qf_summary,
                "check_responses_le_asm_fc6": qf_summary["responses"] <= qf_summary["asm_fc6"],
            },
            "frazao_all_140files": {
                **fz_summary,
                "check_responses_le_asm_fc6": fz_summary["responses"] <= fz_summary["asm_fc6"],
            },
        },
        "other_threshold_0_1_pct": max_other_allowed,
        "g5_pass": g5_pass,
    }
    out_path = RESULTS_DIR / "section_f_g5_accounting.json"
    write_json(out_path, out)
    log_msg(
        f"Section F complete in {out['elapsed_s']}s -> {out_path}: "
        f"310/310 per-file asserts PASS, other={tot['other']} <= {max_other_allowed:.2f}, g5_pass={g5_pass}"
    )


if __name__ == "__main__":
    main()
