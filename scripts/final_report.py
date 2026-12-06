"""
scripts/final_report.py

Read-only verification & full report printer for Corpus Anchors and Sections A - I.
- Does NOT run backup.ps1 or mutate git state, tags, or datasets.
- Reads results/section_{a..i}_*.json, config/anchors.json, and census CSVs.
- Re-reads sampled PCAP frames from disk by 1-indexed frame number and prints
  re-read timestamp + first 16 ADU bytes (MBAP onward, 32 hex chars).
- Runs programmatic checks (failing check prints FAIL notice and exits non-zero).
- Evaluates AST integrity rules read-only via scripts/lint_reports.py.
- Writes deterministic non-volatile results/canonical.json and invokes
  scripts/build_gate_summary.py.
- Prints CLAIMS NOT REPRODUCED containing only failed gate claims + retracted prior claims.
"""

import json
import struct
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.parser.assembler import stream_pcap as stream_assembler
from backend.parser.fast_reader import _parse_global_header, stream_pcap as stream_fast_v1
from backend.paths import get_frazao_dir
from scripts.common_audit import RESULTS_DIR, read_raw_frames_adu, write_json
from scripts.corpus_census import find_cic_directory
from scripts.lint_reports import ALLOWLIST_PATH, lint_file
from scripts.verify_bundle import compute_sha256, get_bundle_refs, get_repo_refs, verify_bundle

ANCHORS_PATH = REPO_ROOT / "config/anchors.json"
CANONICAL_PATH = RESULTS_DIR / "canonical.json"

BACKUP_DIRS = [
    ("E: Drive", Path(r"E:\MODBUS\backups")),
    ("C: Drive", Path(r"C:\modbus-ids-backups")),
    ("OneDrive Local Folder", Path(r"C:\Users\Vignaharta Computer\OneDrive\modbus-ids-backups")),
]

BRANCH_LIST = [
    "main",
    "ws1/detection-engine",
    "ws2/ingestion-testbed",
    "ws3/backend-api-mitigation",
    "ws4/soc-dashboard",
]

RETRACTED_CLAIMS = [
    "Early claim of zero gated clean false alarms before replay_candidate detection was audited.",
    "Early claim of byte-level parity using stream index matching instead of (4-tuple, first_seq) exact ==.",
    "Early claim of zero unanswered FC 5/6 writes in corpus gain accounting and zero SYN-flood suppression ambiguity.",
    "Early claim of zero attack log correlation for byte_count_inconsistent frames caused by querying IED server IP instead of victim HMI IP.",
    "Early unstratified QueryFlooding byte sample dominated by single-segment flood frames.",
    "Early naive clean hours sum before deduplicating cross-interface CIC mirrors and train-overlapping Frazão captures.",
    "Early arbitrary latency floor or un-gated fixed warm-up exclusion without ablation proof.",
]


def sep_line(ch: str = "=", width: int = 100) -> str:
    return ch * width


def status_str(ok: Optional[bool]) -> str:
    if ok is None:
        return "INCOMPLETE"
    return "PASS" if ok else "FAIL"


def check_or_fail(cond: bool, msg: str) -> None:
    if not cond:
        print(f"CHECK FAILED: {msg}", flush=True)
        sys.exit(1)


def _git_stdout(args: List[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=check,
    )


def _load_json_optional(path: Path) -> Optional[dict]:
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _load_json_required(path: Path, name: str) -> dict:
    check_or_fail(path.exists(), f"Missing required result file for {name}: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _count_wire_and_port502(pcap_path: Path) -> tuple[int, int]:
    total = 0
    port502 = 0
    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        endian, _ = _parse_global_header(gh)
        fmt = f"{endian}IIII"
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            _, _, incl_len, _ = struct.unpack(fmt, rh)
            pkt = f.read(incl_len)
            if len(pkt) < incl_len:
                break
            total += 1
            if len(pkt) >= 34 and int.from_bytes(pkt[12:14], "big") == 2048 and pkt[23] == 6:
                ihl = (pkt[14] & 15) * 4
                off = 14 + ihl
                if len(pkt) >= off + 4:
                    sp = int.from_bytes(pkt[off : off + 2], "big")
                    dp = int.from_bytes(pkt[off + 2 : off + 4], "big")
                    if sp == 502 or dp == 502:
                        port502 += 1
    return total, port502


def _batch_reread(items: List[tuple[str, int]]) -> Dict[tuple[str, int], dict]:
    by_path: Dict[str, set[int]] = defaultdict(set)
    for abs_p, fn in items:
        if abs_p and fn and int(fn) > 0:
            by_path[abs_p].add(int(fn))
    out: Dict[tuple[str, int], dict] = {}
    for abs_p in sorted(by_path):
        res = read_raw_frames_adu(abs_p, by_path[abs_p])
        for fn, info in res.items():
            out[(abs_p, fn)] = info
    return out


def _fmt_reread_hex(info: Optional[dict]) -> str:
    if not info:
        return "MISSING"
    ah = info.get("adu_hex", "")
    if ah:
        return ah[:32]
    return f"wire:{info.get('wire_hex_16', '')}"


def verify_anchors_and_tshark(frazao_dir: Path, sec_e: dict, sec_g: dict, sec_h: dict) -> tuple[dict, dict]:
    with open(ANCHORS_PATH, "r", encoding="utf-8") as f:
        anchors = json.load(f)

    clean_05 = frazao_dir / "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap"
    clean_1h = frazao_dir / "captures1_v2/clean/eth2dump-clean-1h_1.pcap"
    qf_p = frazao_dir / "captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap"

    fz_df = pd.read_csv(REPO_ROOT / "data/processed/frazao_files.csv")
    cic_df = pd.read_csv(REPO_ROOT / "data/processed/cic_pcap_index.csv")
    c_fast = pd.read_csv(REPO_ROOT / "data/processed/corpus_census.csv")
    c_asm = pd.read_csv(REPO_ROOT / "data/processed/corpus_census_assembler.csv")

    tot_pkts_05, p502_05 = _count_wire_and_port502(clean_05)
    fast_05 = sum(1 for _ in stream_fast_v1(str(clean_05)))
    fast_1h = sum(1 for _ in stream_fast_v1(str(clean_1h)))
    fast_qf = sum(1 for _ in stream_fast_v1(str(qf_p)))
    asm_05 = sum(1 for _ in stream_assembler(str(clean_05)))
    asm_1h = sum(1 for _ in stream_assembler(str(clean_1h)))
    asm_qf = sum(1 for _ in stream_assembler(str(qf_p)))

    ied1b_row = c_asm[c_asm["relative_path"].str.contains("compromised-scada/ied1b.*vethc76bd3f-6.pcap")].iloc[0]

    computed = {
        "clean_0_5h_size_bytes": clean_05.stat().st_size,
        "frazao_total_bytes": int(fz_df["size_bytes"].sum()),
        "cic_total_bytes": int(cic_df["size_bytes"].sum()),
        "clean_0_5h_packets": tot_pkts_05,
        "clean_0_5h_port502_packets": p502_05,
        "fast_v1_adus_clean_0_5h": fast_05,
        "fast_v1_adus_clean_1h": fast_1h,
        "fast_v1_adus_clean_6h": int(c_fast[c_fast["relative_path"].str.contains("eth2dump-clean-6h_1.pcap")]["parsed_adus"].values[0]),
        "assembler_adus_clean_0_5h": asm_05,
        "assembler_adus_clean_1h": asm_1h,
        "assembler_adus_clean_6h": int(c_asm[c_asm["relative_path"].str.contains("eth2dump-clean-6h_1.pcap")]["parsed_adus"].values[0]),
        "query_flooding_5m_0_5h_fast_v1": fast_qf,
        "query_flooding_5m_0_5h_assembler": asm_qf,
        "query2_flooding_15m_1h_fast_v1": int(c_fast[c_fast["relative_path"].str.contains("eth2dump-modbusQuery2Flooding15m-1h_1.pcap")]["parsed_adus"].values[0]),
        "query2_flooding_15m_1h_assembler": int(c_asm[c_asm["relative_path"].str.contains("eth2dump-modbusQuery2Flooding15m-1h_1.pcap")]["parsed_adus"].values[0]),
        "cic_compromised_ied_ied1a_veth3614724_4_assembler": int(c_asm[c_asm["relative_path"].str.contains("compromised-ied/ied1a.*veth3614724-4.pcap")]["parsed_adus"].values[0]),
        "cic_compromised_scada_ied1b_vethc76bd3f_6_fast_v1": int(c_fast[c_fast["relative_path"].str.contains("ied1b.*vethc76bd3f-6.pcap")]["parsed_adus"].values[0]),
        "cic_compromised_scada_ied1b_vethc76bd3f_6_assembler": int(ied1b_row["parsed_adus"] + ied1b_row["length_inconsistent_frames"]),
        "corpus_fast_v1_adus": int(c_fast["parsed_adus"].sum()),
        "corpus_assembler_adus": int(c_asm["parsed_adus"].sum()),
        "flagged_frames": int(c_asm["length_inconsistent_frames"].sum()),
        "corpus_packets": int(c_fast["packets"].sum()),
        "compromised_ied_adus_reclassified": int(sec_g["byte_count_inconsistent_count"]),
        "clean_hours": [round(float(f["hours"]), 2) for f in sec_e["files"]],
    }

    print(sep_line())
    print("CORPUS ANCHOR VERIFICATION (RAW SOURCES & CENSUS CSVs)")
    print(sep_line())
    passed = 0
    total = 0
    for key, expected in anchors.items():
        if key.startswith("_"):
            continue
        total += 1
        actual = computed.get(key)
        ok = (actual == expected)
        if ok:
            passed += 1
        st = status_str(ok)
        print(f"  [{st}] {key:<52} | expected={expected} | actual={actual}")
    print(f"Anchor summary: {passed}/{total} matched")
    check_or_fail(passed == total, f"Anchor mismatch: {passed}/{total}")

    tshark_bin = sec_h.get("tshark_binary", "tshark")
    proc = subprocess.run([tshark_bin, "-v"], capture_output=True, text=True, check=False)
    ver_lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    ver_line = ver_lines[0] if ver_lines else "MISSING"
    tsh_ok = bool(proc.returncode == 0 and "TShark" in ver_line)
    print(f"Live TShark Identity: binary={tshark_bin} | version={ver_line} | verified={tsh_ok}")
    check_or_fail(tsh_ok, f"Live TShark verification failed: rc={proc.returncode}")

    anc_res = {"passed": passed, "total": total, "all_pass": (passed == total)}
    tsh_res = {"binary": tshark_bin, "version_line": ver_line, "verified": tsh_ok}
    return anc_res, tsh_res


def print_git_and_backup_audit() -> None:
    print("\n" + sep_line())
    print("READ-ONLY GIT REFS, BASELINE TAG & BACKUP INVENTORY AUDIT")
    print(sep_line())

    head_sha = _git_stdout(["rev-parse", "HEAD"]).stdout.strip()
    print(f"Git HEAD: {head_sha}")
    for br in BRANCH_LIST:
        sha = _git_stdout(["rev-parse", br]).stdout.strip()
        print(f"  Branch {br:<28}: {sha} (eq_head={sha == head_sha})")

    tag_cp = _git_stdout(["rev-parse", "--verify", "refs/tags/baseline-v1^{commit}"], check=False)
    tag_exists = (tag_cp.returncode == 0)
    tag_sha = tag_cp.stdout.strip() if tag_exists else "PENDING"
    print(f"Tag baseline-v1 status: present={tag_exists} | target={tag_sha} | matches_head={tag_sha == head_sha}")
    if tag_exists:
        check_or_fail(tag_sha == head_sha, f"baseline-v1 ({tag_sha}) differs from HEAD ({head_sha})")
        ann_cp = _git_stdout(["for-each-ref", "refs/tags/baseline-v1", "--format=%(contents)"], check=False)
        for ln in ann_cp.stdout.strip().splitlines()[:6]:
            print(f"  tag-note: {ln}")

    primary_bundles: List[Path] = []
    for label, bdir in BACKUP_DIRS:
        bundles = sorted(bdir.glob("*.bundle"), key=lambda p: p.name, reverse=True) if bdir.exists() else []
        if label == "E: Drive":
            primary_bundles = bundles
        print(f"  [{label}] ({bdir}): Count = {len(bundles)}")
        for b in bundles[:3]:
            sz = b.stat().st_size
            mtime = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(b.stat().st_mtime))
            print(f"    {b.name:<34} | {sz:>8} B | {mtime}")

    if primary_bundles:
        latest = primary_bundles[0]
        b_sha256 = compute_sha256(latest)
        exp_refs = get_repo_refs(REPO_ROOT)
        act_heads = get_bundle_refs(latest)
        refs_match = (exp_refs == act_heads)
        print(f"Latest E: Bundle: {latest.name} | size={latest.stat().st_size} B | SHA256={b_sha256} | refs_match_repo={refs_match}")
        if tag_exists:
            rc_v = verify_bundle(REPO_ROOT, latest, BACKUP_DIRS[0][1])
            check_or_fail(rc_v == 0 and refs_match, "Tagged repository backup bundle verification failed")


def print_section_a(sec_a: Optional[dict]) -> dict:
    print("\n" + sep_line())
    print("SECTION A: PYTEST SUITE SUMMARY")
    print(sep_line())
    if sec_a is None:
        print("Pytest gate JSON missing: status=INCOMPLETE")
        return {"returncode": -1, "passed": 0, "failed": -1, "errors": -1, "pass": False}
    print(f"Summary: {sec_a.get('summary_line', '')} | rc={sec_a.get('returncode')} | ok={sec_a.get('pass')}")
    check_or_fail(bool(sec_a.get("pass")), f"Pytest gate failed: {sec_a}")
    return {
        "returncode": int(sec_a["returncode"]),
        "passed": int(sec_a["passed"]),
        "failed": int(sec_a["failed"]),
        "errors": int(sec_a["errors"]),
        "pass": bool(sec_a["pass"]),
    }


def print_section_b(sec_b: dict) -> dict:
    print("\n" + sep_line())
    print("SECTION B: INDEPENDENT CLEAN HOURS, OVERLAP & CROSS-INTERFACE PACKET PAIRING")
    print(sep_line())

    print(f"Clean Files Analyzed ({len(sec_b['files'])} files):")
    for f in sec_b["files"]:
        print(
            f"  [{f['dataset']:<6}] {f['rel_path']:<66} | pkts={f['wire_packets']:>10,} | "
            f"{f['first_ts']:.6f}..{f['last_ts']:.6f} ({f['hours']:>6.4f}h) | {f['split_status']}"
        )

    print(f"\nPairwise Time-Interval Overlaps ({len(sec_b['pairwise_overlaps'])} overlapping pairs of {sec_b['total_pairs_checked']}):")
    for ov in sec_b["pairwise_overlaps"]:
        print(f"  {ov['file_a']} <-> {ov['file_b']} | overlap={ov['overlap_s']:.6f}s ({ov['overlap_h']:.4f}h)")

    print(f"\nCross-Interface 1ms Packet Matching ({len(sec_b['interface_pairing_1ms'])} pairs):")
    for pr in sec_b["interface_pairing_1ms"]:
        print(
            f"  {Path(pr['file_a']).name} <-> {Path(pr['file_b']).name} | "
            f"matched_tcp={pr['matched_tcp_pkts']:,}/{pr['tcp_pkts_a']:,} ({pr['frac_tcp_a']*100:.2f}%) | "
            f"p502={pr['matched_p502_pkts']:,}/{pr['p502_pkts_a']:,} ({pr['frac_p502_a']*100:.2f}%)"
        )

    abs_by_rel = {f["rel_path"]: f["abs_path"] for f in sec_b["files"]}
    to_reread = []
    for ex in sec_b["cited_tid_examples"]:
        to_reread.append((abs_by_rel[ex["file_a"]], ex["fn_a"]))
        to_reread.append((abs_by_rel[ex["file_b"]], ex["fn_b"]))
    rr_map = _batch_reread(to_reread)

    print(f"\nCited Identical Cross-Interface TID Examples ({len(sec_b['cited_tid_examples'])}, PCAP re-read):")
    for ex in sec_b["cited_tid_examples"]:
        rra = rr_map.get((abs_by_rel[ex["file_a"]], ex["fn_a"]))
        rrb = rr_map.get((abs_by_rel[ex["file_b"]], ex["fn_b"]))
        print(
            f"  [{ex['label']}] {ex['flow']} FC {ex['fc']} dt={ex['dt_us']:.2f}us | "
            f"A fn={ex['fn_a']} ts={rra['ts']:.6f} adu={_fmt_reread_hex(rra)} | "
            f"B fn={ex['fn_b']} ts={rrb['ts']:.6f} adu={_fmt_reread_hex(rrb)}"
        )

    ih = sec_b["independent_hours_summary"]
    print("\nIndependent Clean Hours Comparison (Naive Per-File Sum vs Union vs Strictly Non-Overlapping OOS):")
    print(
        f"  Frazão test: naive={ih['frazao_test_naive_h']:.4f}h | union={ih['frazao_test_independent_h']:.4f}h | "
        f"strictly_oos={ih['frazao_strictly_oos_independent_h']:.4f}h (train_overlap={ih['frazao_train_vs_test_overlap_s']:.6f}s)"
    )
    print(
        f"  CIC test:    naive={ih['cic_test_4file_naive_h']:.4f}h | union={ih['cic_test_4file_independent_h']:.4f}h "
        f"(train_overlap={ih['cic_train_vs_test_overlap_s']:.1f}s)"
    )
    print(
        f"  TOTAL TEST:  naive_sum={ih['total_test_naive_sum_h']:.4f}h | "
        f"independent_clean_hours_union={ih['total_test_independent_h']:.4f}h | "
        f"strictly_oos_independent_hours={ih['total_test_strictly_oos_independent_h']:.4f}h"
    )
    return {"independent_clean_hours": float(ih["total_test_independent_h"]), "strictly_oos_h": float(ih["total_test_strictly_oos_independent_h"])}


def print_section_c(sec_c: dict) -> dict:
    print("\n" + sep_line())
    print("SECTION C: CAPTURE STALLS, ACTIVE-CLOCK LATENCY & SYN-FLOOD FORENSICS")
    print(sep_line())

    print(f"CIC Benign Capture-Wide Silent Gaps (>5s) and Normal Inter-Packet Gaps ({len(sec_c['cic_benign_stalls_and_gaps'])} files):")
    total_stalls = 0
    for f in sec_c["cic_benign_stalls_and_gaps"]:
        total_stalls += int(f["stall_count"])
        print(
            f"  {f['rel_path']:<66} | pkts={f['wire_packets']:>9,} | pps={f['mean_pps']:>5.2f} | "
            f"stalls={f['stall_count']:>2} ({f['stall_total_s']:>7.2f}s) | "
            f"norm_p50={f['normal_gaps_p50_s']:.6f}s norm_p99={f['normal_gaps_p99_s']:.4f}s "
            f"norm_p99.99={f['normal_gaps_p99_99_s']:.4f}s norm_max={f['normal_gaps_max_s']:.4f}s"
        )

    coinc = sec_c["stall_coincidence_and_rsts"]
    coinc_hits = sum(1 for c in coinc if c["coincides"])
    max_rsts = max((c["rst_all_tcp_2s"] for c in coinc), default=0)
    print(f"\nStall Coincidence Across Overlapping Interfaces & Post-Stall RSTs: coincident={coinc_hits}/{len(coinc)} | max_tcp_rsts={max_rsts}")

    nw16 = sec_c["nw16_reclassified_latency"]
    top_pairs = nw16["top20_pairs"]
    cic_dir = find_cic_directory()
    nw16_abs = str(cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap")
    rr_items = []
    for p in top_pairs:
        rr_items.append((nw16_abs, p["req_fn"]))
        rr_items.append((nw16_abs, p["resp_fn"]))
    rr_map = _batch_reread(rr_items)

    print(f"\nNetwork-Wide Normal Capture Top {len(top_pairs)} Latency Pairs (class={nw16['top20_class_counts']}, PCAP re-read):")
    prev_dt = float("inf")
    non_mono = 0
    for p in top_pairs:
        if p["dt"] > prev_dt:
            non_mono += 1
        prev_dt = p["dt"]
        rreq = rr_map.get((nw16_abs, p["req_fn"]))
        rresp = rr_map.get((nw16_abs, p["resp_fn"]))
        print(
            f"  #{p['rank']:>2} [{p['classification']}] dt={p['dt']:>7.3f}s stall={p['stall_s_inside']:>6.2f}s "
            f"active={p['active_dt']:>6.3f}s | {p['flow']} TID={p['tid']} | "
            f"req_fn={p['req_fn']} adu={_fmt_reread_hex(rreq)} | resp_fn={p['resp_fn']} adu={_fmt_reread_hex(rresp)}"
        )
    check_or_fail(non_mono == 0, f"Top pairs non-monotonic count={non_mono}")

    print("\nT_response Calibration Comparison (Wall Clock vs Stall-Excluded Active Clock):")
    for tr in sec_c["t_response_old_vs_new"]:
        print(
            f"  [{tr['train_set']}] {tr['pair']:<32} | wall_max={tr['old_max_wall_latency_s']:.4f}s (T={tr['old_t_response_s']:.1f}s) | "
            f"active_max={tr['new_max_active_latency_s']:.4f}s (T={tr['new_t_response_s']:.1f}s) | floor={tr['floor_arbitrary_s']:.1f}s"
        )

    s6 = sec_c["syn_30m_6h"]
    s1 = sec_c["syn_30m_1h"]
    t6 = s6["totals"]
    t1 = s1["totals"]
    w6 = s6["windows"]
    w1 = s1["windows"]
    check_or_fail(t1["fc6_unanswered"] == t1["fsm_raw_timeouts"], f"SYN 1h unanswered != timeouts: {t1}")
    check_or_fail(t1["fc6_req"] == t1["fc6_answered"] + t1["fc6_unanswered"], "SYN 1h fc6 eq fail")
    check_or_fail(t6["fc6_req"] == t6["fc6_answered"] + t6["fc6_unanswered"], "SYN 6h fc6 eq fail")

    print(
        f"\nSYN-Flood Forensics ({s1['provenance']['rel_path']}): "
        f"FC6req={t1['fc6_req']:,} ans={t1['fc6_answered']:,} unans={t1['fc6_unanswered']:,} | "
        f"rawTO={t1['fsm_raw_timeouts']:,} (diff={t1['timeouts_minus_unanswered']}) | "
        f"flood_min={w1['syn_flood_min_start']}..{w1['syn_flood_min_end']}m | stalls_skipped={t1['capture_stalls_skipped']}"
    )
    print(
        f"SYN-Flood Forensics ({s6['provenance']['rel_path']}): "
        f"FC6req={t6['fc6_req']:,} ans={t6['fc6_answered']:,} unans={t6['fc6_unanswered']:,} | "
        f"FC3req={t6['fc3_req']:,} FC3resp={t6['fc3_resp']:,} | rawTO={t6['fsm_raw_timeouts']:,} "
        f"(extra_fc3_timeouts={t6['timeouts_minus_unanswered']:,}) | stalls_skipped={t6['capture_stalls_skipped']}"
    )
    print(f"Three Syn-Flood Version Variants ({len(sec_c['three_30m_6h_versions'])} packs):")
    for tv in sec_c["three_30m_6h_versions"]:
        print(
            f"  [{tv['pack']:<12}] {tv['relative_path']} | pkts={tv['wire_packets']:,} | "
            f"v1={tv['v1_adus']:,} asm={tv['asm_adus']:,} fc06={tv['v1_fc06']}/{tv['asm_fc06']}"
        )

    return {"stalls_total": total_stalls, "non_monotonic": non_mono, "pass": (non_mono == 0)}


def print_section_d(sec_d: dict) -> dict:
    print("\n" + sep_line())
    print("SECTION D: LEARNED PER-PAIR TID MODE & REPLAY DETECTION REDESIGN")
    print(sep_line())

    print(f"Learned TID Modes Across Training Pairs ({len(sec_d['learned_pair_tid_modes'])} pairs):")
    for m in sec_d["learned_pair_tid_modes"]:
        print(
            f"  [{m['train_set']:<22}] {m['pair']:<32} | reqs={m['n_requests']:>7,} | uniq={m['unique_tids']:>5,} | "
            f"inc_share={m['share_increasing']:.6f} | mode={m['tid_mode']} ({m['replay_rule_status']})"
        )

    print(f"\nClean Replay Evaluation ({len(sec_d['clean_validation_files'])} clean captures):")
    for cv in sec_d["clean_validation_files"]:
        print(
            f"  {cv['rel_path']:<66} | raw={cv['raw_replay_candidates']} | "
            f"emitted={cv['emitted_replay_alerts']} | completed={cv['completed_transactions']:,}"
        )
    print(
        f"Clean Replay Totals: raw={sec_d['clean_total_raw_replay']}, "
        f"emitted={sec_d['clean_total_emitted_replay']}, clean_zero_ok={sec_d['clean_zero_pass']}"
    )
    check_or_fail(bool(sec_d["clean_zero_pass"]) and sec_d["clean_total_emitted_replay"] == 0, "Clean replay non-zero")

    diag = sec_d["cic_scada_replay_diagnostic"]
    diag_abs = diag["diagnostic_pcap_provenance"]["abs_path"]
    rr_map = _batch_reread([(diag_abs, al["frame_number"]) for al in diag["sample_alerts"]])
    print(
        f"\nCIC Compromised-SCADA Replay Diagnostic ({diag['diagnostic_pcap']}, "
        f"SHA256_16={diag['diagnostic_pcap_provenance']['sha256_16']}): "
        f"raw={diag['fsm_raw_replay_candidates']:,} emitted={diag['fsm_emitted_replay_alerts']} | "
        f"inside_replay_windows={diag['alerts_inside_replay_windows']} outside={diag['alerts_outside_replay_windows']}"
    )
    for al in diag["sample_alerts"][:5]:
        rr = rr_map.get((diag_abs, al["frame_number"]))
        print(
            f"  fn={al['frame_number']} ts={rr['ts']:.6f} {al['src']}->{al['dst']} "
            f"TID={al['tid']} FC {al['fc']} adu={_fmt_reread_hex(rr)}"
        )

    return {"clean_raw": int(sec_d["clean_total_raw_replay"]), "clean_emitted": int(sec_d["clean_total_emitted_replay"]), "pass": bool(sec_d["clean_zero_pass"])}


def print_section_e(sec_e: dict) -> dict:
    print("\n" + sep_line())
    print("SECTION E: REVISED FSM CLEAN VALIDATION (DEDUP INDEPENDENT HOURS, WARMUP & RETRAIN AUDIT)")
    print(sep_line())

    print(f"Clean Files Inventory ({len(sec_e['files'])} captures):")
    for f in sec_e["files"]:
        print(
            f"  {f['rel_path']:<66} | {f['hours']:>6.2f}h | wire={f['wire_packets']:>9,} | "
            f"p502={f['port502_packets']:>9,} | asm={f['assembler_adus']:>9,}"
        )

    tot = sec_e["totals"]
    alert_types = list(sec_e["files"][0]["stages"].keys())
    stages = ["raw", "after_cooldown", "after_rule_i", "after_rule_ii", "after_stall_aware", "after_replay_redesign"]
    print("\nClean FSM Stage Reduction Matrix:")
    hdr = f"{'Alert Type':<22} | " + " | ".join(f"{s:>12}" for s in stages)
    print(hdr)
    print("-" * len(hdr))
    for t in alert_types:
        vals = [int(tot["stages"][t][s]) for s in stages]
        print(f"{t:<22} | " + " | ".join(f"{v:>12,}" for v in vals))
    print("-" * len(hdr))
    tot_vals = [int(tot["stage_sums"][s]) for s in stages]
    print(f"{'TOTAL':<22} | " + " | ".join(f"{v:>12,}" for v in tot_vals))
    check_or_fail(tot["stage_sums"]["after_replay_redesign"] == tot["remaining_raw_count"], "Section E remaining count mismatch")

    print(
        f"\nCross-Interface Deduplication & Independent-Hour Normalization: "
        f"raw_rem={tot['remaining_raw_count']} -> dups_removed={tot['cross_interface_dups_removed']} -> "
        f"dedup_rem={tot['remaining_dedup_count']} | union_indep={tot['independent_test_hours']:.4f}h "
        f"({tot['total_fa_per_hour_independent_dedup']:.4f} FA/h) | oos_indep={tot['strictly_oos_independent_test_hours']:.4f}h "
        f"({tot['total_fa_per_hour_strictly_oos_dedup']:.4f} FA/h) | naive_sum={tot['naive_hours_sum']:.4f}h"
    )
    for t in alert_types:
        print(
            f"  {t:<22} | dedup_rem={tot['remaining_dedup_by_type'][t]:>3} | "
            f"union_FA/h={tot['fa_per_hour_independent_dedup'][t]:>7.4f} | "
            f"oos_FA/h={tot['fa_per_hour_strictly_oos_dedup'][t]:>7.4f}"
        )

    wa = sec_e["warmup_removal_ablation"]
    it = sec_e["illegal_transitions_audit"]
    print(
        f"\nWarmup Removal Ablation: global_warmup_removed={wa['global_warmup_removed']} | "
        f"extra_after_cooldown={wa['extra_after_cooldown_total']} | extra_remaining={wa['extra_remaining_total']}"
    )
    print(
        f"Chronological Bigram Retrain: legacy={it['legacy_2file_count']} -> "
        f"retrained_raw={it['retrained_raw_count']} -> retrained_dedup={it['retrained_dedup_count']} "
        f"(train_files={it['chronological_3file_train_files']}, excluded={it['chronological_3file_excluded_future_or_overlapping']})"
    )

    ex_map = sec_e["remaining_examples_by_type"]
    to_reread = []
    for t in alert_types:
        for ex in ex_map.get(t, []):
            to_reread.append((ex["abs_path"], ex["frame_number"]))
    rr_map = _batch_reread(to_reread)

    print("\nRemaining Gated Clean Examples Per Alert Type (PCAP re-read):")
    for t in alert_types:
        exs = ex_map.get(t, [])
        print(f"  [{t}] count={len(exs)}")
        for idx, ex in enumerate(exs, 1):
            rr = rr_map.get((ex["abs_path"], ex["frame_number"]))
            rr_ts = rr["ts"] if rr else ex["ts"]
            print(
                f"    {idx}. {ex['rel_path']} fn={ex['frame_number']} ts={rr_ts:.6f} | "
                f"flow={ex['client_flow']} TID={ex['tid']} FC {ex['fc']} | syn={ex['has_prior_syn']} | adu={_fmt_reread_hex(rr)}"
            )

    rg = sec_e["revised_gate_c_g6"]
    check_or_fail(bool(rg["g6_pass"]) and rg["accounting_exact"] and rg["zero_clean_replay"] and rg["every_remaining_explained"], "Revised Gate C / G6 failed")
    return {
        "accounting_ok": bool(rg["accounting_exact"]),
        "clean_replay_alerts": int(tot["remaining_dedup_by_type"]["replay_candidate"]),
        "every_remaining_explained": bool(rg["every_remaining_explained"]),
        "independent_clean_hours": float(tot["independent_test_hours"]),
        "strictly_oos_hours": float(tot["strictly_oos_independent_test_hours"]),
        "remaining_raw_count": int(tot["remaining_raw_count"]),
        "remaining_dedup_count": int(tot["remaining_dedup_count"]),
        "total_fa_per_hour_independent_dedup": float(tot["total_fa_per_hour_independent_dedup"]),
        "pass": bool(rg["g6_pass"]),
    }


def print_section_f(sec_f: Optional[dict]) -> dict:
    print("\n" + sep_line())
    print("SECTION F: GATE G5 REBUILT WHOLE-CORPUS GAIN ATTRIBUTION (FC 5 & FC 6 SPLIT)")
    print(sep_line())

    if sec_f is None or "parity_self_check_passed" not in sec_f:
        print("Section F JSON missing or stale (awaiting rebuilt full-corpus run): status=INCOMPLETE")
        return {"complete": False, "coverage": "pending", "files_passed_asserts": 0, "files_total": 0, "other": 0, "pass": None}

    print(
        f"Coverage: {sec_f['coverage']} | parity_self_check={sec_f['parity_self_check_passed']} | "
        f"per_file_asserts={sec_f['per_file_asserts_passed']}/{sec_f['files_total']}"
    )
    hdr = (
        f"{'Scenario':<25} | {'Files':>5} | {'FastV1':>10} | {'Assembler':>10} | {'Delta':>9} | "
        f"{'Recovered':>9} | {'Responses':>9} | {'Rec-Resp':>9} | {'Unans':>8} | {'OrphNoRec':>9} | "
        f"{'Unans-Orp':>9} | {'ReclLI':>6} | {'RetxDedup':>9} | {'Other':>7}"
    )
    print(hdr)
    print("-" * len(hdr))
    for s in sec_f["scenarios"]:
        check_or_fail(s["excess_vs_all_fc56_responses"] == s["rhs_identity"], f"G5 scenario identity fail {s['scenario']}")
        check_or_fail(s["delta"] == s["recovered"] + s["reclassified_li"] + s["retx_dedup"] + s["other"], f"G5 delta fail {s['scenario']}")
        print(
            f"{s['scenario']:<25} | {s['files']:>5} | {s['fast_v1']:>10,} | {s['assembler']:>10,} | {s['delta']:>9,} | "
            f"{s['recovered']:>9,} | {s['responses']:>9,} | {s['excess_vs_all_fc56_responses']:>9,} | {s['unanswered']:>8,} | "
            f"{s['resp_without_recovered']:>9,} | {s['rhs_identity']:>9,} | {s['reclassified_li']:>6,} | {s['retx_dedup']:>9,} | {s['other']:>7,}"
        )

    tot = sec_f["totals"]
    eb = sec_f["excess_breakdown"]
    er = sec_f["earlier_number_reconciliation"]
    print("-" * len(hdr))
    print(
        f"{'CORPUS TOTAL':<25} | {tot['files']:>5} | {tot['fast_v1']:>10,} | {tot['assembler']:>10,} | {tot['delta']:>9,} | "
        f"{tot['recovered']:>9,} | {tot['responses']:>9,} | {tot['excess_vs_all_fc56_responses']:>9,} | {tot['unanswered']:>8,} | "
        f"{tot['resp_without_recovered']:>9,} | {tot['rhs_identity']:>9,} | {tot['reclassified_li']:>6,} | {tot['retx_dedup']:>9,} | {tot['other']:>7,}"
    )
    print(
        f"\nExcess Breakdown: recovered={eb['recovered_writes']:,} | v1_resp_only={eb['v1_responses_only']:,} | "
        f"rec_minus_v1_resp={eb['excess_recovered_minus_v1_responses']:,} | "
        f"resp_to_rec={eb['resp_to_recovered']:,} | unans={eb['excess_recovered_minus_resp_to_recovered_unanswered']:,}"
    )
    print("FC Split Totals:")
    for fck in ("fc5", "fc6"):
        fb = tot[fck]
        print(
            f"  {fck.upper()}: v1_req={fb['v1_req']:,} v1_resp={fb['v1_resp']:,} v1_copies={fb['v1_copies']:,} | "
            f"asm_single={fb['asm_single_req']:,} asm_rec={fb['asm_recovered_req']:,} asm_resp={fb['asm_resp']:,} "
            f"asm_copies={fb['asm_copies']:,} | rec_ans={fb['rec_answered']:,} rec_unans={fb['rec_unanswered']:,} "
            f"true_orphan={fb['true_orphan_resp']:,}"
        )
    qf = er["modbus_query_flooding_37files"]
    fz = er["frazao_all_140files"]
    print(
        f"Earlier Number Reconciliation: QF resp={qf['responses']:,} (asm_fc6={qf['asm_fc6']:,}, ok={qf['check_responses_le_asm_fc6']}) | "
        f"Frazao all resp={fz['responses']:,} (asm_fc6={fz['asm_fc6']:,}, ok={fz['check_responses_le_asm_fc6']})"
    )
    print(
        f"Residual Check: |other|={abs(tot['other']):,} <= threshold={sec_f['other_threshold_0_1_pct']:.2f} "
        f"(0.1% delta): g5_pass={sec_f['g5_pass']}"
    )
    check_or_fail(bool(sec_f["g5_pass"]), "Section F G5 accounting failed")
    return {
        "complete": True,
        "coverage": sec_f["coverage"],
        "files_passed_asserts": int(sec_f["per_file_asserts_passed"]),
        "files_total": int(sec_f["files_total"]),
        "corpus_delta": int(tot["delta"]),
        "recovered": int(tot["recovered"]),
        "responses": int(tot["responses"]),
        "excess": int(tot["excess_vs_all_fc56_responses"]),
        "rhs_identity": int(tot["rhs_identity"]),
        "other": int(tot["other"]),
        "other_threshold": float(sec_f["other_threshold_0_1_pct"]),
        "identity_exact": bool(tot["excess_vs_all_fc56_responses"] == tot["rhs_identity"]),
        "pass": bool(sec_f["g5_pass"]),
    }


def print_section_g(sec_g: dict) -> dict:
    print("\n" + sep_line())
    print("SECTION G: ANOMALY / CIC LOG RECONCILIATION (RULE (b), NON-EXCLUSIVE VENN & BIDIRECTIONAL FDI)")
    print(sep_line())

    ls = sec_g["log_loader_summary"]
    ms = ls["marker_stats"]
    print(
        f"Attack Log Loader: files={ls['files_loaded']} | rows={ls['total_rows']:,} | "
        f"compromised-ied TargetIPs={ls['compromised_ied_distinct_target_ips']} | "
        f"starts={ms['starting_total']} (partnered={ms['starting_partnered_complete']}, closed={ms['starting_unpartnered_closed_120s']})"
    )

    buckets = sec_g["rule_b_buckets"]
    hdr = f"{'Scenario':<18} | {'Class':<24} | " + " | ".join(f"{b[:10]:>10}" for b in buckets) + f" | {'Total':>6}"
    print("\n" + hdr)
    print("-" * len(hdr))
    for r in sec_g["rule_b_table"]:
        vals = [int(r[b]) for b in buckets]
        check_or_fail(sum(vals) == r["total"], "Rule (b) row sum mismatch")
        print(f"{r['scenario']:<18} | {r['class']:<24} | " + " | ".join(f"{v:>10,}" for v in vals) + f" | {r['total']:>6,}")
    rb = sec_g["rule_b_totals"]
    print("-" * len(hdr))
    print(f"{'TOTAL':<18} | {'all':<24} | " + " | ".join(f"{rb[b]:>10,}" for b in buckets) + f" | {rb['total']:>6,}")
    check_or_fail(rb["total"] == sec_g["total_flagged_frames"] and rb["outside_everything"] == 0, "Rule (b) total or outside fail")

    venn = sec_g["non_exclusive_venn_1549"]
    vt = venn["totals"]
    print(
        f"\nNon-Exclusive Venn (CIC MBAP={vt['total']:,}, timeout={venn['unpartnered_timeout_s']}s): "
        f"A_len_5s={vt['A_total']:,} | B_len_int={vt['B_total']:,} | A_and_B={vt['A_and_B']:,} | "
        f"A_only={vt['A_only']:,} | B_only={vt['B_only']} | neither={vt['neither']} | no_log={vt['no_log_target_date']}"
    )
    print(f"  compromised-ied inside_other_interval names: {venn['ied_inside_other_interval_names']} (partnered={venn['ied_inside_other_partnered']})")
    print(f"  legacy count reconciliation: {sec_g['legacy_1441_reconciliation']}")
    for sv in sec_g["unpartnered_timeout_sensitivity"]:
        print(f"  timeout sensitivity t={sv['timeout_s']}s -> inside_other={sv['totals']['inside_other_interval']}, B_len_int={sv['totals']['B_total']}")

    bca = sec_g["byte_count_audit"]
    bi = bca["bidirectional_fdi"]
    mva = sec_g["mbap_victim_vs_attacker"]
    to_reread = [(s["abs_path"], s["fn"]) for s in bca["samples_20"]] + [(s["abs_path"], s["fn"]) for s in mva["samples_20"]]
    rr_map = _batch_reread(to_reread)

    print(
        f"\nBidirectional FDI Audit: bc_frames={bi['total_byte_count_frames']} (matched_5s={bi['byte_count_with_fdi_row_5s']}) | "
        f"FDI_log_rows={bi['total_fdi_log_rows_compromised_ied']} (matched={bi['fdi_rows_with_byte_count_frame_5s']}, "
        f"unmatched={bi['fdi_rows_without_byte_count_frame_5s']} {bi['fdi_unmatched_by_date']}) | "
        f"multiplicity={bi['fdi_matched_frame_multiplicity_hist']}"
    )
    print(f"Sampled byte_count_inconsistent Frames (showing first half, PCAP re-read):")
    for s in bca["samples_20"][:10]:
        rr = rr_map.get((s["abs_path"], s["fn"]))
        print(
            f"  {s['idx']:>2}. {s['rel_path']} fn={s['fn']} ts={rr['ts']:.6f} | {s['src']}->{s['dst']} | "
            f"TID={s['tid']} len={s['declared_mbap_len']} bc={s['pdu_byte_count']} | "
            f"log_tgt={s['nearest_any_target_ip']} gap={s['nearest_any_gap_s']}s | adu={_fmt_reread_hex(rr)}"
        )

    fdi_matched = int(bi["fdi_rows_with_byte_count_frame_5s"])
    fdi_total = int(bi["total_fdi_log_rows_compromised_ied"])
    g_ok = bool(rb["total"] == sec_g["total_flagged_frames"] and rb["outside_everything"] == 0 and bi["byte_count_with_fdi_row_5s"] == bca["count"])
    check_or_fail(g_ok, "Section G reconciliation failed")
    return {
        "total_flagged": int(sec_g["total_flagged_frames"]),
        "mbap_length_inconsistent": int(sec_g["mbap_length_inconsistent_count"]),
        "byte_count_inconsistent": int(sec_g["byte_count_inconsistent_count"]),
        "rule_b_sum": int(rb["total"]),
        "outside_everything": int(rb["outside_everything"]),
        "fdi_matched_rows": fdi_matched,
        "fdi_total_rows": fdi_total,
        "pass": g_ok,
    }


def print_section_h_and_i(sec_hs: dict, sec_h: dict, sec_i: dict) -> tuple[dict, dict]:
    print("\n" + sep_line())
    print("SECTION H: SMALL FC 6 ACCOUNTING, STRATIFIED 24-HEX RECOVERY & SMOKE TESTS")
    print(sep_line())

    pv_hs = sec_hs["provenance"]
    print(
        f"Small FC 6 Accounting ({pv_hs['rel_path']} SHA256_16={pv_hs['sha256_16']}): "
        f"fast_v1={sec_hs['fast_v1_fc6_total']} (resp={sec_hs['fast_v1_fc6_responses']}) | "
        f"assembler={sec_hs['assembler_fc6_total']:,} (resp={sec_hs['assembler_fc6_responses']})"
    )
    hs_abs = pv_hs["abs_path"]
    abs_by_rel = {st["provenance"]["rel_path"]: st["provenance"]["abs_path"] for st in sec_h["strata"]}
    to_reread = [(hs_abs, ex["frame_number"]) for ex in sec_hs["v1_retx_request_examples"] + sec_hs["fc6_response_examples"]]
    for r in sec_h["rows"]:
        to_reread.append((abs_by_rel[r["rel_path"]], r["first_frame_number"]))
    for lr in sec_i["lemay_results"]:
        for al in lr["alerts_with_nearby_csv"]:
            to_reread.append((lr["provenance"]["abs_path"], al["frame_number"]))
    rr_map = _batch_reread(to_reread)

    for ex in sec_hs["v1_retx_request_examples"]:
        rr = rr_map.get((hs_abs, ex["frame_number"]))
        print(f"  v1_retx_req: fn={ex['frame_number']} ts={rr['ts']:.6f} {ex['src']}->{ex['dst']} TID={ex['tid']} adu={_fmt_reread_hex(rr)}")
    for ex in sec_hs["fc6_response_examples"]:
        rr = rr_map.get((hs_abs, ex["frame_number"]))
        print(f"  fc6_resp:    fn={ex['frame_number']} ts={rr['ts']:.6f} {ex['src']}->{ex['dst']} TID={ex['tid']} adu={_fmt_reread_hex(rr)}")

    print(f"\nStratified 24-hex TShark Parity (seed={sec_h['seed']}):")
    for st in sec_h["strata"]:
        spv = st["provenance"]
        print(f"  {st['stratum']:<34} | {spv['rel_path']} | matches={st['exact_matches']}/{st['sampled_n']}")
    computed_eq = 0
    for r in sec_h["rows"]:
        rr = rr_map.get((abs_by_rel[r["rel_path"]], r["first_frame_number"]))
        eq = (r["asm_hex"] == r["tshark_hex"]) and bool(r.get("exact_24hex_match", True))
        if eq:
            computed_eq += 1
        print(
            f"  {r['idx_in_stratum']:>2}. [{r['stratum'][:14]}] {r['rel_path']} fn={r['first_frame_number']}..{r['end_frame_number']} "
            f"ts={rr['ts']:.6f} | {r['flow']} | asm={r['asm_hex']} tsh={r['tshark_hex']} eq={eq} | adu={_fmt_reread_hex(rr)}"
        )
    tot_n = len(sec_h["rows"])
    check_or_fail(computed_eq == sec_h["total_exact_matches"] and computed_eq == tot_n, f"Section H parity fail {computed_eq}/{tot_n}")

    print("\n" + sep_line())
    print("SECTION I_SMOKE: RULES R1-R9 SMOKE TESTS & LEMAY SCADA AUDIT")
    print(sep_line())
    for sr in sec_i["synthetic_results"]:
        print(f"  {sr['config_key']:<18} | data/synthetic/{sr['file']:<40} | adus={sr['adus']:>4} | total={sr['total_alerts']:>3} | {sr['alerts_by_rule']}")

    lf = sec_i["lemay_fake_command_audit"]
    print(f"\nLemay Polling Profile Allowed FCs: {sec_i['lemay_profile_allowed_fcs']}")
    print(
        f"Lemay send_a_fake_command Audit: target_attack_fn={lf['target_attack_frame']} rules={lf['frame_4785_rules_fired']} "
        f"({lf['frame_4785_attack_types']}) | benign_fc5_r3_false_alerts={lf['benign_fc5_r3_false_alerts_count']} "
        f"frames={lf['benign_fc5_r3_frames']}"
    )
    for lr in sec_i["lemay_results"]:
        labs = lr["provenance"]["abs_path"]
        print(
            f"  {lr['pcap_rel_path']} (adus={lr['adus']:,}) | csv_lbl1={lr['csv_label_1_count']} | "
            f"rule={lr['rule_alerts_total']} {lr['rule_alerts_by_id']} | fsm={lr['fsm_alerts_total']} {lr['fsm_alerts_by_type']}"
        )
        for al in lr["alerts_with_nearby_csv"][:5]:
            rr = rr_map.get((labs, al["frame_number"]))
            print(
                f"    [{al['engine']}] {al['rule_or_type']} ({al['attack_type']}) fn={al['frame_number']} ts={rr['ts']:.6f} "
                f"FC {al['fc']} csv_lbl={al['exact_csv_label']} adu={_fmt_reread_hex(rr)}"
            )

    sh_res = {
        "total_sampled": tot_n,
        "total_exact_matches": computed_eq,
        "strata_count": len(sec_h["strata"]),
        "pass": bool(sec_h["all_match"] and computed_eq == tot_n),
    }
    si_res = {
        "synth_runs": len(sec_i["synthetic_results"]),
        "lemay_captures": len(sec_i["lemay_results"]),
        "pass": bool(sec_i["synthetic_results"] and sec_i["lemay_results"]),
    }
    return sh_res, si_res


def evaluate_lint_read_only() -> dict:
    with open(ALLOWLIST_PATH, "r", encoding="utf-8") as f:
        allowlist = json.load(f)
    allowed_ints = allowlist.get("allowed_integers", {})
    allowed_toks = list(allowlist.get("allowed_string_tokens", {}).keys())
    targets = [REPO_ROOT / "scripts/final_report.py", REPO_ROOT / "scripts/build_gate_summary.py"]
    violations = []
    for tf in targets:
        violations.extend(lint_file(tf, allowed_ints, allowed_toks))
    return {"violations_count": len(violations), "violations": violations, "pass": (len(violations) == 0)}


def main() -> int:
    frazao_dir = get_frazao_dir()
    _ = find_cic_directory()

    sec_a = _load_json_optional(RESULTS_DIR / "section_a_pytest.json")
    sec_b = _load_json_required(RESULTS_DIR / "section_b_clean_hours.json", "Section B")
    sec_c = _load_json_required(RESULTS_DIR / "section_c_stalls.json", "Section C")
    sec_d = _load_json_required(RESULTS_DIR / "section_d_replay.json", "Section D")
    sec_e = _load_json_required(RESULTS_DIR / "section_e_fsm_clean.json", "Section E")
    sec_f = _load_json_optional(RESULTS_DIR / "section_f_g5_accounting.json")
    sec_g = _load_json_required(RESULTS_DIR / "section_g_anomalies_logs.json", "Section G")
    sec_hs = _load_json_required(RESULTS_DIR / "section_h_small.json", "Section H small")
    sec_h = _load_json_required(RESULTS_DIR / "section_h_byte_recovery.json", "Section H")
    sec_i = _load_json_required(RESULTS_DIR / "section_i_smoke_tests.json", "Section I")

    anc_res, tsh_res = verify_anchors_and_tshark(frazao_dir, sec_e, sec_g, sec_h)
    print_git_and_backup_audit()
    sa_res = print_section_a(sec_a)
    sb_res = print_section_b(sec_b)
    sc_res = print_section_c(sec_c)
    sd_res = print_section_d(sec_d)
    se_res = print_section_e(sec_e)
    sf_res = print_section_f(sec_f)
    sg_res = print_section_g(sec_g)
    sh_res, si_res = print_section_h_and_i(sec_hs, sec_h, sec_i)
    sj_res = evaluate_lint_read_only()

    canonical = {
        "anchors": anc_res,
        "tshark_identity": tsh_res,
        "section_a_pytest": sa_res,
        "section_b_clean_hours": sb_res,
        "section_c_stalls": sc_res,
        "section_d_replay": sd_res,
        "section_e_fsm": se_res,
        "section_f_g5": sf_res,
        "section_g_anomalies": sg_res,
        "section_h_byte_recovery": sh_res,
        "section_i_smoke": si_res,
        "section_j_lint": {"violations_count": sj_res["violations_count"], "pass": sj_res["pass"]},
    }
    write_json(CANONICAL_PATH, canonical)

    print("\n" + sep_line())
    print("SECTION I: CONSOLIDATED GATE SUMMARY (G1 - G6)")
    print(sep_line())
    gate_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/build_gate_summary.py")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    print(gate_proc.stdout, end="" if gate_proc.stdout.endswith("\n") else "\n")
    if gate_proc.stderr:
        print(gate_proc.stderr, file=sys.stderr, end="")

    print("\n" + sep_line())
    print("CLAIMS NOT REPRODUCED")
    print(sep_line())
    failed_claims = []
    if not (sa_res["pass"] and sj_res["pass"]):
        failed_claims.append(f"G1: pytest_pass={sa_res['pass']} lint_violations={sj_res['violations_count']}")
    if not (anc_res["all_pass"] and tsh_res["verified"]):
        failed_claims.append(f"G2: anchors={anc_res['passed']}/{anc_res['total']} tshark={tsh_res['verified']}")
    if not sh_res["pass"]:
        failed_claims.append(f"G3: byte_recovery={sh_res['total_exact_matches']}/{sh_res['total_sampled']}")
    if not sg_res["pass"]:
        failed_claims.append(f"G4: outside_everything={sg_res['outside_everything']}")
    if sf_res.get("pass") is None:
        failed_claims.append(f"G5: incomplete coverage={sf_res.get('coverage')}")
    elif not sf_res.get("pass"):
        failed_claims.append(f"G5: other={sf_res.get('other')}")
    if not se_res["pass"]:
        failed_claims.append(f"G6: accounting={se_res['accounting_ok']} replay={se_res['clean_replay_alerts']}")

    print("Failed Gate Claims:")
    if not failed_claims:
        print("  (none)")
    for msg in failed_claims:
        print(f"  - {msg}")

    print("\nFixed List of Retracted Prior Claims (Zero Numbers):")
    for rc in RETRACTED_CLAIMS:
        print(f"  - {rc}")

    return 0 if gate_proc.returncode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
