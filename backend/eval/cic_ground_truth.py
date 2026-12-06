"""
CIC Modbus 2023 ground-truth log loader, 9-class canonical interval builder,
5.0s-cooldown episode coalescer, and alert-to-window scoring.

Fixes Pitfall 2 (CIC compromised-ied TargetIP records victim 185.175.0.2,
not attacking IED 185.175.0.5) and supports naive attacker-keyed ablation
comparison alongside the corrected victim/bidirectional matcher.
"""

from __future__ import annotations

import bisect
import csv
import datetime
import json
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import pandas as pd

from backend.paths import get_cic_dir

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RECOVERED_0321_CSV = REPO_ROOT / "data" / "processed" / "cic_log_0321_recovered.csv"
CORRUPT_0321_NAME = "03-21-2023-1-original.csv"
EVAL_EXCLUSIONS_PATH = REPO_ROOT / "config" / "eval_exclusions.json"
CIC_PCAP_INDEX_PATH = REPO_ROOT / "data" / "processed" / "cic_pcap_index.csv"

CANONICAL_CIC_CLASSES: Tuple[str, ...] = (
    "baseline_replay",
    "brute_force_write",
    "delay_response",
    "false_data_injection",
    "frame_stacking",
    "length_manipulation",
    "payload_injection",
    "query_flooding",
    "reconnaissance",
)


@dataclass(frozen=True)
class AttackEpisode:
    """Coalesced ground-truth attack episode per (scenario, target_ip, canonical_class)."""

    episode_id: str
    scenario: str
    target_ip: str
    canonical_class: str
    start_ts: float
    end_ts: float
    raw_interval_count: int
    partnered_all: bool
    covered_by_pcap: bool
    date_utc: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def find_cic_dir() -> Path:
    """Resolve CIC Modbus 2023 root directory cleanly without importing scripts."""
    d = get_cic_dir()
    if d.exists() and any(d.glob("**/*.pcap")):
        return d.resolve()
    for candidate in (
        Path(r"E:\MODBUS\Modbus Dataset\Modbus Dataset"),
        Path(r"E:\MODBUS\Modbus Dataset"),
    ):
        if candidate.exists() and any(candidate.glob("**/*.pcap")):
            return candidate.resolve()
    return d.resolve()


def canonical_cic_class(attack_raw: str) -> Tuple[str, str]:
    """
    Map a raw CIC attack log string to (canonical_class, marker_kind).
    marker_kind is one of {'start', 'end', 'point'}.
    """
    s = attack_raw.strip().strip('"').strip().lower()
    is_comp = s.endswith("complete")
    if "length" in s:
        return "length_manipulation", ("end" if is_comp else "start")
    if "stack" in s:
        return "frame_stacking", ("end" if is_comp else "start")
    if "payload" in s:
        return "payload_injection", ("end" if is_comp else "start")
    if "query flood" in s:
        return "query_flooding", ("end" if is_comp else "start")
    if "delay response" in s:
        kind = "end" if ("sending response" in s or is_comp) else "start"
        return "delay_response", kind
    if "false data injection" in s:
        return "false_data_injection", "point"
    if "baseline replay" in s:
        return "baseline_replay", "point"
    if "replay" in s:
        return "baseline_replay", ("end" if is_comp else "start")
    if "recon" in s:
        return "reconnaissance", ("end" if is_comp else "start")
    if "brute force" in s:
        return "brute_force_write", ("end" if is_comp else "start")
    return "unknown", "point"


def _parse_ts_utc(ts_str: str) -> Tuple[Optional[float], Optional[str]]:
    try:
        dt = datetime.datetime.fromisoformat(ts_str)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.datetime.strptime(ts_str, fmt)
                break
            except ValueError:
                dt = None
        if dt is None:
            return None, None
    ts = dt.replace(tzinfo=datetime.timezone.utc).timestamp()
    date_str = (
        ts_str[:10]
        if len(ts_str) >= 10 and ts_str[4] == "-" and ts_str[7] == "-"
        else dt.strftime("%Y-%m-%d")
    )
    return ts, date_str


def load_excluded_filenames(path: Path = EVAL_EXCLUSIONS_PATH) -> set[str]:
    if not path.exists():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    return {item["filename"] for item in data.get("exclusions", []) if "filename" in item}


def parse_cic_csv_file(
    csv_path: Path,
    scenario: str,
) -> List[Dict[str, Any]]:
    """Parse one CIC attack/attacker CSV cleanly; raises ValueError on unknown rows or bad timestamps."""
    rows: List[Dict[str, Any]] = []
    with open(csv_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        next(reader, None)  # skip header
        for idx, row in enumerate(reader, 2):
            if len(row) < 2:
                raise ValueError(f"Short CSV row in {csv_path}:{idx}: {row!r}")
            ts_str = row[0].strip()
            if len(row) >= 4:
                tgt_ip = row[1].strip()
                atk_raw = row[2].strip()
                tx_raw = row[3].strip()
                tx_id = int(tx_raw) if tx_raw.isdigit() else None
            elif len(row) == 3:
                tgt_ip = row[1].strip()
                atk_raw = row[2].strip()
                tx_id = None
            else:
                tgt_ip = "185.175.0.4"
                atk_raw = row[1].strip()
                tx_id = None

            ts, date_str = _parse_ts_utc(ts_str)
            if ts is None or date_str is None:
                raise ValueError(f"Unparseable timestamp in {csv_path}:{idx}: {ts_str!r}")

            cls, kind = canonical_cic_class(atk_raw)
            if cls == "unknown":
                raise ValueError(f"Unknown attack class in {csv_path}:{idx}: {atk_raw!r}")

            rows.append(
                {
                    "ts": ts,
                    "date": date_str,
                    "scenario": scenario,
                    "target_ip": tgt_ip,
                    "canonical_class": cls,
                    "kind": kind,
                    "tx_id": tx_id,
                    "attack_raw": atk_raw,
                }
            )
    return rows


def load_all_cic_log_rows(cic_dir: Optional[Path] = None) -> Tuple[List[Dict[str, Any]], int]:
    """Load all 34 CIC attack/attacker log CSVs with recovered 2023-03-21 substitution."""
    root = find_cic_dir() if cic_dir is None else Path(cic_dir)
    log_files = sorted(
        list(root.glob("attack/**/attack logs/**/*.csv"))
        + list(root.glob("attack/**/attacker logs/**/*.csv"))
    )
    all_rows: List[Dict[str, Any]] = []
    for lf in log_files:
        src = RECOVERED_0321_CSV if lf.name == CORRUPT_0321_NAME else lf
        rel_parts = lf.relative_to(root).parts
        scen = rel_parts[1] if len(rel_parts) >= 2 else "unknown"
        all_rows.extend(parse_cic_csv_file(src, scen))
    return all_rows, len(log_files)


def pair_and_coalesce_episodes(
    log_rows: Iterable[Dict[str, Any]],
    pcap_windows_by_scenario: Optional[Dict[str, List[Tuple[float, float]]]] = None,
    unpartnered_timeout_s: float = 120.0,
    coalesce_gap_s: float = 5.0,
) -> Tuple[List[Dict[str, Any]], List[AttackEpisode]]:
    """
    Pair start/end markers in O(N) per (scenario, target_ip, canonical_class) using deque,
    then coalesce overlapping/adjacent intervals within `coalesce_gap_s` into AttackEpisodes.
    """
    grouped: Dict[Tuple[str, str, str], List[Tuple[float, str]]] = defaultdict(list)
    for r in log_rows:
        grouped[(r["scenario"], r["target_ip"], r["canonical_class"])].append(
            (float(r["ts"]), str(r["kind"]))
        )

    raw_intervals: List[Dict[str, Any]] = []
    for (sc, tgt, cls), evs in grouped.items():
        evs.sort(key=lambda x: x[0])
        open_starts: deque[float] = deque()
        for ts, kind in evs:
            while open_starts and (ts - open_starts[0]) > unpartnered_timeout_s:
                st = open_starts.popleft()
                nxt = open_starts[0] if open_starts else st + unpartnered_timeout_s
                raw_intervals.append(
                    {
                        "scenario": sc,
                        "target_ip": tgt,
                        "canonical_class": cls,
                        "start_ts": st,
                        "end_ts": min(st + unpartnered_timeout_s, nxt),
                        "partnered": False,
                    }
                )
            if kind == "point":
                raw_intervals.append(
                    {
                        "scenario": sc,
                        "target_ip": tgt,
                        "canonical_class": cls,
                        "start_ts": ts,
                        "end_ts": ts,
                        "partnered": True,
                    }
                )
            elif kind == "start":
                open_starts.append(ts)
            elif kind == "end":
                if open_starts:
                    st = open_starts.popleft()
                    raw_intervals.append(
                        {
                            "scenario": sc,
                            "target_ip": tgt,
                            "canonical_class": cls,
                            "start_ts": st,
                            "end_ts": max(st, ts),
                            "partnered": True,
                        }
                    )
                else:
                    raw_intervals.append(
                        {
                            "scenario": sc,
                            "target_ip": tgt,
                            "canonical_class": cls,
                            "start_ts": ts,
                            "end_ts": ts,
                            "partnered": False,
                        }
                    )
        rem = list(open_starts)
        for idx, st in enumerate(rem):
            nxt = rem[idx + 1] if idx + 1 < len(rem) else st + unpartnered_timeout_s
            raw_intervals.append(
                {
                    "scenario": sc,
                    "target_ip": tgt,
                    "canonical_class": cls,
                    "start_ts": st,
                    "end_ts": min(st + unpartnered_timeout_s, nxt),
                    "partnered": False,
                }
            )

    by_key: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for iv in raw_intervals:
        by_key[(iv["scenario"], iv["target_ip"], iv["canonical_class"])].append(iv)

    episodes: List[AttackEpisode] = []
    ep_counter = 0
    for (sc, tgt, cls) in sorted(by_key):
        ivs = sorted(by_key[(sc, tgt, cls)], key=lambda x: (x["start_ts"], x["end_ts"]))
        cur_s = ivs[0]["start_ts"]
        cur_e = ivs[0]["end_ts"]
        cur_cnt = 1
        cur_part = bool(ivs[0]["partnered"])

        def _flush(s_ts: float, e_ts: float, cnt: int, part: bool) -> None:
            nonlocal ep_counter
            ep_counter += 1
            covered = False
            if pcap_windows_by_scenario is not None:
                for pw_s, pw_e in pcap_windows_by_scenario.get(sc, ()):
                    if pw_s <= e_ts + coalesce_gap_s and pw_e >= s_ts - coalesce_gap_s:
                        covered = True
                        break
            date_utc = datetime.datetime.fromtimestamp(s_ts, datetime.timezone.utc).strftime(
                "%Y-%m-%d"
            )
            episodes.append(
                AttackEpisode(
                    episode_id=f"ep-{ep_counter:04d}",
                    scenario=sc,
                    target_ip=tgt,
                    canonical_class=cls,
                    start_ts=s_ts,
                    end_ts=e_ts,
                    raw_interval_count=cnt,
                    partnered_all=part,
                    covered_by_pcap=covered,
                    date_utc=date_utc,
                )
            )

        for iv in ivs[1:]:
            if iv["start_ts"] <= cur_e + coalesce_gap_s:
                if iv["end_ts"] > cur_e:
                    cur_e = iv["end_ts"]
                cur_cnt += 1
                cur_part = cur_part and bool(iv["partnered"])
            else:
                _flush(cur_s, cur_e, cur_cnt, cur_part)
                cur_s = iv["start_ts"]
                cur_e = iv["end_ts"]
                cur_cnt = 1
                cur_part = bool(iv["partnered"])
        _flush(cur_s, cur_e, cur_cnt, cur_part)

    return raw_intervals, episodes


def load_pcap_windows_by_scenario(
    index_csv: Path = CIC_PCAP_INDEX_PATH,
    excluded_filenames: Optional[set[str]] = None,
) -> Dict[str, List[Tuple[float, float]]]:
    """Read non-excluded CIC attack capture [first_ts_utc, last_ts_utc] windows by scenario."""
    excl = load_excluded_filenames() if excluded_filenames is None else excluded_filenames
    df = pd.read_csv(index_csv)
    atk = df[df["relative_path"].str.startswith("attack/")]
    windows: Dict[str, List[Tuple[float, float]]] = defaultdict(list)
    for _, row in atk.iterrows():
        rel = str(row["relative_path"])
        if Path(rel).name in excl:
            continue
        t0 = pd.Timestamp(row["first_ts_utc"]).tz_localize("UTC").timestamp() if pd.Timestamp(row["first_ts_utc"]).tzinfo is None else pd.Timestamp(row["first_ts_utc"]).timestamp()
        t1 = pd.Timestamp(row["last_ts_utc"]).tz_localize("UTC").timestamp() if pd.Timestamp(row["last_ts_utc"]).tzinfo is None else pd.Timestamp(row["last_ts_utc"]).timestamp()
        windows[str(row["scenario"])].append((float(t0), float(t1)))
    return dict(windows)


def match_alerts_to_episodes(
    alerts: Sequence[Dict[str, Any]],
    episodes: Sequence[AttackEpisode],
    tau_s: float = 5.0,
    key_mode: str = "victim_or_bidir",
) -> Dict[str, Any]:
    """
    Score alerts against CIC AttackEpisodes using binary search over alert timestamps.

    key_mode:
      - 'victim_or_bidir': matches when sc == 'external' or target_ip in (src_ip, dst_ip).
      - 'attacker_only':   naive legacy check requiring src_ip == target_ip (reproduces Pitfall 2).
    Also reports per-class recall, median/mean Time-to-Detect (TTD), and out-of-window alert accounting.
    """
    if key_mode not in ("victim_or_bidir", "attacker_only"):
        raise ValueError(f"Unsupported key_mode: {key_mode}")

    # Index alerts by scenario sorted by timestamp
    al_by_scen: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    ts_by_scen: Dict[str, List[float]] = {}
    for al in alerts:
        al_by_scen[al["scenario"]].append(al)
    for sc, lst in al_by_scen.items():
        lst.sort(key=lambda a: float(a["ts"]))
        ts_by_scen[sc] = [float(a["ts"]) for a in lst]

    covered_eps = [ep for ep in episodes if ep.covered_by_pcap]
    matched_alert_indices: set[Tuple[str, int]] = set()
    log_dates_by_scen: Dict[str, set[str]] = defaultdict(set)
    for ep in episodes:
        log_dates_by_scen[ep.scenario].add(ep.date_utc)

    per_class: Dict[str, Dict[str, Any]] = {}
    per_scen_class: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def _init_bucket() -> Dict[str, Any]:
        return {
            "episodes_total": 0,
            "episodes_covered": 0,
            "raw_intervals_covered": 0,
            "tp_episodes": 0,
            "fn_episodes": 0,
            "ttd_list": [],
            "triggered_types": Counter(),
        }

    for ep in episodes:
        b = per_class.setdefault(ep.canonical_class, _init_bucket())
        sb = per_scen_class.setdefault((ep.scenario, ep.canonical_class), _init_bucket())
        b["episodes_total"] += 1
        sb["episodes_total"] += 1
        if not ep.covered_by_pcap:
            continue

        b["episodes_covered"] += 1
        sb["episodes_covered"] += 1
        b["raw_intervals_covered"] += ep.raw_interval_count
        sb["raw_intervals_covered"] += ep.raw_interval_count

        sc_alerts = al_by_scen.get(ep.scenario, ())
        sc_ts = ts_by_scen.get(ep.scenario, ())
        lo = bisect.bisect_left(sc_ts, ep.start_ts - tau_s)
        hi = bisect.bisect_right(sc_ts, ep.end_ts + tau_s)

        first_hit_ts: Optional[float] = None
        for idx in range(lo, hi):
            al = sc_alerts[idx]
            if key_mode == "attacker_only":
                ip_ok = al["src_ip"] == ep.target_ip
            else:
                ip_ok = ep.scenario == "external" or ep.target_ip in (al["src_ip"], al["dst_ip"])
            if not ip_ok:
                continue
            matched_alert_indices.add((ep.scenario, idx))
            rule_lbl = al["rule_or_type"]
            b["triggered_types"][rule_lbl] += 1
            sb["triggered_types"][rule_lbl] += 1
            if first_hit_ts is None:
                first_hit_ts = float(al["ts"])

        if first_hit_ts is not None:
            ttd = max(0.0, first_hit_ts - ep.start_ts)
            b["tp_episodes"] += 1
            sb["tp_episodes"] += 1
            b["ttd_list"].append(ttd)
            sb["ttd_list"].append(ttd)
        else:
            b["fn_episodes"] += 1
            sb["fn_episodes"] += 1

    # Summarize per-class & scenario-class metrics
    def _finalize(d: Dict[str, Any]) -> Dict[str, Any]:
        cov = d["episodes_covered"]
        tp = d["tp_episodes"]
        ttds = sorted(d["ttd_list"])
        med_ttd = (
            None
            if not ttds
            else (ttds[len(ttds) // 2] if len(ttds) % 2 == 1 else 0.5 * (ttds[len(ttds) // 2 - 1] + ttds[len(ttds) // 2]))
        )
        return {
            "episodes_total": d["episodes_total"],
            "episodes_covered": cov,
            "raw_intervals_covered": d["raw_intervals_covered"],
            "tp_episodes": tp,
            "fn_episodes": d["fn_episodes"],
            "episode_recall": round(tp / cov, 6) if cov > 0 else None,
            "median_ttd_s": round(med_ttd, 4) if med_ttd is not None else None,
            "mean_ttd_s": round(sum(ttds) / len(ttds), 4) if ttds else None,
            "top_triggers": dict(d["triggered_types"].most_common(6)),
        }

    out_class = {k: _finalize(per_class[k]) for k in sorted(per_class)}
    out_scen_class = {f"{sc}::{cls}": _finalize(v) for (sc, cls), v in sorted(per_scen_class.items())}

    tot_cov = len(covered_eps)
    tot_tp = sum(d["tp_episodes"] for d in per_class.values())

    # Account for matched vs unlabelled-date vs out-of-window alerts
    unmatched_logged_date = 0
    unmatched_no_log_date = 0
    matched_count = 0
    for sc, lst in al_by_scen.items():
        known_dates = log_dates_by_scen.get(sc, set())
        for idx, al in enumerate(lst):
            if (sc, idx) in matched_alert_indices:
                matched_count += 1
            else:
                d_str = datetime.datetime.fromtimestamp(
                    float(al["ts"]), datetime.timezone.utc
                ).strftime("%Y-%m-%d")
                if d_str in known_dates:
                    unmatched_logged_date += 1
                else:
                    unmatched_no_log_date += 1

    return {
        "key_mode": key_mode,
        "tau_s": tau_s,
        "total_alerts": len(alerts),
        "matched_in_window_alerts": matched_count,
        "outside_window_logged_date_alerts": unmatched_logged_date,
        "unlabelled_date_alerts": unmatched_no_log_date,
        "total_episodes": len(episodes),
        "covered_episodes": tot_cov,
        "tp_episodes": tot_tp,
        "overall_episode_recall": round(tot_tp / tot_cov, 6) if tot_cov > 0 else 0.0,
        "by_class": out_class,
        "by_scenario_class": out_scen_class,
    }
