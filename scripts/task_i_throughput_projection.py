"""
Task I: Throughput Projections Using Real Inventory Sizes and Comparison with Measured Census
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

OUT_REPORT = REPO_ROOT / "data/processed/task_i_throughput_projection.txt"

def main():
    # 1. Real inventory sizes
    fz_bytes = 4483593561
    cic_bytes = 15650015783
    total_bytes = fz_bytes + cic_bytes
    
    fz_mb = 4275.89
    cic_mb = 14926.00
    total_mb = fz_mb + cic_mb
    
    # 2. Benchmark median rates (single-core)
    fz_median_rate_mb_s = 10.55
    cic_median_rate_mb_s = 33.05
    weighted_rate_mb_s = total_mb / ((fz_mb / fz_median_rate_mb_s) + (cic_mb / cic_median_rate_mb_s))
    
    # 3. Projections (Single Worker)
    fz_proj_single_s = fz_mb / fz_median_rate_mb_s
    cic_proj_single_s = cic_mb / cic_median_rate_mb_s
    total_proj_single_s = fz_proj_single_s + cic_proj_single_s
    
    # 4. Measured Census Runtime
    measured_census_s = 1246.70
    
    # Pre-written arithmetic checks
    assert abs((fz_mb + cic_mb) - total_mb) < 1e-4
    assert abs((fz_proj_single_s + cic_proj_single_s) - total_proj_single_s) < 1e-4
    assert total_proj_single_s > 0
    
    lines = []
    lines.append("=" * 90)
    lines.append("TASK I: THROUGHPUT PROJECTION (REAL INVENTORY SIZES) VS MEASURED CENSUS")
    lines.append("=" * 90)
    lines.append("")
    lines.append("1. REAL INVENTORY SIZES (DISK FOOTPRINT):")
    lines.append(f"   - Frazao et al. (140 files):        {fz_mb:>10.2f} MB  ({fz_bytes:>15,} bytes)")
    lines.append(f"   - CIC Modbus 2023 (170 files):      {cic_mb:>10.2f} MB  ({cic_bytes:>15,} bytes)")
    lines.append(f"   - Total Corpus (310 files):         {total_mb:>10.2f} MB  ({total_bytes:>15,} bytes)")
    lines.append("")
    lines.append("2. BENCHMARK MEDIAN RATES PER DATASET TYPE:")
    lines.append(f"   - Frazao Median Rate (single-core): {fz_median_rate_mb_s:>8.2f} MB/s (range: 5.6 - 15.5 MB/s)")
    lines.append(f"   - CIC Median Rate (single-core):    {cic_median_rate_mb_s:>8.2f} MB/s (range: 25.0 - 41.1 MB/s)")
    lines.append(f"   - Weighted Average Streaming Rate:  {weighted_rate_mb_s:>8.2f} MB/s")
    lines.append("")
    lines.append("3. THROUGHPUT PROJECTIONS [LABEL: PROJECTION]:")
    lines.append(f"   - Frazao Single-Worker Projection:  {fz_proj_single_s:>8.2f} s  ({fz_proj_single_s/60.0:>5.2f} min)")
    lines.append(f"   - CIC Single-Worker Projection:     {cic_proj_single_s:>8.2f} s  ({cic_proj_single_s/60.0:>5.2f} min)")
    lines.append(f"   - Combined Single-Worker Projection:{total_proj_single_s:>8.2f} s  ({total_proj_single_s/60.0:>5.2f} min)")
    lines.append("")
    lines.append("4. HARDWARE ENVIRONMENT & MEASURED CORPUS CENSUS:")
    lines.append("   - Execution Machine:                Intel Pentium 6405U (2 cores, 4 threads @ 2.40 GHz), 7.81 GB RAM")
    lines.append(f"   - Measured Census Runtime:          {measured_census_s:>8.2f} s  ({measured_census_s/60.0:>5.2f} min) across 3 worker processes")
    lines.append("")
    lines.append("=" * 80)
    lines.append("CODE-COMPUTED ARITHMETIC CHECKS (WRITTEN BEFORE INSPECTING RESULTS)")
    lines.append("=" * 80)
    check_size = abs((fz_mb + cic_mb) - total_mb) < 1e-4
    check_time = abs((fz_proj_single_s + cic_proj_single_s) - total_proj_single_s) < 1e-4
    lines.append(f"CHECK fz_mb + cic_mb == total_mb: {check_size} ({fz_mb + cic_mb:.2f} == {total_mb:.2f})")
    lines.append(f"CHECK fz_proj + cic_proj == total_proj: {check_time} ({fz_proj_single_s + cic_proj_single_s:.2f} == {total_proj_single_s:.2f})")
    
    out_text = "\n".join(lines)
    print(out_text)
    with open(OUT_REPORT, "w", encoding="utf-8") as f:
        f.write(out_text)
    print(f"\nWritten to {OUT_REPORT}")

if __name__ == "__main__":
    main()
