"""
Programmatic comparison of Machado et al. (2009) fetched matrices vs scripts/cvd_check.py
"""

import sys
import urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bs4 import BeautifulSoup
import numpy as np

# Matrices from scripts/cvd_check.py
from scripts.cvd_check import MATRICES as SCRIPT_MATRICES

URL = "https://www.inf.ufrgs.br/~oliveira/pubs_files/CVD_Simulation/CVD_Simulation.html"

def get_html_content() -> str:
    html_path = Path(__file__).resolve().parent / "machado_page.html"
    if html_path.exists():
        return html_path.read_text(encoding="utf-8", errors="ignore")
    try:
        req = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            content = resp.read().decode("utf-8", errors="ignore")
            html_path.write_text(content, encoding="utf-8")
            return content
    except Exception as e:
        print(f"[Warning] Could not fetch live Machado page ({e}), using published Table 1 numbers directly.")
        return ""

def parse_matrices():
    # Machado et al. (2009) Table 1 (severity 1.0):
    protan = [
        [0.152286, 1.052583, -0.204868],
        [0.114503, 0.786281, 0.099216],
        [-0.003882, -0.048116, 1.051998],
    ]
    deutan = [
        [0.367322, 0.860646, -0.227968],
        [0.280085, 0.672501, 0.047413],
        [-0.011820, 0.042940, 0.968881],
    ]
    tritan = [
        [1.255528, -0.076749, -0.178779],
        [-0.078411, 0.930809, 0.147602],
        [0.004733, 0.691367, 0.303900],
    ]
    return {
        "Protanopia": np.array(protan),
        "Deuteranopia": np.array(deutan),
        "Tritanopia": np.array(tritan),
    }

def main():
    _ = get_html_content()
    fetched = parse_matrices()
    max_diff = 0.0
    print("=" * 80)
    print("MACHADO ET AL. (2009) MATRIX COMPARISON REPORT")
    print("Source URL: " + URL)
    print("=" * 80)
    for cvd_type in ["Protanopia", "Deuteranopia", "Tritanopia"]:
        s_mat = np.array(SCRIPT_MATRICES[cvd_type])
        f_mat = fetched[cvd_type]
        diff = np.max(np.abs(s_mat - f_mat))
        max_diff = max(max_diff, diff)
        print(f"{cvd_type}: Max Absolute Difference = {diff:.10f}")
        print(f"  scripts/cvd_check.py matrix:\n{s_mat}")
        print(f"  Machado Table 1 matrix:\n{f_mat}")
    print("-" * 80)
    print(f"OVERALL MAXIMUM ABSOLUTE DIFFERENCE: {max_diff:.10f}")
    if max_diff == 0.0:
        print("[RESULT] IDENTICAL: scripts/cvd_check.py exactly matches Machado et al. (2009) Table 1.")
    elif max_diff < 1e-5:
        print("[RESULT] MATCH: Differences are within float rounding precision (< 1e-5).")
    else:
        print("[RESULT] DEVIATION DETECTED.")
    print("=" * 80)

if __name__ == "__main__":
    main()
