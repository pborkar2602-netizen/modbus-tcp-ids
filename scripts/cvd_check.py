"""
CVD (Color Vision Deficiency) and Contrast Verification Script for Chart Palette.
Simulates Protanopia, Deuteranopia, and Tritanopia to verify distinctness.

Published Sources Cited:
1. Wong, B. (2011). "Points of view: Color blindness." Nature Methods, 8(6), 441.
   https://doi.org/10.1038/nmeth.1618
2. Okabe, M., & Ito, K. (2008). "Color Universal Design (CUD) - How to make figures
   and presentations that are friendly to Colorblind people."
   https://jfly.uni-koeln.de/color/
3. Viénot, F., Brettel, H., & Mollon, J. D. (1999). "Digital video colourmaps for
   checking the legibility of displays by dichromats." Color Research & Application, 24(4), 243-252.
   https://doi.org/10.1002/(SICI)1520-6378(199908)24:4<243::AID-COL5>3.0.CO;2-3
4. Machado, G. M., Oliveira, M. M., & Fernandes, L. A. (2009). "A Physiologically-based
   Model for Simulation of Color Vision Deficiency." IEEE Transactions on Visualization
   and Computer Graphics, 15(6), 1291-1298.
   https://www.inf.ufrgs.br/~oliveira/pubs_files/CVD_Simulation/CVD_Simulation.html
5. CIE (1976). "CIE 15.2: Colorimetry." Commission Internationale de l'Éclairage.
   Color difference formula: CIE76 Delta E_ab* = sqrt((dL*)^2 + (da*)^2 + (db*)^2)
   https://cie.co.at/publications/colorimetry-4th-edition
"""

import math
import sys
from pathlib import Path
from itertools import combinations

# Ensure project root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts.contrast import contrast_ratio, parse_hex

# ------------------------------------------------------------------------------
# Okabe-Ito / Wong (2011) 6-Color Categorical Palette
# ------------------------------------------------------------------------------
WONG_2011_PALETTE = [
    ("Orange", "#E69F00"),         # RGB(230, 159, 0)
    ("Sky Blue", "#56B4E9"),       # RGB(86, 180, 233)
    ("Bluish Green", "#009E73"),   # RGB(0, 158, 115)
    ("Yellow", "#F0E442"),         # RGB(240, 228, 66)
    ("Blue", "#0072B2"),           # RGB(0, 114, 178)
    ("Vermilion", "#D55E00"),      # RGB(213, 94, 0)
]

# Alternative 6-color palette replacing Yellow with Reddish Purple for improved contrast
WONG_ALT_PALETTE = [
    ("Orange", "#E69F00"),
    ("Sky Blue", "#56B4E9"),
    ("Bluish Green", "#009E73"),
    ("Blue", "#0072B2"),
    ("Vermilion", "#D55E00"),
    ("Reddish Purple", "#CC79A7"), # RGB(204, 121, 167)
]

# ------------------------------------------------------------------------------
# CVD Simulation Transformation Matrices (Machado et al. 2009 at severity 1.0)
# Applied to linearized sRGB vectors [R, G, B]^T
# ------------------------------------------------------------------------------
MATRICES = {
    "Protanopia": [
        [0.152286, 1.052583, -0.204868],
        [0.114503, 0.786281, 0.099216],
        [-0.003882, -0.048116, 1.051998],
    ],
    "Deuteranopia": [
        [0.367322, 0.860646, -0.227968],
        [0.280085, 0.672501, 0.047413],
        [-0.011820, 0.042940, 0.968881],
    ],
    "Tritanopia": [
        [1.255528, -0.076749, -0.178779],
        [-0.078411, 0.930809, 0.147602],
        [0.004733, 0.691367, 0.303900],
    ],
}

def srgb_to_linear(c: float) -> float:
    if c <= 0.04045:
        return c / 12.92
    return ((c + 0.055) / 1.055) ** 2.4

def linear_to_srgb(c: float) -> float:
    c = max(0.0, min(1.0, c))
    if c <= 0.0031308:
        return 12.92 * c
    return 1.055 * (c ** (1.0 / 2.4)) - 0.055

def rgb_to_xyz(r: float, g: float, b: float):
    # sRGB to CIEXYZ D65
    X = 0.4124564 * r + 0.3575761 * g + 0.1804375 * b
    Y = 0.2126729 * r + 0.7151522 * g + 0.0721750 * b
    Z = 0.0193339 * r + 0.1191920 * g + 0.9503041 * b
    return X, Y, Z

def xyz_to_lab(X: float, Y: float, Z: float):
    # D65 standard reference white
    Xn, Yn, Zn = 0.95047, 1.00000, 1.08883
    x = X / Xn
    y = Y / Yn
    z = Z / Zn

    def f(t: float) -> float:
        if t > 0.008856:
            return t ** (1.0 / 3.0)
        return (7.787 * t) + (16.0 / 116.0)

    fx, fy, fz = f(x), f(y), f(z)
    L = (116.0 * fy) - 16.0
    a = 500.0 * (fx - fy)
    b_val = 200.0 * (fy - fz)
    return L, a, b_val

def hex_to_lab(hex_str: str):
    r, g, b = parse_hex(hex_str)
    r_lin = srgb_to_linear(r)
    g_lin = srgb_to_linear(g)
    b_lin = srgb_to_linear(b)
    X, Y, Z = rgb_to_xyz(r_lin, g_lin, b_lin)
    return xyz_to_lab(X, Y, Z)

def simulate_cvd(hex_str: str, cvd_type: str) -> tuple[float, float, float]:
    r, g, b = parse_hex(hex_str)
    r_lin = srgb_to_linear(r)
    g_lin = srgb_to_linear(g)
    b_lin = srgb_to_linear(b)

    M = MATRICES[cvd_type]
    r_sim = M[0][0] * r_lin + M[0][1] * g_lin + M[0][2] * b_lin
    g_sim = M[1][0] * r_lin + M[1][1] * g_lin + M[1][2] * b_lin
    b_sim = M[2][0] * r_lin + M[2][1] * g_lin + M[2][2] * b_lin

    # Clamp in linear sRGB space
    r_sim = max(0.0, min(1.0, r_sim))
    g_sim = max(0.0, min(1.0, g_sim))
    b_sim = max(0.0, min(1.0, b_sim))

    X, Y, Z = rgb_to_xyz(r_sim, g_sim, b_sim)
    return xyz_to_lab(X, Y, Z)

def delta_e(lab1, lab2) -> float:
    # CIE76 Delta E Euclidean distance
    dL = lab1[0] - lab2[0]
    da = lab1[1] - lab2[1]
    db = lab1[2] - lab2[2]
    return math.sqrt(dL * dL + da * da + db * db)

def evaluate_palette(palette, name_label="Wong (2011) Canonical"):
    print(f"\n================================================================================")
    print(f"PALETTE EVALUATION: {name_label}")
    print(f"Colors: {', '.join(f'{c[0]} ({c[1]})' for c in palette)}")
    print(f"================================================================================")

    # 1. Background Contrast >= 3.0:1 Check
    print("\n--- 1. CONTRAST AGAINST TARGET SURFACES (Threshold: >= 3.0:1) ---")
    dark_bg = "#0B0E14"
    dark_surf = "#151A23"
    all_contrast_pass = True

    for cname, hex_val in palette:
        cr_bg = contrast_ratio(hex_val, dark_bg)
        cr_surf = contrast_ratio(hex_val, dark_surf)
        pass_bg = "PASS" if cr_bg >= 3.0 else "FAIL"
        pass_surf = "PASS" if cr_surf >= 3.0 else "FAIL"
        if pass_bg == "FAIL" or pass_surf == "FAIL":
            all_contrast_pass = False
        print(f"  [{pass_surf}] {cname:<15} ({hex_val}) on Surface {dark_surf}: {cr_surf:5.2f}:1 | on Base {dark_bg}: {cr_bg:5.2f}:1")

    # 2. Pairwise Delta E Distinguishability Check
    # Threshold definition:
    # JND (Just Noticeable Difference) in CIELAB is delta E ~ 2.3.
    # For clear categorical data series discrimination in dashboard charts, delta E >= 10.0 is the target.
    TARGET_DELTA_E = 10.0
    print(f"\n--- 2. PAIRWISE CVD DELTA E ANALYSIS (Threshold: >= {TARGET_DELTA_E:.1f}) ---")
    conditions = ["Normal", "Protanopia", "Deuteranopia", "Tritanopia"]
    all_cvd_pass = True

    for cond in conditions:
        min_dE = float("inf")
        min_pair = None

        for (c1_name, c1_hex), (c2_name, c2_hex) in combinations(palette, 2):
            if cond == "Normal":
                lab1 = hex_to_lab(c1_hex)
                lab2 = hex_to_lab(c2_hex)
            else:
                lab1 = simulate_cvd(c1_hex, cond)
                lab2 = simulate_cvd(c2_hex, cond)

            dE = delta_e(lab1, lab2)
            if dE < min_dE:
                min_dE = dE
                min_pair = (c1_name, c2_name)

        status = "PASS" if min_dE >= TARGET_DELTA_E else "FAIL"
        if status == "FAIL":
            all_cvd_pass = False
        print(f"  [{status}] {cond:<13}: Min Delta E = {min_dE:5.2f} (Closest: {min_pair[0]} vs {min_pair[1]})")

    return all_contrast_pass, all_cvd_pass

def main():
    print("=" * 80)
    print("COLOR VISION DEFICIENCY (CVD) AND CONTRAST VALIDATION REPORT")
    print("Source: Bang Wong (2011) Nature Methods / Okabe & Ito (2008)")
    print("Simulation: Machado et al. (2009) IEEE TVCG CVD Transformation Matrices")
    print("=" * 80)

    pass_ct_1, pass_cvd_1 = evaluate_palette(WONG_2011_PALETTE, "Wong (2011) 6-Color Canonical (with Yellow)")
    pass_ct_2, pass_cvd_2 = evaluate_palette(WONG_ALT_PALETTE, "Wong (2011) High-Contrast (Reddish Purple in place of Yellow)")

    print("\n" + "=" * 80)
    print("OVERALL SUMMARY:")
    print(f"  Wong (2011) Canonical: Contrast >= 3:1 = {pass_ct_1}, Min CVD Delta E >= 10.0 = {pass_cvd_1}")
    print(f"  Wong (2011) Alt (Purple): Contrast >= 3:1 = {pass_ct_2}, Min CVD Delta E >= 10.0 = {pass_cvd_2}")
    print("=" * 80)

    if (pass_ct_1 and pass_cvd_1) or (pass_ct_2 and pass_cvd_2):
        sys.exit(0)
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()
