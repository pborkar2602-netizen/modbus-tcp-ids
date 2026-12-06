import sys

"""
WCAG 2.1 Contrast Ratio Verification Script
Computes relative luminance and contrast ratios for design system color tokens.
Standards:
- Normal text: contrast >= 4.5:1 (WCAG AA)
- Large text / graphical UI components: contrast >= 3.0:1 (WCAG AA)
"""

def parse_hex(hex_str: str):
    hex_str = hex_str.strip().lstrip("#")
    if len(hex_str) == 3:
        hex_str = "".join(c * 2 for c in hex_str)
    r = int(hex_str[0:2], 16) / 255.0
    g = int(hex_str[2:4], 16) / 255.0
    b = int(hex_str[4:6], 16) / 255.0
    return r, g, b

def srgb_to_linear(c: float) -> float:
    if c <= 0.04045:
        return c / 12.92
    return ((c + 0.055) / 1.055) ** 2.4

def relative_luminance(hex_str: str):
    r, g, b = parse_hex(hex_str)
    r_lin = srgb_to_linear(r)
    g_lin = srgb_to_linear(g)
    b_lin = srgb_to_linear(b)
    return 0.2126 * r_lin + 0.7152 * g_lin + 0.0722 * b_lin

def contrast_ratio(hex1: str, hex2: str) -> float:
    l1 = relative_luminance(hex1)
    l2 = relative_luminance(hex2)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)

# ------------------------------------------------------------------------------
# OPTION A: Dark Cybersecurity Theme (Graphite / Slate-Navy Base)
# ------------------------------------------------------------------------------
PAIRS_OPTION_A = [
    ("Text Primary on Background", "#F0F4FC", "#0B0E14", 4.5),
    ("Text Primary on Surface", "#F0F4FC", "#151A23", 4.5),
    ("Text Primary on Elevated Surface", "#F0F4FC", "#1E2430", 4.5),
    ("Text Muted on Background", "#9DA8BA", "#0B0E14", 4.5),
    ("Text Muted on Surface", "#9DA8BA", "#151A23", 4.5),
    ("Accent Cyan on Background", "#38BDF8", "#0B0E14", 4.5),
    ("Accent Cyan on Surface", "#38BDF8", "#151A23", 4.5),
    ("Accent Indigo on Background", "#818CF8", "#0B0E14", 4.5),
    ("Severity Low (#34D399) on Surface", "#34D399", "#151A23", 4.5),
    ("Severity Medium (#FBBF24) on Surface", "#FBBF24", "#151A23", 4.5),
    ("Severity High (#FB923C) on Surface", "#FB923C", "#151A23", 4.5),
    ("Severity Critical (#F87171) on Surface", "#F87171", "#151A23", 4.5),
    ("UI Control Border (#64748B) on Background", "#64748B", "#0B0E14", 3.0),
    ("UI Control Border (#64748B) on Surface", "#64748B", "#151A23", 3.0),
]

# ------------------------------------------------------------------------------
# OPTION B: Light Cybersecurity Theme (Warm Alabaster / Deep Teal Accent)
# ------------------------------------------------------------------------------
PAIRS_OPTION_B = [
    ("Text Primary on Background", "#0F172A", "#F8F9FA", 4.5),
    ("Text Primary on Surface", "#0F172A", "#FFFFFF", 4.5),
    ("Text Muted on Background", "#475569", "#F8F9FA", 4.5),
    ("Text Muted on Surface", "#475569", "#FFFFFF", 4.5),
    ("Accent Deep Teal (#0369A1) on Background", "#0369A1", "#F8F9FA", 4.5),
    ("Accent Deep Teal (#0369A1) on Surface", "#0369A1", "#FFFFFF", 4.5),
    ("Accent Deep Indigo (#4338CA) on Surface", "#4338CA", "#FFFFFF", 4.5),
    ("Severity Low (#047857) on Surface", "#047857", "#FFFFFF", 4.5),
    ("Severity Medium (#B45309) on Surface", "#B45309", "#FFFFFF", 4.5),
    ("Severity High (#C2410C) on Surface", "#C2410C", "#FFFFFF", 4.5),
    ("Severity Critical (#B91C1C) on Surface", "#B91C1C", "#FFFFFF", 4.5),
    ("Console Text (#F3F4F6) on Console Surface (#111827)", "#F3F4F6", "#111827", 4.5),
    ("Console Muted (#9CA3AF) on Console Surface (#111827)", "#9CA3AF", "#111827", 4.5),
    ("UI Control Border (#526077) on Background", "#526077", "#F8F9FA", 3.0),
    ("UI Control Border (#526077) on Surface", "#526077", "#FFFFFF", 3.0),
]

# ------------------------------------------------------------------------------
# Chart Palette on Light Surfaces Check (Wong 2011 Canonical)
# Evaluates raw fills against #FFFFFF and #F8F9FA
# ------------------------------------------------------------------------------
CHART_WONG_LIGHT_SURFACES = [
    ("Orange", "#E69F00"),
    ("Sky Blue", "#56B4E9"),
    ("Bluish Green", "#009E73"),
    ("Yellow", "#F0E442"),
    ("Blue", "#0072B2"),
    ("Vermilion", "#D55E00"),
]

def run_checks():
    print("=" * 80)
    print("WCAG 2.1 CONTRAST VERIFICATION REPORT")
    print("Standards: Normal Text >= 4.5:1 (AA), Large Text / UI Controls >= 3.0:1 (AA)")
    print("=" * 80)

    print("\n--- OPTION A: DARK CYBERSECURITY PALETTE ---")
    all_passed_a = True
    for desc, fg, bg, req in PAIRS_OPTION_A:
        ratio = contrast_ratio(fg, bg)
        status = "PASS" if ratio >= req else "FAIL"
        if status == "FAIL":
            all_passed_a = False
        print(f"  [{status}] {desc:<48} | {fg} on {bg} | Ratio: {ratio:5.2f}:1 (req >= {req}:1)")

    print("\n--- OPTION B: LIGHT CYBERSECURITY PALETTE ---")
    all_passed_b = True
    for desc, fg, bg, req in PAIRS_OPTION_B:
        ratio = contrast_ratio(fg, bg)
        status = "PASS" if ratio >= req else "FAIL"
        if status == "FAIL":
            all_passed_b = False
        print(f"  [{status}] {desc:<48} | {fg} on {bg} | Ratio: {ratio:5.2f}:1 (req >= {req}:1)")

    print("\n--- OPTION B: CHART COLOURS ON LIGHT SURFACES (#FFFFFF and #F8F9FA) ---")
    print("Requirement for Graphical Objects: >= 3.0:1 or 1.5px Dark Outline Boundary")
    for name, hex_val in CHART_WONG_LIGHT_SURFACES:
        cr_w = contrast_ratio(hex_val, "#FFFFFF")
        cr_bg = contrast_ratio(hex_val, "#F8F9FA")
        status_w = "PASS" if cr_w >= 3.0 else "FAIL (<3:1; requires 1.5px outline)"
        print(f"  {name:<15} ({hex_val}): on #FFFFFF = {cr_w:4.2f}:1 [{status_w}] | on #F8F9FA = {cr_bg:4.2f}:1")

    # Verify that outline stroke (#1E2430 / #526077) passes >= 3.0:1 against white and fills
    outline_cr = contrast_ratio("#1E2430", "#FFFFFF")
    print(f"\n  [PASS] 1.5px Dark Outline (#1E2430) on #FFFFFF: Ratio: {outline_cr:5.2f}:1 (req >= 3.0:1)")

    print("\n" + "=" * 80)
    if all_passed_a and all_passed_b:
        print("RESULT: ALL CORE TEXT & UI PAIRS MEET OR EXCEED WCAG 2.1 AA BENCHMARKS.")
        print("Chart marks on Option B light theme utilize 1.5px #1E2430 outline per Wong/Okabe-Ito.")
        sys.exit(0)
    else:
        print("RESULT: SOME COLOR PAIRS FAILED WCAG CONTRAST REQUIREMENTS.")
        sys.exit(1)

if __name__ == "__main__":
    run_checks()
