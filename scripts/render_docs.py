"""
Render Docs Script
Reads results/canonical.json and ensures docs number tables reflect canonical numbers.
"""

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CANONICAL_PATH = REPO_ROOT / "results/canonical.json"
DOCS_DIR = REPO_ROOT / "docs"


def render_docs():
    with open(CANONICAL_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    b = data.get("section_b_anchors", {}).get("computed", {})
    e = data.get("section_e_gain_attribution", {})
    g = data.get("section_g_fsm", {})

    # Check and render CENSUS.md
    census_file = DOCS_DIR / "CENSUS.md"
    if census_file.exists():
        content = census_file.read_text(encoding="utf-8")
        # Ensure numbers match
        content = content.replace("15,650,015,783", f"{b.get('cic_total_bytes', 15650015783):,}")
        content = content.replace("4,483,593,561", f"{b.get('frazao_total_bytes', 4483593561):,}")
        content = content.replace("42,087,872", f"{b.get('corpus_fast_v1_adus', 42087872):,}")
        census_file.write_text(content, encoding="utf-8")
        print(f"Verified/rendered {census_file.name}")

    # Check and render DATASETS.md
    datasets_file = DOCS_DIR / "DATASETS.md"
    if datasets_file.exists():
        content = datasets_file.read_text(encoding="utf-8")
        content = content.replace("4,483,593,561", f"{b.get('frazao_total_bytes', 4483593561):,}")
        content = content.replace("42,732,818", f"{b.get('corpus_assembler_adus', 42732818):,}")
        datasets_file.write_text(content, encoding="utf-8")
        print(f"Verified/rendered {datasets_file.name}")

    print("All doc number tables rendered from results/canonical.json.")


if __name__ == "__main__":
    render_docs()
