"""
Citation Integrity Checker for Modbus IDS Landing Page and Documentation.
Verifies that all primary document quotes and citations match exact text
in 'E:/MODBUS/Base Doc/Prajwal_STC_Seminar_Report_Modbus.docx'.
"""

import sys
from pathlib import Path
import docx

DOCX_PATH = Path(r"E:\MODBUS\Base Doc\Prajwal_STC_Seminar_Report_Modbus.docx")

# Authoritative citations cited in frontend/src/pages/LandingPage.tsx
CITATIONS = [
    {
        "claim": "Traditional Modbus lacks authentication, authorization, and encryption",
        "section": "Section 1.1",
        "quote": "no authentication, no authorization and no encryption",
        "file": "frontend/src/pages/LandingPage.tsx",
        "target": "Problem Card 1 & Hero"
    },
    {
        "claim": "Unauthorized Modbus commands can change PLC registers or control processes",
        "section": "Section 1.2 (Unprotected protocol)",
        "quote": "unauthorized Modbus commands can change PLC registers or control industrial processes",
        "file": "frontend/src/pages/LandingPage.tsx",
        "target": "Problem Card 2"
    },
    {
        "claim": "Fixed-rule approaches miss unseen behavior they were not written for",
        "section": "Section 1.2 (Unknown attacks)",
        "quote": "fixed-rule approaches miss behaviour they were not written for",
        "file": "frontend/src/pages/LandingPage.tsx",
        "target": "Problem Card 3"
    },
    {
        "claim": "Multi-layer hybrid detection analyzes every frame across three engines",
        "section": "Section 3.2.3",
        "quote": "Three engines analyse every frame or flow",
        "file": "frontend/src/pages/LandingPage.tsx",
        "target": "Pipeline Step 4 & Hybrid Architecture"
    },
    {
        "claim": "Prototype is limited to a controlled environment",
        "section": "Section 1.4",
        "quote": "The scope of the work is limited to a prototype in a controlled environment",
        "file": "frontend/src/pages/LandingPage.tsx",
        "target": "Scope Section Intro"
    },
    {
        "claim": "Modbus TCP and simulated Modbus RTU within scope",
        "section": "Section 1.4, Table 1.2",
        "quote": "Modbus TCP and simulated Modbus RTU analysis",
        "file": "frontend/src/pages/LandingPage.tsx",
        "target": "Scope In-Scope List"
    },
    {
        "claim": "Production deployment on live networks is out of scope",
        "section": "Section 1.4, Table 1.2",
        "quote": "Production deployment on live industrial networks",
        "file": "frontend/src/pages/LandingPage.tsx",
        "target": "Scope Out-of-Scope List"
    },
]


def load_docx_corpus(docx_path: Path) -> str:
    if not docx_path.exists():
        raise FileNotFoundError(f"Primary document not found at: {docx_path}")
    doc = docx.Document(str(docx_path))
    chunks = [p.text for p in doc.paragraphs if p.text.strip()]
    for table in doc.tables:
        for row in table.rows:
            chunks.append(" ".join(c.text.strip().replace("\n", " ") for c in row.cells))
    return "\n".join(chunks)


def main():
    print(f"[Citations Check] Loading primary document: {DOCX_PATH}")
    corpus = load_docx_corpus(DOCX_PATH)
    print(f"[Citations Check] Corpus loaded: {len(corpus)} characters.")

    all_passed = True
    print("\n" + "=" * 80)
    print("LANDING PAGE CITATION INTEGRITY AUDIT")
    print("=" * 80)

    for item in CITATIONS:
        quote = item["quote"]
        section = item["section"]
        claim = item["claim"]
        words = len(quote.split())

        if words > 15:
            print(f"[FAIL] Quote exceeds 15-word limit ({words} words): '{quote}'")
            all_passed = False
            continue

        if quote in corpus:
            print(f"[PASS] {section} ({words} words):")
            print(f"       Claim : {claim}")
            print(f"       Quote : \"{quote}\"")
        else:
            print(f"[FAIL] Quote NOT found in .docx:")
            print(f"       Section: {section}")
            print(f"       Quote  : \"{quote}\"")
            all_passed = False

    print("=" * 80)
    if not all_passed:
        print("[RESULT] Citation check FAILED.")
        sys.exit(1)
    else:
        print("[RESULT] All citations verified successfully by exact string search in primary .docx.")
        sys.exit(0)


if __name__ == "__main__":
    main()
