"""
Font Loading Evidence for Instrument Serif before and after rendering.
Runs a local preview server, connects with Playwright, and logs document.fonts.check
and FontFaceSet states.
"""

import sys
import time
import subprocess
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

FRONTEND_DIR = Path("frontend")

def wait_for_http(url: str, timeout_sec: float = 15.0) -> bool:
    start = time.monotonic()
    while time.monotonic() - start < timeout_sec:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "HealthCheck"})
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                if resp.status < 500:
                    return True
        except Exception:
            time.sleep(0.2)
    return False

def main():
    print("[Font Evidence] Starting Vite preview server...")
    proc = subprocess.Popen(
        ["npx.cmd", "vite", "preview", "--port", "4173", "--strictPort"],
        cwd=str(FRONTEND_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        shell=True,
    )
    if not wait_for_http("http://127.0.0.1:4173/", 15.0):
        if proc.pid:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        raise RuntimeError("Preview server did not start on port 4173")

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(channel="chrome", headless=True)
            page = browser.new_page()

            # 1. Before hero word renders: navigate to blank or commit
            page.goto("http://127.0.0.1:4173/", wait_until="commit")

            before = page.evaluate("""() => {
                const upright = document.fonts.check("16px 'Instrument Serif'");
                const italic = document.fonts.check("italic 16px 'Instrument Serif'");
                const faces = Array.from(document.fonts)
                    .filter(f => f.family.includes("Instrument Serif"))
                    .map(f => ({ family: f.family, style: f.style, weight: f.weight, status: f.status }));
                return { upright, italic, faces };
            }""")
            print("\n=== BEFORE HERO WORD RENDERS (at commit) ===")
            print(f"document.fonts.check(\"16px 'Instrument Serif'\")        : {before['upright']}")
            print(f"document.fonts.check(\"italic 16px 'Instrument Serif'\") : {before['italic']}")
            print(f"FontFace objects ({len(before['faces'])}):")
            for f in before['faces']:
                print(f"  - style={f['style']}, weight={f['weight']}, status={f['status']}")

            # 2. Wait until hero renders and fonts settle
            page.wait_for_selector("h1", timeout=5000)
            page.wait_for_timeout(1000)
            page.evaluate("document.fonts.ready")

            after = page.evaluate("""() => {
                const upright = document.fonts.check("16px 'Instrument Serif'");
                const italic = document.fonts.check("italic 16px 'Instrument Serif'");
                const faces = Array.from(document.fonts)
                    .filter(f => f.family.includes("Instrument Serif"))
                    .map(f => ({ family: f.family, style: f.style, weight: f.weight, status: f.status }));
                return { upright, italic, faces };
            }""")
            print("\n=== AFTER HERO WORD RENDERS (after hydration & fonts.ready) ===")
            print(f"document.fonts.check(\"16px 'Instrument Serif'\")        : {after['upright']}")
            print(f"document.fonts.check(\"italic 16px 'Instrument Serif'\") : {after['italic']}")
            print(f"FontFace objects ({len(after['faces'])}):")
            for f in after['faces']:
                print(f"  - style={f['style']}, weight={f['weight']}, status={f['status']}")

            browser.close()
    finally:
        print("[Font Evidence] Terminating preview server...")
        if proc.pid:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

if __name__ == "__main__":
    main()
