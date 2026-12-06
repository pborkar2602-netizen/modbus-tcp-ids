"""
Screenshot capture script for Modbus IDS SOC Dashboard.
Serves frontend/dist locally and captures desktop/mobile screenshots in dark and light themes,
plus reduced-motion emulation.
"""

import sys
import os
import time
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT / "frontend" / "dist"
SCREENSHOTS_DIR = ROOT / "docs" / "screenshots"
CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

class SPAHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, directory=None, **kwargs):
        super().__init__(*args, directory=str(DIST_DIR), **kwargs)

    def do_GET(self):
        # Serve index.html for client-side routes
        path = self.translate_path(self.path)
        if not os.path.exists(path):
            self.path = "/index.html"
        return super().do_GET()

def start_server(port=4173):
    handler = partial(SPAHandler, directory=str(DIST_DIR))
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server

def capture_all():
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    port = 4173
    server = start_server(port)
    base_url = f"http://127.0.0.1:{port}"

    targets = [
        # (name, path, width, height, theme, reduced_motion)
        ("landing_desktop_dark.png", "/", 1440, 900, "dark", False),
        ("landing_desktop_light.png", "/", 1440, 900, "light", False),
        ("landing_mobile_dark.png", "/", 390, 844, "dark", False),
        ("landing_mobile_light.png", "/", 390, 844, "light", False),
        ("overview_desktop_dark.png", "/console", 1440, 900, "dark", False),
        ("overview_desktop_light.png", "/console", 1440, 900, "light", False),
        ("overview_mobile_dark.png", "/console", 390, 844, "dark", False),
        ("overview_mobile_light.png", "/console", 390, 844, "light", False),
        ("landing_reduced_motion.png", "/", 1440, 900, "dark", True),
    ]

    print("=" * 80)
    print("CAPTURING SCREENSHOTS VIA PLAYWRIGHT")
    print(f"Base URL: {base_url}")
    print(f"Output Directory: {SCREENSHOTS_DIR}")
    print("=" * 80)

    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=CHROME_PATH,
            headless=True
        )

        for filename, route, w, h, theme, rm in targets:
            context = browser.new_context(
                viewport={"width": w, "height": h},
                reduced_motion="reduce" if rm else "no-preference",
            )
            page = context.new_page()
            url = f"{base_url}{route}"
            page.goto(url, wait_until="networkidle")

            # Set data-theme
            page.evaluate(f"document.documentElement.setAttribute('data-theme', '{theme}')")
            time.sleep(0.5)

            out_path = SCREENSHOTS_DIR / filename
            page.screenshot(path=str(out_path), full_page=True)
            size_kb = out_path.stat().st_size / 1024.0
            print(f"  [OK] {filename:<30} | {w}x{h} | theme={theme} | rm={rm} | {size_kb:6.1f} KB")

            context.close()

        browser.close()

    server.shutdown()
    print("=" * 80)
    print("ALL SCREENSHOTS CAPTURED SUCCESSFULLY")

if __name__ == "__main__":
    capture_all()
