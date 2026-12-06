"""
Measure motion on reference site: https://herhack.netlify.app/
Hero region at 1440x900.
"""

import time
import numpy as np
from PIL import Image
import io
from playwright.sync_api import sync_playwright

def main():
    print("[Reference Motion] Launching browser to inspect https://herhack.netlify.app/ ...")
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto("https://herhack.netlify.app/", wait_until="networkidle", timeout=30000)
        page.wait_for_timeout(2000)

        # 1. Inspect animations
        anim_info = page.evaluate("""() => {
            const anims = document.getAnimations();
            return anims.map(a => {
                const eff = a.effect ? a.effect.getTiming() : {};
                const target = a.effect && a.effect.target ? (a.effect.target.tagName + (a.effect.target.className ? '.' + String(a.effect.target.className).split(' ')[0] : '')) : 'UNKNOWN';
                return {
                    target: target,
                    name: a.animationName || 'unnamed',
                    playState: a.playState,
                    duration: eff.duration,
                    iterations: eff.iterations,
                    isInfinite: eff.iterations === Infinity || eff.iterations === 'Infinity'
                };
            });
        }""")
        print(f"[Reference Motion] Total animations found: {len(anim_info)}")
        for a in anim_info[:10]:
            print(f"  - {a['target']} | {a['name']} | playState={a['playState']} | duration={a['duration']} | iter={a['iterations']}")

        # 2. Wait until finite animations finish + 1s
        page.wait_for_timeout(2000)

        # 3. Capture 16 frames 0.5s apart for Hero region (clip to 1440x800)
        frames = []
        for i in range(16):
            shot = page.screenshot(clip={"x": 0, "y": 0, "width": 1440, "height": 800})
            img = Image.open(io.BytesIO(shot)).convert("RGB")
            frames.append(np.array(img, dtype=np.float32) / 255.0)
            time.sleep(0.5)

        # 4. Pairwise consecutive diffs
        ratios_gt_2 = []
        mean_abs_diffs = []
        threshold = 2.0 / 255.0

        for i in range(len(frames) - 1):
            diff = np.abs(frames[i+1] - frames[i])
            max_c_diff = np.max(diff, axis=-1)
            ratio = np.mean(max_c_diff > threshold)
            mad = np.mean(diff)
            ratios_gt_2.append(ratio)
            mean_abs_diffs.append(mad)

        mean_ratio = np.mean(ratios_gt_2)
        m_ref = mean_ratio / 0.5  # per second
        print(f"[Reference Motion] Ratios (diff > 2/255): {ratios_gt_2}")
        print(f"[Reference Motion] Mean Abs Diffs (no threshold): {mean_abs_diffs}")
        print(f"[Reference Motion] M_ref = {m_ref:.6f} /s (Mean ratio: {mean_ratio:.6f}, Max pair: {np.max(ratios_gt_2):.6f})")

        browser.close()

if __name__ == "__main__":
    main()
