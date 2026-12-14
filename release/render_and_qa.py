import json
import os
import subprocess
import sys
from pathlib import Path
import pymupdf
from playwright.sync_api import sync_playwright

os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ["OMP_NUM_THREADS"] = "2"

BASE_DIR = Path(r"C:\Users\user\Desktop\work\수익실행_202612\opensats-btc-grants-35k\release")
HTML_PATH = BASE_DIR / "deck.html"
PDF_PATH = BASE_DIR / "WebinStudio_SatsBoltGuard_OpenSats_Deck.pdf"
PNG_DIR = BASE_DIR / "qa_slides"
QA_REPORT_PATH = BASE_DIR / "pdf_qa_report.json"

PNG_DIR.mkdir(parents=True, exist_ok=True)

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

def main() -> None:
    file_url = HTML_PATH.as_uri()
    overflow_report = []

    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=CHROME_PATH if Path(CHROME_PATH).exists() else None,
            headless=True,
            args=["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage"],
        )
        page = browser.new_page(viewport={"width": 1280, "height": 720})
        page.goto(file_url, wait_until="networkidle")

        slides_info = page.evaluate(
            """() => {
                const slides = Array.from(document.querySelectorAll('section.slide'));
                return slides.map((el, idx) => {
                    const rect = el.getBoundingClientRect();
                    const scrollW = el.scrollWidth;
                    const clientW = el.clientWidth;
                    const scrollH = el.scrollHeight;
                    const clientH = el.clientHeight;
                    let childOverflow = [];
                    for (const child of el.querySelectorAll('*')) {
                        const cr = child.getBoundingClientRect();
                        if (cr.width === 0 || cr.height === 0) continue;
                        if (cr.bottom > rect.bottom + 1.5 || cr.right > rect.right + 1.5) {
                            childOverflow.push({
                                tag: child.tagName,
                                cls: child.className?.toString?.().slice(0, 40) || '',
                                bottomDiff: Number((cr.bottom - rect.bottom).toFixed(2)),
                                rightDiff: Number((cr.right - rect.right).toFixed(2))
                            });
                        }
                    }
                    const footer = el.querySelector('.slide-footer');
                    const body = el.querySelector('.slide-body');
                    let footerOverlap = false;
                    let bodyBottomGap = 999;
                    if (footer && body) {
                        const fr = footer.getBoundingClientRect();
                        let maxBodyChildBottom = body.getBoundingClientRect().top;
                        for (const ch of body.querySelectorAll('*')) {
                            const cr = ch.getBoundingClientRect();
                            if (cr.width > 0 && cr.height > 0 && cr.bottom > maxBodyChildBottom) {
                                maxBodyChildBottom = cr.bottom;
                            }
                        }
                        bodyBottomGap = Number((fr.top - maxBodyChildBottom).toFixed(2));
                        if (bodyBottomGap < 2) footerOverlap = true;
                    }
                    return {
                        slide: idx + 1,
                        clientW,
                        scrollW,
                        clientH,
                        scrollH,
                        bodyBottomGap,
                        footerOverlap,
                        overflow: (scrollW > clientW + 1) || (scrollH > clientH + 1) || childOverflow.length > 0 || footerOverlap,
                        childOverflowCount: childOverflow.length,
                        childOverflowSamples: childOverflow.slice(0, 5)
                    };
                });
            }"""
        )
        overflow_report = slides_info

        page.pdf(
            path=str(PDF_PATH),
            width="1280px",
            height="720px",
            print_background=True,
            margin={"top": "0px", "right": "0px", "bottom": "0px", "left": "0px"},
            prefer_css_page_size=True,
        )
        browser.close()

    doc = pymupdf.open(str(PDF_PATH))
    page_count = len(doc)
    png_paths = []
    for i in range(page_count):
        pg = doc[i]
        pix = pg.get_pixmap(dpi=150)
        out_png = PNG_DIR / f"slide_{i+1:02d}.png"
        pix.save(str(out_png))
        png_paths.append(str(out_png))
    doc.close()

    overflow_count = sum(1 for s in overflow_report if s["overflow"])
    summary = {
        "pdfPath": str(PDF_PATH),
        "pdfBytes": PDF_PATH.stat().st_size,
        "pageCount": page_count,
        "slideOverflowCount": overflow_count,
        "slides": overflow_report,
        "pngPaths": png_paths,
    }
    QA_REPORT_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if page_count != 8 or overflow_count > 0:
        sys.exit(2)

if __name__ == "__main__":
    main()
