#!/usr/bin/env python3
"""Generate QR Code assets for the XRL-IDARS 1.5-Minute Live Operational Demo Video."""

from __future__ import annotations

from pathlib import Path
import qrcode
from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OUT_DIR = REPO_ROOT / "artifacts" / "open_day_2026"
OUT_DIR.mkdir(parents=True, exist_ok=True)

VIDEO_URL = "https://github.com/rishikeshgowdakk/fyp-xrlids/raw/main/artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4"


def main() -> None:
    qr = qrcode.QRCode(
        version=4,
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=14,
        border=4,
    )
    qr.add_data(VIDEO_URL)
    qr.make(fit=True)

    qr_img = qr.make_image(fill_color="#0f172a", back_color="#ffffff").convert("RGB")
    qr_path = OUT_DIR / "QR_CODE_DEMO_VIDEO.png"
    qr_img.save(qr_path)
    print(f"Saved high-resolution QR code to: {qr_path}")

    # Also build a styled exhibition poster card with the QR code
    card_w, card_h = 900, 1120
    card = Image.new("RGB", (card_w, card_h), "#0b1120")
    draw = ImageDraw.Draw(card)

    # Border frame
    draw.rounded_rectangle([24, 24, card_w - 24, card_h - 24], radius=28, outline="#38bdf8", width=4)

    # Resize QR image to 640x640 and center it
    qr_resized = qr_img.resize((640, 640), Image.Resampling.NEAREST)
    qr_x = (card_w - 640) // 2
    qr_y = 190
    draw.rounded_rectangle([qr_x - 16, qr_y - 16, qr_x + 640 + 16, qr_y + 640 + 16], radius=20, fill="#ffffff")
    card.paste(qr_resized, (qr_x, qr_y))

    try:
        font_title = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 36)
        font_sub = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 22)
        font_body = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 19)
    except Exception:
        font_title = ImageFont.load_default()
        font_sub = ImageFont.load_default()
        font_body = ImageFont.load_default()

    draw.text((card_w // 2, 78), "XRL-IDARS — LIVE DEMO VIDEO", fill="#f8fafc", font=font_title, anchor="mm")
    draw.text(
        (card_w // 2, 126),
        "Explainable RL-Based Intrusion Detection & Autonomous Response",
        fill="#38bdf8",
        font=font_sub,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 895),
        "Scan QR to Watch the 1.5-Min Full-HD Operational Walkthrough",
        fill="#34d399",
        font=font_sub,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 945),
        "XGBoost (99.89% Acc) • TreeSHAP XAI • 6D Dueling DQN • Safety Shield",
        fill="#cbd5e1",
        font=font_body,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 995),
        "JSS Academy of Technical Education, Bengaluru • Dept. of CSE (Batch C7)",
        fill="#94a3b8",
        font=font_body,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 1035),
        "Local Console Stream: http://127.0.0.1:8000/video",
        fill="#64748b",
        font=font_body,
        anchor="mm",
    )

    card_path = OUT_DIR / "QR_CODE_CARD.png"
    card.save(card_path)
    print(f"Saved styled QR code card to:     {card_path}")


if __name__ == "__main__":
    main()
