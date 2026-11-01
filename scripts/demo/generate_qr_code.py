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
    card_w, card_h = 920, 1260
    card = Image.new("RGB", (card_w, card_h), "#0b1120")
    draw = ImageDraw.Draw(card)

    # Border frame
    draw.rounded_rectangle([24, 24, card_w - 24, card_h - 24], radius=28, outline="#38bdf8", width=4)

    # Resize QR image to 600x600 and center it
    qr_size = 600
    qr_resized = qr_img.resize((qr_size, qr_size), Image.Resampling.NEAREST)
    qr_x = (card_w - qr_size) // 2
    qr_y = 200
    draw.rounded_rectangle([qr_x - 16, qr_y - 16, qr_x + qr_size + 16, qr_y + qr_size + 16], radius=20, fill="#ffffff")
    card.paste(qr_resized, (qr_x, qr_y))

    try:
        font_title = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 34)
        font_sub = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 20)
        font_tag = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 17)
        font_body_bold = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 18)
        font_body = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 17)
        font_small = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 15)
    except Exception:
        font_title = ImageFont.load_default()
        font_sub = ImageFont.load_default()
        font_tag = ImageFont.load_default()
        font_body_bold = ImageFont.load_default()
        font_body = ImageFont.load_default()
        font_small = ImageFont.load_default()

    draw.text((card_w // 2, 70), "XRL-IDARS — LIVE DEMO VIDEO", fill="#f8fafc", font=font_title, anchor="mm")
    draw.text(
        (card_w // 2, 114),
        "Explainable RL-Based Intrusion Detection & Autonomous Response",
        fill="#38bdf8",
        font=font_sub,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 154),
        "Thematic Area: Cybersecurity, Privacy & Digital Trust",
        fill="#10b981",
        font=font_tag,
        anchor="mm",
    )

    draw.text(
        (card_w // 2, 850),
        "Scan QR to Watch the 1.5-Min Full-HD Operational Walkthrough",
        fill="#34d399",
        font=font_sub,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 895),
        "XGBoost (99.89% Acc) • TreeSHAP XAI • 6D Dueling DQN • Safety Shield",
        fill="#cbd5e1",
        font=font_body,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 945),
        "Project Guide: Dr. P. B. Mallikarjuna (Professor, Dept. of CSE)",
        fill="#38bdf8",
        font=font_body_bold,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 995),
        "Rishikesh Gowda K K (1JS23CS136)   •   Sharanya M (1JS23CS153)",
        fill="#f8fafc",
        font=font_body,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 1035),
        "Sudarshan (1JS23CS173)   •   Suraj Rao G (1JS23CS174)",
        fill="#f8fafc",
        font=font_body,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 1085),
        "JSS Academy of Technical Education, Bengaluru • Dept. of CSE",
        fill="#94a3b8",
        font=font_body,
        anchor="mm",
    )
    draw.text(
        (card_w // 2, 1130),
        "Local Console: http://127.0.0.1:8000  •  Repository Video Deliverables",
        fill="#64748b",
        font=font_small,
        anchor="mm",
    )

    card_path = OUT_DIR / "QR_CODE_CARD.png"
    card.save(card_path)
    print(f"Saved styled QR code card to:     {card_path}")


if __name__ == "__main__":
    main()
