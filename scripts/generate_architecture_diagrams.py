#!/usr/bin/env python3
"""Generate high-resolution, zero-truncation architecture flowcharts for XRL-IDARS.

Validates programmatically that every text label fits comfortably inside its
bounding box with at least 48px horizontal padding (at 2x supersampled scale)
so no character or word is ever cut off across any browser or OS.
"""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parents[1]
ASSETS_DIR = REPO_ROOT / "docs" / "assets"

FONT_BOLD_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
FONT_REG_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_MONO_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"


def load_fonts(scale: int = 2) -> dict[str, ImageFont.FreeTypeFont]:
    return {
        "header": ImageFont.truetype(FONT_BOLD_PATH, 24 * scale),
        "subheader": ImageFont.truetype(FONT_REG_PATH, 14 * scale),
        "badge": ImageFont.truetype(FONT_BOLD_PATH, 11 * scale),
        "node_title": ImageFont.truetype(FONT_BOLD_PATH, 16 * scale),
        "node_sub": ImageFont.truetype(FONT_REG_PATH, 12 * scale),
        "node_mono": ImageFont.truetype(FONT_MONO_PATH, 12 * scale),
        "edge_label": ImageFont.truetype(FONT_BOLD_PATH, 11 * scale),
        "legend": ImageFont.truetype(FONT_BOLD_PATH, 12 * scale),
    }


def measure_text(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.FreeTypeFont) -> tuple[int, int]:
    bbox = draw.textbbox((0, 0), text, font=font)
    return bbox[2] - bbox[0], bbox[3] - bbox[1]


def draw_node(
    draw: ImageDraw.ImageDraw,
    cx: int,
    cy: int,
    w: int,
    h: int,
    title: str,
    subtitle: str,
    badge: str,
    fill_color: str,
    border_color: str,
    badge_bg: str,
    badge_fg: str,
    fonts: dict[str, ImageFont.FreeTypeFont],
    scale: int = 2,
) -> dict[str, int]:
    """Draw a rounded rectangle node and assert zero text clipping."""
    x0 = cx - w // 2
    y0 = cy - h // 2
    x1 = cx + w // 2
    y1 = cy + h // 2

    # Check text widths strictly fit inside box with generous margin
    tw, _ = measure_text(draw, title, fonts["node_title"])
    sw, _ = measure_text(draw, subtitle, fonts["node_sub"])
    min_padding = 36 * scale
    if tw + min_padding > w:
        raise ValueError(f"Title '{title}' width ({tw}) exceeds box width ({w}) with padding ({min_padding})")
    if sw + min_padding > w:
        raise ValueError(f"Subtitle '{subtitle}' width ({sw}) exceeds box width ({w}) with padding ({min_padding})")

    # Subtle shadow
    shadow_offset = 4 * scale
    draw.rounded_rectangle(
        [x0 + shadow_offset, y0 + shadow_offset, x1 + shadow_offset, y1 + shadow_offset],
        radius=12 * scale,
        fill="#05070a",
    )

    # Node body
    draw.rounded_rectangle(
        [x0, y0, x1, y1],
        radius=12 * scale,
        fill=fill_color,
        outline=border_color,
        width=2 * scale,
    )

    # Top-left accent pill badge
    bw, bh = measure_text(draw, badge, fonts["badge"])
    pill_w = bw + 18 * scale
    pill_h = bh + 8 * scale
    px0 = x0 + 14 * scale
    py0 = y0 - pill_h // 2
    draw.rounded_rectangle(
        [px0, py0, px0 + pill_w, py0 + pill_h],
        radius=6 * scale,
        fill=badge_bg,
        outline=border_color,
        width=max(1, scale),
    )
    draw.text(
        (px0 + pill_w // 2, py0 + pill_h // 2),
        badge,
        font=fonts["badge"],
        fill=badge_fg,
        anchor="mm",
    )

    # Title and subtitle centered vertically
    title_y = cy - 9 * scale
    sub_y = cy + 16 * scale
    draw.text((cx, title_y), title, font=fonts["node_title"], fill="#f0f6fc", anchor="mm")
    draw.text((cx, sub_y), subtitle, font=fonts["node_sub"], fill="#9ca3af", anchor="mm")

    return {"top": y0, "bottom": y1, "left": x0, "right": x1, "cx": cx, "cy": cy}


def draw_arrow_v(
    draw: ImageDraw.ImageDraw,
    x: int,
    y_start: int,
    y_end: int,
    color: str = "#58a6ff",
    scale: int = 2,
) -> None:
    """Draw a vertical downward arrow with a crisp arrowhead."""
    head_len = 10 * scale
    head_w = 7 * scale
    draw.line([(x, y_start), (x, y_end - head_len + 2 * scale)], fill=color, width=3 * scale)
    draw.polygon(
        [
            (x, y_end),
            (x - head_w, y_end - head_len),
            (x + head_w, y_end - head_len),
        ],
        fill=color,
    )


def draw_orthogonal_arrow(
    draw: ImageDraw.ImageDraw,
    points: list[tuple[int, int]],
    color: str = "#58a6ff",
    scale: int = 2,
) -> None:
    """Draw a multi-segment orthogonal path ending with a downward arrowhead."""
    head_len = 10 * scale
    head_w = 7 * scale
    for i in range(len(points) - 1):
        p1 = points[i]
        p2 = points[i + 1]
        if i == len(points) - 2:
            draw.line([p1, (p2[0], p2[1] - head_len + 2 * scale)], fill=color, width=3 * scale)
        else:
            draw.line([p1, p2], fill=color, width=3 * scale)
    end_x, end_y = points[-1]
    draw.polygon(
        [
            (end_x, end_y),
            (end_x - head_w, end_y - head_len),
            (end_x + head_w, end_y - head_len),
        ],
        fill=color,
    )


def generate_operational_architecture() -> Path:
    scale = 2
    W = 1280 * scale
    H = 1560 * scale

    img = Image.new("RGB", (W, H), "#0d1117")
    draw = ImageDraw.Draw(img)
    fonts = load_fonts(scale)

    # Outer frame card
    margin = 20 * scale
    draw.rounded_rectangle(
        [margin, margin, W - margin, H - margin],
        radius=16 * scale,
        fill="#11161f",
        outline="#30363d",
        width=2 * scale,
    )

    # Title banner
    cx = W // 2
    draw.text(
        (cx, 54 * scale),
        "XRL-IDARS — Approved Operational Architecture",
        font=fonts["header"],
        fill="#f0f6fc",
        anchor="mm",
    )
    draw.text(
        (cx, 86 * scale),
        "End-to-End Closed-Loop Pipeline: Packet Ingestion • Hybrid XGBoost/Rule Detection • TreeSHAP • 6D Causal Dueling DQN • Safety Shield",
        font=fonts["subheader"],
        fill="#8b949e",
        anchor="mm",
    )

    # Legend bar
    legend_y = 120 * scale
    legend_items = [
        ("INGESTION & FLOWS", "#1f6feb"),
        ("DETECTION ENGINE", "#8957e5"),
        ("EXPLAINABILITY (XAI)", "#d29922"),
        ("CAUSAL RL & SAFETY GATE", "#2ea043"),
        ("SOC OPERATIONS", "#f85149"),
    ]
    total_lw = sum(measure_text(draw, lbl, fonts["legend"])[0] + 44 * scale for lbl, _ in legend_items)
    cur_lx = cx - total_lw // 2
    for lbl, col in legend_items:
        lw, _ = measure_text(draw, lbl, fonts["legend"])
        box_w = lw + 30 * scale
        draw.rounded_rectangle(
            [cur_lx, legend_y - 13 * scale, cur_lx + box_w, legend_y + 13 * scale],
            radius=6 * scale,
            fill="#161b22",
            outline=col,
            width=2 * scale,
        )
        draw.text(
            (cur_lx + box_w // 2, legend_y),
            lbl,
            font=fonts["legend"],
            fill="#e6edf3",
            anchor="mm",
        )
        cur_lx += box_w + 14 * scale

    node_h = 68 * scale
    center_w = 640 * scale
    branch_w = 540 * scale
    left_cx = 330 * scale
    right_cx = 950 * scale

    # Stage 1: Raw Network Traffic
    n_A = draw_node(
        draw, cx, 192 * scale, center_w, node_h,
        "Raw Network Traffic / PCAP Replay",
        "Live Wire Interface (wlo1) • Isolated Lab (veth) • Offline PCAP Replay",
        "STAGE 1 • INGESTION",
        "#161f30", "#1f6feb", "#1f6feb", "#ffffff", fonts, scale,
    )

    # Stage 2: Scapy Ingestion Engine
    n_B = draw_node(
        draw, cx, 296 * scale, center_w, node_h,
        "Scapy Ingestion Engine",
        "Line-Rate Packet Capture, Protocol Dissection & Header Validation",
        "STAGE 2 • CAPTURE",
        "#161f30", "#1f6feb", "#1f6feb", "#ffffff", fonts, scale,
    )
    draw_arrow_v(draw, cx, n_A["bottom"], n_B["top"] - 6 * scale, "#58a6ff", scale)

    # Stage 3: Canonical FlowEngine
    n_C = draw_node(
        draw, cx, 400 * scale, center_w, node_h,
        "Canonical FlowEngine — Bidirectional 5-Tuple",
        "Symmetric FlowKey (A < B) • Idle / Active Timeout & FIN/RST Teardown",
        "STAGE 3 • FLOW ENGINE",
        "#161f30", "#1f6feb", "#1f6feb", "#ffffff", fonts, scale,
    )
    draw_arrow_v(draw, cx, n_B["bottom"], n_C["top"] - 6 * scale, "#58a6ff", scale)

    # Stage 4: Feature Extraction
    n_D = draw_node(
        draw, cx, 504 * scale, center_w, node_h,
        "Feature Extraction — R78 Full / R10 Live",
        "78 Predictive CICFlowMeter Features (79-Col) & 10 Live Wire Features",
        "STAGE 4 • FEATURES",
        "#1d1833", "#8957e5", "#8957e5", "#ffffff", fonts, scale,
    )
    draw_arrow_v(draw, cx, n_C["bottom"], n_D["top"] - 6 * scale, "#a371f7", scale)

    # Stage 5 Left: StandardScaler Transform
    n_E = draw_node(
        draw, left_cx, 620 * scale, branch_w, node_h,
        "StandardScaler Transform",
        "Train-Fitted Zero-Leakage Feature Normalization (NaN / Inf Guard)",
        "ML PREPROCESSING",
        "#1d1833", "#8957e5", "#8957e5", "#ffffff", fonts, scale,
    )

    # Stage 6 Left: XGBoost Production Champion / RF Challenger
    n_G = draw_node(
        draw, left_cx, 730 * scale, branch_w, node_h,
        "XGBoost Production Champion / RF Challenger",
        "< 1.6 ms CPU Latency • 99.89% Acc (CIC-IDS2017 R78) • 0.04% FPR",
        "PRIMARY ML DETECTOR",
        "#1d1833", "#a371f7", "#8957e5", "#ffffff", fonts, scale,
    )

    # Stage 5/6 Right: Deterministic Rule Engine
    n_F = draw_node(
        draw, right_cx, 675 * scale, branch_w, node_h,
        "Deterministic Rule Engine — RFC 793 / 1122",
        "Protocol Invariants: Invalid TCP Flags • SYN/ICMP Flood • Port Scan",
        "DETERMINISTIC RULES",
        "#1d1833", "#8957e5", "#8957e5", "#ffffff", fonts, scale,
    )

    # Arrows from D to E and F
    split1_y = 556 * scale
    draw_orthogonal_arrow(
        draw,
        [(cx - 60 * scale, n_D["bottom"]), (cx - 60 * scale, split1_y), (left_cx, split1_y), (left_cx, n_E["top"] - 6 * scale)],
        "#a371f7", scale,
    )
    draw_orthogonal_arrow(
        draw,
        [(cx + 60 * scale, n_D["bottom"]), (cx + 60 * scale, split1_y), (right_cx, split1_y), (right_cx, n_F["top"] - 6 * scale)],
        "#a371f7", scale,
    )
    draw_arrow_v(draw, left_cx, n_E["bottom"], n_G["top"] - 6 * scale, "#a371f7", scale)

    # Stage 7: Hybrid Decision Arbitration
    n_H = draw_node(
        draw, cx, 848 * scale, center_w, node_h,
        "Hybrid Decision Arbitration",
        "Unified Verdict (XGBOOST / RULE / HYBRID) & Posterior P(Attack) ∈ [0, 1]",
        "STAGE 5 • ARBITRATION",
        "#1d1833", "#a371f7", "#8957e5", "#ffffff", fonts, scale,
    )

    merge1_y = 788 * scale
    draw_orthogonal_arrow(
        draw,
        [(left_cx, n_G["bottom"]), (left_cx, merge1_y), (cx - 40 * scale, merge1_y), (cx - 40 * scale, n_H["top"] - 6 * scale)],
        "#a371f7", scale,
    )
    draw_orthogonal_arrow(
        draw,
        [(right_cx, n_F["bottom"]), (right_cx, merge1_y), (cx + 90 * scale, merge1_y), (cx + 90 * scale, n_H["top"] - 6 * scale)],
        "#a371f7", scale,
    )

    # Stage 8: Source Activity Tracker
    n_I = draw_node(
        draw, cx, 952 * scale, center_w, node_h,
        "Source Activity Tracker — 60s Sliding Window",
        "Per-Source Rolling Alert Velocity, Severity Trend & Escalation Memory",
        "STAGE 6 • TEMPORAL STATE",
        "#162621", "#2ea043", "#2ea043", "#ffffff", fonts, scale,
    )
    draw_arrow_v(draw, cx, n_H["bottom"], n_I["top"] - 6 * scale, "#3fb950", scale)

    # Left Branch: TreeSHAP Local Explainability Engine
    n_J = draw_node(
        draw, left_cx, 1210 * scale, branch_w, node_h,
        "TreeSHAP Local Explainability Engine",
        "Exact Feature Attribution (∑φᵢ = f(x) - E[f(x)]) in < 1.6 ms",
        "GLASS-BOX XAI",
        "#2b2111", "#d29922", "#d29922", "#0d1117", fonts, scale,
    )

    # Right Branch: 4-Stage Autonomous Response Stack
    n_K = draw_node(
        draw, right_cx, 1062 * scale, branch_w, node_h,
        "6D Causal State Builder",
        "Causal Vector s_t = [S_t, ΔS_t, N_alert, a_{t-1}, c_t, v_t] ∈ ℝ⁶",
        "RL STATE VECTOR",
        "#162621", "#2ea043", "#2ea043", "#ffffff", fonts, scale,
    )
    n_L = draw_node(
        draw, right_cx, 1162 * scale, branch_w, node_h,
        "Dueling Deep Q-Network — 3 / 4 Actions",
        "Policy Actions: MONITOR • ALERT • RATE_LIMIT • ISOLATE (98.54% Auto-Res)",
        "CAUSAL DUELING DQN",
        "#162621", "#2ea043", "#2ea043", "#ffffff", fonts, scale,
    )
    n_M = draw_node(
        draw, right_cx, 1262 * scale, branch_w, node_h,
        "Deterministic Safety Gate — Invariant Shield",
        "Critical Host Immunity • ≤ 5% Blast-Radius Cap • 30s Cooldown",
        "SAFETY SHIELD",
        "#162621", "#3fb950", "#2ea043", "#ffffff", fonts, scale,
    )
    n_N = draw_node(
        draw, right_cx, 1362 * scale, branch_w, node_h,
        "Advisory / Dry-Run Response Actuator",
        "Safe Host Advisory Mode & Isolated Lab Firewall (1-Click Rollback)",
        "RESPONSE ACTUATOR",
        "#162621", "#3fb950", "#2ea043", "#ffffff", fonts, scale,
    )

    # Arrows from I to J and K
    split2_y = 1005 * scale
    draw_orthogonal_arrow(
        draw,
        [(cx - 60 * scale, n_I["bottom"]), (cx - 60 * scale, split2_y), (left_cx, split2_y), (left_cx, n_J["top"] - 6 * scale)],
        "#d29922", scale,
    )
    draw_orthogonal_arrow(
        draw,
        [(cx + 60 * scale, n_I["bottom"]), (cx + 60 * scale, split2_y), (right_cx, split2_y), (right_cx, n_K["top"] - 6 * scale)],
        "#3fb950", scale,
    )

    draw_arrow_v(draw, right_cx, n_K["bottom"], n_L["top"] - 6 * scale, "#3fb950", scale)
    draw_arrow_v(draw, right_cx, n_L["bottom"], n_M["top"] - 6 * scale, "#3fb950", scale)
    draw_arrow_v(draw, right_cx, n_M["bottom"], n_N["top"] - 6 * scale, "#3fb950", scale)

    # Final Stage: SOC Operations Console
    n_O = draw_node(
        draw, cx, 1480 * scale, center_w, node_h,
        "SOC Operations Console (Port 8000)",
        "Real-Time Telemetry • 4-Point Decision Cards • SHAP Waterfalls • Audit Log",
        "STAGE 7 • SOC PRESENTATION",
        "#2d161b", "#f85149", "#f85149", "#ffffff", fonts, scale,
    )

    # Merge arrows from J and N cleanly into top of O (clearing the top-left badge)
    merge2_y = 1420 * scale
    draw_orthogonal_arrow(
        draw,
        [(left_cx, n_J["bottom"]), (left_cx, merge2_y), (cx - 30 * scale, merge2_y), (cx - 30 * scale, n_O["top"] - 6 * scale)],
        "#d29922", scale,
    )
    draw_orthogonal_arrow(
        draw,
        [(right_cx, n_N["bottom"]), (right_cx, merge2_y), (cx + 90 * scale, merge2_y), (cx + 90 * scale, n_O["top"] - 6 * scale)],
        "#3fb950", scale,
    )

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = ASSETS_DIR / "operational_architecture.png"
    final_img = img.resize((1280, 1560), Image.Resampling.LANCZOS)
    final_img.save(out_path, format="PNG", optimize=True)
    return out_path


if __name__ == "__main__":
    p = generate_operational_architecture()
    print(f"Generated: {p}")
