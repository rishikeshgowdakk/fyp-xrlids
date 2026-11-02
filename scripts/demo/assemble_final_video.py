#!/usr/bin/env python3
"""Assemble the final 1080p 30fps XRL-IDARS demonstration video WITHOUT burned-in subtitles.

Reads `artifacts/open_day_2026/scene_manifest.json` so every recorded scene is aligned
1-to-1 with its normal-speed male voiceover WAV segment, then outputs:
  - artifacts/open_day_2026/XRL_IDARS_Open_Day_Demo.mp4
  - docs/videos/xrl_idars_live_operational_demo.mp4
  - Clean 1080p verification frames (THUMBNAIL.png, frame_scene*.png)
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OUT_DIR = REPO_ROOT / "artifacts" / "open_day_2026"
CLIPS_DIR = OUT_DIR / "clips"
AUDIO_DIR = OUT_DIR / "audio"
DOCS_VIDEO_DIR = REPO_ROOT / "docs" / "videos"
DOCS_VIDEO_DIR.mkdir(parents=True, exist_ok=True)

FFMPEG_BIN = str(REPO_ROOT / ".venv" / "bin" / "ffmpeg")
if not Path(FFMPEG_BIN).exists():
    FFMPEG_BIN = shutil.which("ffmpeg") or "ffmpeg"


def run_cmd(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def assemble() -> None:
    manifest_path = OUT_DIR / "scene_manifest.json"
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    scenes = manifest["scenes"]
    print("Normalizing and muxing individual scene clips with normal-speed male voiceover (NO burned subtitles)...")
    norm_clips: list[Path] = []

    for s in scenes:
        sid = s["id"]
        dur = float(s["duration"])
        raw_webm = CLIPS_DIR / f"{sid}.webm"
        wav_path = AUDIO_DIR / f"{sid}.wav"
        if not raw_webm.exists():
            raise FileNotFoundError(f"Missing recorded clip: {raw_webm}")
        if not wav_path.exists():
            raise FileNotFoundError(f"Missing voiceover audio: {wav_path}")

        norm_mp4 = CLIPS_DIR / f"{sid}_muxed.mp4"
        # Trim the initial 0.25s of Playwright startup, clone last frame if needed to match audio duration,
        # and mux directly with the scene's WAV audio so audio/video sync cannot drift across scenes!
        run_cmd(
            [
                FFMPEG_BIN,
                "-y",
                "-ss",
                "0.25",
                "-i",
                str(raw_webm),
                "-i",
                str(wav_path),
                "-vf",
                f"fps=30,scale=1920:1080:flags=lanczos,tpad=stop_mode=clone:stop_duration=10,trim=duration={dur:.3f},setpts=PTS-STARTPTS",
                "-af",
                f"apad=pad_dur=5,atrim=duration={dur:.3f},asetpts=PTS-STARTPTS",
                "-map",
                "0:v:0",
                "-map",
                "1:a:0",
                "-c:v",
                "libx264",
                "-preset",
                "fast",
                "-crf",
                "18",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-b:a",
                "192k",
                "-ar",
                "44100",
                "-ac",
                "2",
                str(norm_mp4),
            ]
        )
        norm_clips.append(norm_mp4)
        print(f"  ✓ {sid}: {dur:.2f}s muxed (1920x1080 @ 30fps, clean video without subtitles)")

    concat_txt = CLIPS_DIR / "concat_videos.txt"
    with open(concat_txt, "w", encoding="utf-8") as f:
        for p in norm_clips:
            f.write(f"file '{p}'\n")

    final_mp4 = OUT_DIR / "XRL_IDARS_Open_Day_Demo.mp4"
    print("Concatenating all 7 scenes into final MP4...")
    run_cmd(
        [
            FFMPEG_BIN,
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_txt),
            "-c:v",
            "libx264",
            "-preset",
            "medium",
            "-crf",
            "18",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "192k",
            "-movflags",
            "+faststart",
            str(final_mp4),
        ]
    )

    # Also copy to docs/videos/xrl_idars_live_operational_demo.mp4
    docs_mp4 = DOCS_VIDEO_DIR / "xrl_idars_live_operational_demo.mp4"
    shutil.copy2(final_mp4, docs_mp4)

    # Extract clean verification frames (NO subtitle boxes!)
    s_map = {s["id"]: s for s in scenes}
    mid = lambda sid: (s_map[sid]["start"] + s_map[sid]["end"]) / 2.0

    frames_to_extract = [
        (mid("scene1_intro"), OUT_DIR / "THUMBNAIL.png"),
        (mid("scene1_intro"), OUT_DIR / "frame_scene1_title.png"),
        (mid("scene2_overview"), OUT_DIR / "frame_scene2_overview.png"),
        (mid("scene3_benign_sim"), OUT_DIR / "frame_scene3_benign.png"),
        (s_map["scene4_attack_eval"]["start"] + s_map["scene4_attack_eval"]["duration"] * 0.65, OUT_DIR / "frame_scene4_attack_eval.png"),
        (s_map["scene5_audit_devices"]["start"] + s_map["scene5_audit_devices"]["duration"] * 0.70, OUT_DIR / "frame_scene5_devices.png"),
        (mid("scene6_impact"), OUT_DIR / "frame_scene6_impact.png"),
        (mid("scene7_closing"), OUT_DIR / "frame_scene7_closing.png"),
    ]
    for ts, out_png in frames_to_extract:
        run_cmd(
            [
                FFMPEG_BIN,
                "-y",
                "-ss",
                f"{ts:.2f}",
                "-i",
                str(final_mp4),
                "-frames:v",
                "1",
                str(out_png),
            ]
        )

    size_mb = final_mp4.stat().st_size / (1024 * 1024)
    print(f"\nSUCCESS: Final video assembled at {final_mp4}")
    print(f"         Copied to {docs_mp4}")
    print(f"         Total Duration: {manifest['total_duration']:.2f}s | File Size: {size_mb:.2f} MB")


if __name__ == "__main__":
    assemble()
