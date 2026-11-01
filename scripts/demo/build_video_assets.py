#!/usr/bin/env python3
"""Generate normal-speed male voiceover audio and documentation for the 90-second XRL-IDARS demo video.

Strict user requirements:
- Normal speaking speed (rate="+0%", NO atempo speedup, no rushing)
- Natural male voice (en-IN-PrabhatNeural / en-US-AndrewNeural)
- No burned-in subtitles on the video
- Explains the entire codebase, live Scapy traffic generation, PCAP replay, live WiFi monitoring,
  prototype positioning, and real-world impact in today's cybersecurity landscape.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import wave
from pathlib import Path
import edge_tts

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OUT_DIR = REPO_ROOT / "artifacts" / "open_day_2026"
AUDIO_DIR = OUT_DIR / "audio"
OUT_DIR.mkdir(parents=True, exist_ok=True)
AUDIO_DIR.mkdir(parents=True, exist_ok=True)

FFMPEG_BIN = str(REPO_ROOT / ".venv" / "bin" / "ffmpeg")
if not Path(FFMPEG_BIN).exists():
    FFMPEG_BIN = shutil.which("ffmpeg") or "ffmpeg"

# Natural, clear Male Voice at normal human conversational pace (+0% rate, no speedup)
VOICE = "en-US-AndrewNeural"

SCENES = [
    {
        "id": "scene1_intro",
        "start": 0.0,
        "end": 10.0,
        "title": "Research Prototype Introduction & Architecture",
        "narration": (
            "Welcome to XRL-IDARS, our cybersecurity prototype unifying XGBoost detection, "
            "TreeSHAP explainability, and safety-shielded autonomous response."
        ),
    },
    {
        "id": "scene2_overview",
        "start": 10.0,
        "end": 22.0,
        "title": "SOC Operations Console & Interactive Pipeline",
        "narration": (
            "In our live SOC console, XGBoost reaches ninety-nine point eight-nine percent accuracy on CIC-IDS-2017, "
            "and each pipeline stage is interactive."
        ),
    },
    {
        "id": "scene3_benign_sim",
        "start": 22.0,
        "end": 34.0,
        "title": "Live Monitoring, Auto-Generated Benign Traffic & Reachability Probe",
        "narration": (
            "Starting live monitoring in our isolated lab, we auto-generate normal web and ping traffic. "
            "Flows are allowed, and our ping probe confirms four of four replies."
        ),
    },
    {
        "id": "scene4_attack_eval",
        "start": 34.0,
        "end": 58.0,
        "title": "Auto-Generated Cyberattacks, TreeSHAP XAI, DQN Isolation & Firewall Rollback",
        "narration": (
            "Now we auto-generate Scapy attacks: a SYN flood, port scan, and ICMP flood. "
            "Clicking a flagged flow shows XGBoost and RFC rule verdicts, local TreeSHAP feature attributions, "
            "and our Dueling DQN isolating the attacker. "
            "Our ping probe proves four of four packets are dropped, and Rollback restores connectivity."
        ),
    },
    {
        "id": "scene5_audit_devices",
        "start": 58.0,
        "end": 71.0,
        "title": "PCAP File Replay, Live WiFi Sniffing (wlo1) & Passive Device Discovery",
        "narration": (
            "Next, we switch to PCAP Replay to stream recorded captures, "
            "then switch to Live Sniffing on wlo1 to inspect sub-two-millisecond latency, the audit timeline, and live WiFi devices."
        ),
    },
    {
        "id": "scene6_impact",
        "start": 71.0,
        "end": 84.0,
        "title": "Real-World Cybersecurity Impact & Prototype Applications",
        "narration": (
            "In today's world, this prototype replaces black-box AI with TreeSHAP proof, "
            "cuts Tier-1 alert fatigue by ninety-eight percent, and prevents self-sabotage across enterprise, banking, healthcare, and cloud networks."
        ),
    },
    {
        "id": "scene7_closing",
        "start": 84.0,
        "end": 90.0,
        "title": "Closing Summary & Team Credits",
        "narration": (
            "XRL-IDARS delivers transparent, safety-verified autonomous cyber defense. Thank you for watching."
        ),
    },
]


def get_wav_duration(path: Path) -> float:
    with wave.open(str(path), "rb") as wf:
        return wf.getnframes() / float(wf.getframerate())


async def generate_audio() -> None:
    print(f"Generating normal-speed male voiceover using {VOICE} (rate=+0%, no speedup)...")
    cursor = 0.0
    manifest_scenes = []

    for s in SCENES:
        raw_mp3 = AUDIO_DIR / f"{s['id']}_raw.mp3"
        raw_wav = AUDIO_DIR / f"{s['id']}_raw.wav"
        final_wav = AUDIO_DIR / f"{s['id']}.wav"

        if not raw_wav.exists() or raw_wav.stat().st_size < 10000:
            for attempt in range(4):
                try:
                    comm = edge_tts.Communicate(s["narration"], VOICE, rate="+0%", pitch="+0Hz")
                    await asyncio.wait_for(comm.save(str(raw_mp3)), timeout=20.0)
                    break
                except Exception as exc:
                    if attempt == 3:
                        raise
                    print(f"    [retry {attempt+1}] edge_tts timeout/error on {s['id']}: {exc}")
                    await asyncio.sleep(1.0)

            subprocess.run(
                [FFMPEG_BIN, "-y", "-i", str(raw_mp3), "-ar", "44100", "-ac", "2", str(raw_wav)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        dur = get_wav_duration(raw_wav)
        # Keep natural normal speaking speed! Pad with a brief 0.25s breath pause at the end of each scene.
        scene_dur = round(dur + 0.25, 2)
        pad_s = max(0.0, scene_dur - dur)

        subprocess.run(
            [
                FFMPEG_BIN,
                "-y",
                "-i",
                str(raw_wav),
                "-af",
                f"apad=pad_dur={pad_s:.3f}",
                "-t",
                f"{scene_dur:.3f}",
                "-ar",
                "44100",
                "-ac",
                "2",
                str(final_wav),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        final_dur = get_wav_duration(final_wav)
        scene_entry = dict(s)
        scene_entry["start"] = round(cursor, 2)
        cursor += final_dur
        scene_entry["end"] = round(cursor, 2)
        scene_entry["duration"] = round(final_dur, 2)
        manifest_scenes.append(scene_entry)
        print(f"  ✓ {s['id']}: natural speech={dur:.2f}s -> scene={final_dur:.2f}s [{scene_entry['start']:.1f}s - {scene_entry['end']:.1f}s]")

    concat_list = AUDIO_DIR / "concat.txt"
    with open(concat_list, "w", encoding="utf-8") as f:
        for s in manifest_scenes:
            f.write(f"file '{AUDIO_DIR / (s['id'] + '.wav')}'\n")

    full_wav = OUT_DIR / "narration_full.wav"
    subprocess.run(
        [
            FFMPEG_BIN,
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_list),
            "-c:a",
            "pcm_s16le",
            str(full_wav),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    total_dur = get_wav_duration(full_wav)
    print(f"Full normal-speed male narration assembled: {full_wav} ({total_dur:.2f}s)")

    manifest_path = OUT_DIR / "scene_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump({"voice": VOICE, "rate": "+0%", "total_duration": round(total_dur, 2), "scenes": manifest_scenes}, f, indent=2)


if __name__ == "__main__":
    asyncio.run(generate_audio())
