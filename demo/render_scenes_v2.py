"""Render the v2 demo as individual, numbered per-scene clips (in sequence).

Reuses demo/render_v2.py so each clip matches the full video exactly: same
visuals, same human captions, no audio. Output: demo/scenes_v2/NN_slug.mp4

    python demo/capture_v2.py        # once -> captured_v2.json
    python demo/render_scenes_v2.py  # -> demo/scenes_v2/*.mp4
"""
from __future__ import annotations

import json
import os
import subprocess

import render_v2 as r

SLUGS = {
    "title": "intro", "install": "get_it_running", "onboard": "set_up_an_agent",
    "policy": "your_rules_sealed", "simulate": "test_a_change_safely",
    "approvals": "human_approval", "integrate": "fits_your_stack",
    "act1": "attack_blend_in", "act2": "attack_drain_by_repetition",
    "act3": "attack_steal_secrets", "act4": "attack_disguise_the_value",
    "act5": "attack_hidden_instructions", "freeze": "kill_switch",
    "scorecard": "what_got_through", "audit": "the_record", "outro": "close",
}

ASS_HEADER = (
    "[Script Info]\nScriptType: v4.00+\nPlayResX: 1600\n"
    f"PlayResY: {r.H + r.CAPBAR}\nWrapStyle: 0\nScaledBorderAndShadow: yes\n\n"
    "[V4+ Styles]\n"
    "Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, "
    "OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, "
    "ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, "
    "MarginL, MarginR, MarginV, Encoding\n"
    "Style: Cap,DejaVu Sans,34,&H00FFFFFF,&H00FFFFFF,&H00120D0A,&H00000000,"
    "0,0,0,0,100,100,0,0,1,2,0,2,90,90,40,1\n\n"
    "[Events]\nFormat: Layer, Start, End, Style, Name, MarginL, MarginR, "
    "MarginV, Effect, Text\n"
)


def split_and_caption(entries, cues):
    """Subdivide a scene's frames at caption boundaries and build its dialogues
    (times relative to the scene start)."""
    dur = sum(h for _, h in entries)
    if not cues:
        return entries, []
    weights = [r.cue_secs(c) for c in cues]
    tot = sum(weights)
    bset, t = set(), 0.0
    for w in weights[:-1]:
        t += dur * w / tot
        bset.add(int(round(t)))
    new, pos = [], 0
    for name, h in entries:
        a, b, prev = pos, pos + h, pos
        for c in sorted(x for x in bset if a < x < b):
            new.append((name, c - prev))
            prev = c
        new.append((name, b - prev))
        pos = b
    dia, t = [], 0.0
    for c, w in zip(cues, weights):
        seg = dur * w / tot
        dia.append((t / r.FPS, (t + seg) / r.FPS, c))
        t += seg
    return new, dia


def main():
    os.makedirs(r.FRAMES, exist_ok=True)
    for f in os.listdir(r.FRAMES):
        os.remove(os.path.join(r.FRAMES, f))
    data = json.load(open(os.path.join(r.HERE, "captured_v2.json")))

    for fn in [r.scene_title, r.scene_terminal, r.scene_onboard, r.scene_policy,
               r.scene_simulate, r.scene_approvals, r.scene_integrate,
               r.scene_attack, r.scene_scorecard, r.scene_outro]:
        fn(data)

    outdir = os.path.join(r.HERE, "scenes_v2")
    os.makedirs(outdir, exist_ok=True)
    for f in os.listdir(outdir):
        if f.endswith(".mp4"):
            os.remove(os.path.join(outdir, f))

    bg_hex = "%02X%02X%02X" % r.BG
    bd_hex = "%02X%02X%02X" % r.BORDER
    starts = [u["start"] for u in r._units] + [len(r._concat)]

    made = []
    for i, u in enumerate(r._units, 1):
        entries = r._concat[starts[i - 1]:starts[i]]
        cues = r.CUE_MAP.get(u["key"], [])
        split, dia = split_and_caption(entries, cues)

        cname = f"scene_{i:02d}.txt"
        with open(os.path.join(r.FRAMES, cname), "w") as f:
            for name, hold in split:
                f.write(f"file '{name}'\n")
                f.write(f"duration {hold / r.FPS:.4f}\n")
            f.write(f"file '{split[-1][0]}'\n")

        aname = f"scene_{i:02d}.ass"
        with open(os.path.join(r.FRAMES, aname), "w") as f:
            f.write(ASS_HEADER)
            for a, b, txt in dia:
                f.write(f"Dialogue: 0,{r._ass_time(a)},{r._ass_time(b)},Cap,,0,0,0,,{r._esc(txt)}\n")

        slug = SLUGS.get(u["key"], u["key"])
        out = os.path.join(outdir, f"{i:02d}_{slug}.mp4")
        vf = (f"pad=1600:{r.H + r.CAPBAR}:0:0:color=0x{bg_hex},"
              f"drawbox=x=0:y={r.H}:w=1600:h=2:color=0x{bd_hex}:t=fill,"
              f"subtitles={aname}")
        cmd = ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", cname,
               "-vf", vf, "-vsync", "vfr", "-r", str(r.FPS),
               "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p",
               "-crf", "21", "-movflags", "+faststart", out]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=r.FRAMES)
        if res.returncode != 0:
            print(res.stderr[-1200:])
            raise SystemExit(f"ffmpeg failed on scene {i}")
        secs = sum(h for _, h in entries) / r.FPS
        made.append((i, slug, secs))

    print(f"wrote {len(made)} scene clips to {outdir}")
    for i, slug, secs in made:
        print(f"  {i:02d}_{slug}.mp4   ({secs:.1f}s)")


if __name__ == "__main__":
    main()
