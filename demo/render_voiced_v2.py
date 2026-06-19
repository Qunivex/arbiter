"""Re-time the v2 demo to a supplied voiceover and mux the audio in.

The uploaded narration reads the v2 captions in a chosen voice. We find where
each of the 16 scenes begins in that audio (demo/.. scene_align), rebuild the
video so every scene lasts exactly as long as it's spoken, keep the captions
(re-timed to match), then lay the original voice track on top. Output:

    demo/arbiter_demo_v2_voiced.mp4
"""
from __future__ import annotations
import json, os, subprocess, sys, tempfile

VOICE = "/sessions/busy-blissful-bohr/mnt/uploads/Untitled video.mp4"
ALIGN = "/sessions/busy-blissful-bohr/mnt/outputs/voice/scene_align.json"
SILENT = "/sessions/busy-blissful-bohr/mnt/outputs/voice/_silent_retimed.mp4"

os.environ["ARBITER_DEMO_FRAMES"] = os.path.join(tempfile.gettempdir(), "arbiter_frames_voiced")
os.environ["ARBITER_DEMO_OUT"] = SILENT

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import render_v2 as r
from narration_v2 import CUES

# exact audio duration
dur = subprocess.run(["ffprobe","-v","error","-show_entries","format=duration",
                      "-of","csv=p=0", VOICE], capture_output=True, text=True).stdout.strip()
AUDIO = float(dur)

scenes = json.load(open(ALIGN))["scenes"]
SCENE_DUR = {}
for i,(k,st) in enumerate(scenes):
    end = scenes[i+1][1] if i+1 < len(scenes) else AUDIO
    SCENE_DUR[k] = max(2.0, end - st)

# per-cue duration: split each scene's spoken span across its cues by word count
DUR_BY_TEXT = {}
for k, cues in CUES:
    sd = SCENE_DUR[k]
    ws = [max(1, len(c.split())) for c in cues]
    tot = sum(ws)
    for c, w in zip(cues, ws):
        DUR_BY_TEXT[c] = sd * w / tot

# drive render_v2's timing from the voiceover instead of the word heuristic
r.cue_secs = lambda t, _d=DUR_BY_TEXT: _d.get(t, 2.0)
r.CUE_SECS = dict(SCENE_DUR)

r.main()   # -> SILENT, re-timed to the voice (no audio yet)

FINAL = os.path.join(HERE, "arbiter_demo_v2_voiced.mp4")
mux = ["ffmpeg","-y","-i", SILENT, "-i", VOICE,
       "-map","0:v:0","-map","1:a:0",
       "-c:v","copy","-c:a","aac","-b:a","160k",
       "-movflags","+faststart","-shortest", FINAL]
res = subprocess.run(mux, capture_output=True, text=True)
if res.returncode != 0:
    print(res.stderr[-1500:]); raise SystemExit("mux failed")
print("total scene seconds:", round(sum(SCENE_DUR.values()),1), "| audio:", round(AUDIO,1))
print("voiced demo ->", FINAL)
