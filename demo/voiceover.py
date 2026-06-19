"""Synthesize the demo voiceover offline with flite (CMU Flite) via ctypes.

No Python TTS package needed -- it drives the system's libflite shared
libraries directly, then runs each clip through an ffmpeg filter chain
(presence EQ, compression, a slight pitch lift + slower pacing via
rubberband, and loudness normalization) to sound brighter, clearer, and
more confident than flite's raw output.
Writes one WAV per narration segment plus a durations manifest that
demo/render.py uses to time scenes:

    demo/audio/<segment>.wav
    demo/audio/durations.json

Run:  python demo/voiceover.py
If libflite isn't installed (apt: libflite1), render.py simply produces a
silent video -- narration is optional.
"""
from __future__ import annotations

import ctypes
import io
import json
import os
import subprocess
import sys
import tempfile
import wave

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from demo.narration import SEGMENTS  # noqa: E402

AUDIO_DIR = os.path.join(HERE, "audio")
# cmu_us_kal16 -- flite's brightest, clearest stock voice. RMS (the other
# male option) reads as an older newscaster; kal16 plus a slight pitch lift
# below reads younger and more energetic.
VOICE = "kal16"

# Presence EQ for intelligibility, a small pitch lift (rubberband, so pace
# doesn't change with it) for a younger/brighter tone, a touch slower pace
# for a more deliberate/confident delivery, compression for a steady level,
# then loudness-normalize to a consistent broadcast level.
POST_FILTERS = (
    "highpass=f=90,"
    "equalizer=f=3000:width_type=q:width=1:g=3,"
    "rubberband=pitch=1.06:tempo=0.96,"
    "acompressor=threshold=-20dB:ratio=3:attack=10:release=200:makeup=2,"
    "loudnorm=I=-16:TP=-1.5:LRA=7"
)


def _postprocess(path: str) -> None:
    """Run the clarity/confidence filter chain over `path` in place.

    ffmpeg's wav muxer writes WAVE_FORMAT_EXTENSIBLE after `loudnorm`, which
    Python's `wave` module can't read, so go through raw PCM and assemble a
    plain PCM wav ourselves. Everything intermediate stays in /tmp: the
    mounted demo/audio directory doesn't allow deleting or renaming files,
    only overwriting their content in place.
    """
    raw = os.path.join(tempfile.gettempdir(), f"_vo_{os.getpid()}.raw")
    try:
        subprocess.run(
            ["ffmpeg", "-y", "-i", path, "-af", POST_FILTERS,
             "-f", "s16le", "-acodec", "pcm_s16le", "-ar", "16000", "-ac", "1", raw],
            check=True, capture_output=True)
        with open(raw, "rb") as f:
            pcm = f.read()
        buf = io.BytesIO()
        with wave.open(buf, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(16000)
            w.writeframes(pcm)
        with open(path, "wb") as f:
            f.write(buf.getvalue())
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"  (post-processing skipped: {e})")
    finally:
        if os.path.exists(raw):
            os.remove(raw)


def _wav_duration(path: str) -> float:
    with wave.open(path, "rb") as w:
        return w.getnframes() / w.getframerate()


def load_flite():
    g = ctypes.RTLD_GLOBAL
    flite = ctypes.CDLL("libflite.so.1", mode=g)
    ctypes.CDLL("libflite_usenglish.so.1", mode=g)
    ctypes.CDLL("libflite_cmulex.so.1", mode=g)
    flite.flite_init()
    vlib = ctypes.CDLL(f"libflite_cmu_us_{VOICE}.so.1", mode=g)
    reg = getattr(vlib, f"register_cmu_us_{VOICE}")
    reg.restype = ctypes.c_void_p
    voice = reg(None)
    flite.flite_text_to_speech.argtypes = [ctypes.c_char_p, ctypes.c_void_p,
                                           ctypes.c_char_p]
    flite.flite_text_to_speech.restype = ctypes.c_float
    return flite, voice


def main() -> int:
    try:
        flite, voice = load_flite()
    except OSError as e:
        print(f"flite not available ({e}) -- skipping voiceover")
        return 1
    os.makedirs(AUDIO_DIR, exist_ok=True)
    durations: dict[str, float] = {}
    for key, text in SEGMENTS:
        path = os.path.join(AUDIO_DIR, f"{key}.wav")
        flite.flite_text_to_speech(text.encode(), voice, path.encode())
        _postprocess(path)
        durations[key] = round(_wav_duration(path), 3)
        print(f"  {key:<10} {durations[key]:6.2f}s")
    with open(os.path.join(AUDIO_DIR, "durations.json"), "w") as f:
        json.dump(durations, f, indent=2)
    total = sum(durations.values())
    print(f"voiceover: {len(durations)} segments, {total:.1f}s of speech "
          f"-> {AUDIO_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
