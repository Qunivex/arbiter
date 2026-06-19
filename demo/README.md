# Demo

> **How to run Arbiter itself is covered in one place: the [root README](../README.md).**
> This folder only builds the demo video.

A scripted, narrated walkthrough of Arbiter — onboarding, policy simulation,
integration, and the six-act live attack simulation — rendered entirely from
**real** captured data (nothing mocked).

- **[arbiter_demo.mp4](arbiter_demo.mp4)** — ~5⅓ min, 1600×900, with a male
  AI voiceover ("founder edition" script): install & run → onboard a
  customer → write, lint, and deploy a policy → simulate a draft policy
  change against real recorded history (dry run, before deploying) → three
  ways to connect an agent → a jailbroken agent attacking a live stack act by
  act (drain by repetition, exfiltration, type confusion, tool poisoning) →
  the operator freeze → the scorecard and the verified audit chain.

## Regenerate it

```bash
python demo/capture.py      # boots the real stack, runs the attack, writes captured.json
python demo/voiceover.py    # synthesizes the narration with flite (optional)
python demo/render.py       # renders captured.json (+ audio) into arbiter_demo.mp4
```

- `capture.py` runs the platform and the adversarial agent over real HTTP,
  records the actual verdicts, stats, and chain verification, and also
  replays a tightened draft policy against the recorded decisions via
  `/admin/v1/tenants/{id}/simulate`.
- `voiceover.py` reads the script in `narration.py` and synthesizes one WAV per
  scene using the system's flite libraries (`libflite1`, `cmu_us_kal16`),
  then runs it through an ffmpeg filter chain (presence EQ, a slight pitch
  lift + slower pace via `rubberband`, compression, loudness normalization)
  for a brighter, clearer, more confident sound. No Python TTS package
  needed. Skip it for a silent video. Note: flite is a 2000's-era offline
  synthesizer — it can't match a modern neural voice (ElevenLabs, OpenAI,
  etc.); swap in one of those for a truly "founder keynote" voice if you have
  network access to a TTS API.
- `render.py` draws the frames with PIL (no browser) and composes the MP4 with
  ffmpeg. Scene lengths follow the narration automatically, so editing
  `narration.py` and re-running the two scripts keeps everything in sync.

Requires `pillow` and `ffmpeg` (and `libflite1` for the voiceover).
