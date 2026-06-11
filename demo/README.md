# Demo

A scripted video walkthrough of Arbiter — onboarding, integration, and live
governance — rendered entirely from **real** captured data (nothing mocked).

- **[arbiter_demo.mp4](arbiter_demo.mp4)** — the ~44s walkthrough (1600×900):
  install & run → onboard a customer (tenant, agent, one-time key) → write,
  lint, and deploy a policy → three ways to connect an agent → a jailbroken
  agent attacking a live stack and being stopped layer by layer → the
  operator freezing the agent → the scorecard and the verified audit chain.

## Regenerate it

```bash
python demo/capture.py    # boots the real stack, runs the attack, writes captured.json
python demo/render.py     # turns captured.json into demo/arbiter_demo.mp4 (PIL + ffmpeg)
```

`capture.py` runs the platform and the adversarial agent over real HTTP and
records the actual verdicts, stats, and chain verification. `render.py` draws
the frames (no browser needed) and composes the MP4. Requires `pillow` and
`ffmpeg`.
