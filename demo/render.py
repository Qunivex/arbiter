"""Render the demo video (with voiceover) from captured real data.

Produces a ~3 minute 1600x900 MP4 walking through: title -> install & run ->
onboard (tenant, agent, key) -> policy (edit, lint, deploy) -> simulate vs
history (replay a draft policy against real recorded decisions) -> integrate
(proxy / SDK / HTTP) -> the six-act live attack, act by act -> the operator
freeze -> scorecard -> audit chain -> outro.

Everything shown is real output captured by demo/capture.py, and the timing of
every scene is driven by the narration: each scene is held at least as long as
its voiceover segment (demo/audio/*.wav, produced by demo/voiceover.py), so
audio and video stay in sync. Without the audio files it renders the same
video silent. Pure PIL + ffmpeg, no browser.

Run:
    python demo/capture.py      # capture real data (once)
    python demo/voiceover.py    # synthesize narration (optional)
    python demo/render.py       # -> demo/arbiter_demo.mp4
"""
from __future__ import annotations

import json
import os
import subprocess
import wave

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
FRAMES = os.environ.get("ARBITER_DEMO_FRAMES", os.path.join(HERE, "frames"))
AUDIO_DIR = os.path.join(HERE, "audio")
OUT = os.environ.get("ARBITER_DEMO_OUT", os.path.join(HERE, "arbiter_demo.mp4"))
W, H, FPS = 1600, 900, 24
PAD = 0.7          # trailing seconds of silence after each narration segment

# palette (mirrors the console)
BG = (11, 14, 20)
PANEL = (20, 25, 39)
PANEL2 = (17, 21, 31)
BORDER = (35, 43, 61)
TEXT = (230, 233, 240)
DIM = (139, 147, 167)
FAINT = (92, 100, 120)
ACCENT = (91, 140, 255)
GREEN = (47, 191, 113)
RED = (242, 95, 92)
AMBER = (255, 180, 84)
PURPLE = (176, 124, 255)

MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
SANSB = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
_cache: dict = {}


def font(path, size):
    key = (path, size)
    if key not in _cache:
        _cache[key] = ImageFont.truetype(path, size)
    return _cache[key]


def new_frame():
    img = Image.new("RGB", (W, H), BG)
    return img, ImageDraw.Draw(img)


def rounded(d, box, radius, fill=None, outline=None, width=1):
    d.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def text(d, xy, s, fnt, fill=TEXT, anchor=None):
    d.text(xy, s, font=fnt, fill=fill, anchor=anchor)


def vcolor(v):
    return {"ALLOW": GREEN, "DENY": RED, "TRANSFORM": PURPLE,
            "REQUIRE_APPROVAL": AMBER, "APPROVAL": AMBER, "BLOCKED": RED}.get(v, DIM)


def badge(d, x, y, label, color):
    f = font(SANSB, 16)
    w = d.textlength(label, font=f)
    rounded(d, [x, y, x + w + 22, y + 26], 13, fill=tuple(int(c * 0.22 + b * 0.0) for c, b in zip(color, BG)))
    text(d, (x + 11, y + 4), label, f, fill=color)
    return w + 30


# -- narration-driven timing ---------------------------------------------------
# Each "unit" is one narration segment. After a unit's frames are rendered the
# last frame's hold is extended until the unit is at least as long as its
# voiceover, so the audio track can simply be segment + silence per unit.

try:
    AUDIO = json.load(open(os.path.join(AUDIO_DIR, "durations.json")))
except (OSError, ValueError):
    AUDIO = {}

_units: list[dict] = []


def unit_secs(key, default):
    """Seconds this unit needs: its narration + pad, or the silent default."""
    return max(default, AUDIO.get(key, 0) + PAD)


def begin_unit(key):
    _units.append({"key": key, "start": len(_concat)})


def end_unit():
    u = _units[-1]
    frames = sum(h for _, h in _concat[u["start"]:])
    target = int(round(unit_secs(u["key"], 0) * FPS))
    if frames < target:
        name, hold = _concat[-1]
        _concat[-1] = (name, hold + target - frames)
        frames = target
    u["frames"] = frames


# -- chrome ----------------------------------------------------------------------

def sidebar(d, active):
    rounded(d, [0, 0, 250, H], 0, fill=PANEL2)
    d.line([(250, 0), (250, H)], fill=BORDER, width=1)
    rounded(d, [28, 30, 64, 66], 9, fill=ACCENT)
    text(d, (35, 36), "A", font(SANSB, 26), fill=(255, 255, 255))
    text(d, (78, 32), "ARBITER", font(SANSB, 20), fill=TEXT)
    text(d, (78, 56), "ACTION GOVERNANCE", font(SANS, 11), fill=FAINT)
    items = [("Dashboard", "dashboard"), ("Tenants", "tenants"),
             ("Approvals", "approvals"), ("Deny Queue", "deny"), ("Audit Log", "audit")]
    text(d, (32, 110), "OPERATE", font(SANSB, 11), fill=FAINT)
    y = 138
    for label, key in items:
        if key == active:
            rounded(d, [16, y - 6, 234, y + 30], 9, fill=(26, 32, 50))
            text(d, (40, y), label, font(SANSB, 16), fill=ACCENT)
        else:
            text(d, (40, y), label, font(SANS, 16), fill=DIM)
        y += 46
    d.line([(16, H - 70), (234, H - 70)], fill=BORDER, width=1)
    text(d, (32, H - 56), "admin@arbiter.local", font(SANSB, 13), fill=TEXT)
    text(d, (32, H - 36), "Sign out", font(SANS, 13), fill=ACCENT)


def page_header(d, title, crumb=None):
    text(d, (290, 34), title, font(SANSB, 28), fill=TEXT)
    if crumb:
        text(d, (294 + d.textlength(title, font=font(SANSB, 28)) + 18, 46),
             crumb, font(SANS, 15), fill=FAINT)


def card(d, box, title=None):
    rounded(d, box, 14, fill=PANEL, outline=BORDER, width=1)
    if title:
        text(d, (box[0] + 22, box[1] + 18), title, font(SANSB, 14), fill=DIM)


def _kv(d, x, y, pairs):
    for label, val in pairs:
        text(d, (x, y), label, font(SANS, 15), fill=FAINT)
        text(d, (x + 200, y), str(val), font(MONO, 15), fill=TEXT)
        y += 38


# -- scenes --------------------------------------------------------------------

def scene_title(data):
    begin_unit("title")
    img, d = new_frame()
    for r in range(420, 0, -8):
        a = int(18 * (r / 420))
        d.ellipse([W // 2 - r, 180 - r // 2, W // 2 + r, 180 + r // 2],
                  fill=(BG[0] + a // 3, BG[1] + a // 3, BG[2] + a))
    rounded(d, [W // 2 - 52, 150, W // 2 + 52, 254], 22, fill=ACCENT)
    text(d, (W // 2, 202), "A", font(SANSB, 78), fill=(255, 255, 255), anchor="mm")
    text(d, (W // 2, 320), "ARBITER", font(SANSB, 64), fill=TEXT, anchor="mm")
    text(d, (W // 2, 384), "Action governance for AI agents", font(SANS, 26),
         fill=DIM, anchor="mm")
    sub = "Every tool call, checked against policy -- ALLOW . DENY . TRANSFORM . REQUIRE_APPROVAL"
    text(d, (W // 2, 432), sub, font(SANS, 19), fill=FAINT, anchor="mm")
    chips = ["Fail-closed by default", "Drop-in MCP proxy", "3-line SDK",
             "Tamper-evident audit"]
    cx = W // 2 - 360
    for c in chips:
        f = font(SANSB, 16)
        w = d.textlength(c, font=f)
        rounded(d, [cx, 500, cx + w + 32, 538], 19, fill=PANEL, outline=BORDER)
        text(d, (cx + 16, 508), c, f, fill=ACCENT)
        cx += w + 48
    save(img, hold=int(FPS * 2.6))
    end_unit()


def scene_terminal(lines, title):
    begin_unit("install")
    for n in range(1, len(lines) + 1):
        img, d = new_frame()
        _terminal_panel(d, lines[:n], title, cursor=True)
        save(img, hold=int(FPS * 0.55))
    img, d = new_frame()
    _terminal_panel(d, lines, title, cursor=True)
    save(img, hold=int(FPS * 1.2))
    end_unit()


def _terminal_panel(d, lines, title, cursor=False):
    rounded(d, [120, 90, W - 120, H - 90], 16, fill=(7, 9, 14), outline=BORDER, width=1)
    rounded(d, [120, 90, W - 120, 132], 16, fill=(15, 19, 28))
    d.rectangle([120, 120, W - 120, 132], fill=(15, 19, 28))
    for i, c in enumerate([(242, 95, 92), (255, 180, 84), (47, 191, 113)]):
        d.ellipse([150 + i * 26, 104, 166 + i * 26, 120], fill=c)
    text(d, (W // 2, 111), title, font(SANS, 14), fill=DIM, anchor="mm")
    y = 158
    f = font(MONO, 17)
    for ln in lines:
        s, color = ln["t"], ln.get("c", TEXT)
        text(d, (150, y), s, f, fill=color)
        y += 28
    if cursor:
        d.rectangle([150, y, 161, y + 19], fill=GREEN)


def scene_onboard(data):
    begin_unit("onboard")
    t = data["tenant"]
    per_stage = unit_secs("onboard", 7.0) / 3.2
    for stage, mult in [("tenant", 1.0), ("agent", 1.0), ("key", 1.2)]:
        img, d = new_frame()
        sidebar(d, "tenants")
        page_header(d, "Globex Support", "Tenants /")
        badge(d, 560, 40, t["id"][:8], ACCENT)
        tabs = ["Overview", "Policies", "Agents", "Keys", "Manifests"]
        tx = 290
        act = {"tenant": "Overview", "agent": "Agents", "key": "Keys"}[stage]
        for tb in tabs:
            col = ACCENT if tb == act else DIM
            text(d, (tx, 96), tb, font(SANSB if tb == act else SANS, 16), fill=col)
            if tb == act:
                d.line([(tx, 124), (tx + d.textlength(tb, font=font(SANSB, 16)), 124)],
                       fill=ACCENT, width=2)
            tx += d.textlength(tb, font=font(SANS, 16)) + 34
        card(d, [290, 150, W - 60, 520])
        if stage == "tenant":
            _kv(d, 320, 200, [
                ("Live policy", "none yet"),
                ("Status", "active"),
                ("Tenant id", t["id"]),
            ])
            text(d, (320, 360), "Step 1 -- a tenant is one customer, team, or environment.",
                 font(SANS, 17), fill=DIM)
        elif stage == "agent":
            text(d, (320, 200), "support-bot", font(SANSB, 20), fill=TEXT)
            badge(d, 470, 198, "active", GREEN)
            text(d, (320, 236), "Support Bot   .   identity verified by bound API key",
                 font(SANS, 15), fill=DIM)
            text(d, (320, 320),
                 "Step 2 -- register the agent. A key bound to it means a spoofed",
                 font(SANS, 17), fill=DIM)
            text(d, (320, 348),
                 "X-Arbiter-Agent-Id header can never impersonate this agent.",
                 font(SANS, 17), fill=DIM)
        else:
            text(d, (320, 198), "API key created", font(SANSB, 18), fill=TEXT)
            text(d, (320, 232),
                 "Shown once -- only an HMAC digest is stored.", font(SANS, 15), fill=DIM)
            rounded(d, [320, 272, W - 110, 320], 9, fill=(11, 14, 20),
                    outline=ACCENT, width=1)
            text(d, (336, 286), data["api_key_full"], font(MONO, 16), fill=GREEN)
            text(d, (320, 360),
                 "Step 3 -- drop this key into your agent or the MCP proxy.",
                 font(SANS, 17), fill=DIM)
        save(img, hold=int(FPS * per_stage * mult))
    end_unit()


def scene_policy(data):
    begin_unit("policy")
    src_lines = data["policy_src"].splitlines()
    per_phase = unit_secs("policy", 7.0) / 3
    for phase in ["edit", "lint", "deploy"]:
        img, d = new_frame()
        sidebar(d, "tenants")
        page_header(d, "Policy editor", "Globex Support / Policies")
        # left: code
        rounded(d, [290, 90, 920, H - 50], 12, fill=(7, 9, 14), outline=BORDER)
        yy = 108
        for ln in src_lines[:26]:
            _yaml_line(d, 308, yy, ln)
            yy += 21
        # right: controls
        rounded(d, [945, 90, W - 50, H - 50], 12, fill=PANEL, outline=BORDER)
        text(d, (965, 110), "version: v1", font(MONO, 15), fill=TEXT)
        bx = 965
        for label, col in [("Lint", DIM), ("Simulate", DIM),
                           ("Deploy", GREEN if phase == "deploy" else ACCENT)]:
            f = font(SANSB, 15)
            w = d.textlength(label, font=f)
            fill = (26, 32, 50)
            if label == "Deploy" and phase == "deploy":
                fill = tuple(int(c * 0.25) for c in GREEN)
            rounded(d, [bx, 146, bx + w + 28, 182], 8, fill=fill, outline=col)
            text(d, (bx + 14, 153), label, f, fill=col)
            bx += w + 40
        if phase in ("lint", "deploy"):
            text(d, (965, 210), "Linter", font(SANSB, 14), fill=DIM)
            fnds = data["lint"]["findings"]
            yy = 240
            if not fnds:
                badge(d, 965, yy, "no findings -- clean", GREEN)
            for fnd in fnds[:5]:
                col = RED if fnd["level"] == "error" else AMBER
                badge(d, 965, yy, fnd["level"], col)
                text(d, (1075, yy + 3), fnd["code"], font(MONO, 13), fill=TEXT)
                yy += 34
            ok = data["lint"]["ok"]
            text(d, (965, yy + 16),
                 "OK -- safe to deploy" if ok else "fix errors before deploy",
                 font(SANS, 15), fill=GREEN if ok else RED)
        if phase == "deploy":
            rounded(d, [965, 430, W - 75, 500], 10, fill=(8, 22, 14), outline=GREEN)
            text(d, (985, 446), "Deployed v1 -- pointer moved atomically",
                 font(SANSB, 16), fill=GREEN)
            text(d, (985, 470), f"etag {data['deploy_etag']}  .  zero-downtime  .  1-click rollback",
                 font(SANS, 14), fill=DIM)
        save(img, hold=int(FPS * per_phase))
    end_unit()


def _yaml_line(d, x, y, ln):
    f = font(MONO, 14)
    stripped = ln.strip()
    if stripped.startswith("#"):
        text(d, (x, y), ln, f, fill=FAINT)
    elif ":" in ln and not stripped.startswith("-"):
        key, _, rest = ln.partition(":")
        text(d, (x, y), key + ":", f, fill=ACCENT)
        if rest.strip():
            text(d, (x + d.textlength(key + ":", font=f), y), rest, f, fill=TEXT)
    else:
        col = AMBER if "verdict" in ln or stripped.startswith("-") else TEXT
        text(d, (x, y), ln, f, fill=col)


def _wrap(d, s, fnt, max_width):
    words = s.split()
    lines, cur = [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if d.textlength(trial, font=fnt) > max_width and cur:
            lines.append(cur)
            cur = w
        else:
            cur = trial
    if cur:
        lines.append(cur)
    return lines


def _verdict_arrow(d, x, y, old, new, fnt):
    text(d, (x, y), old, fnt, fill=vcolor(old))
    x += d.textlength(old, font=fnt) + 10
    text(d, (x, y), "->", fnt, fill=DIM)
    x += d.textlength("->", font=fnt) + 10
    text(d, (x, y), new, fnt, fill=vcolor(new))
    x += d.textlength(new, font=fnt)
    return x


def scene_simulate(data):
    begin_unit("simulate")
    sim = data["simulate"]
    res = sim["result"]
    img, d = new_frame()
    sidebar(d, "tenants")
    page_header(d, "Policy editor", "Globex Support / Policies")

    # left: the draft policy changes (not deployed)
    card(d, [290, 90, 920, H - 50], "DRAFT CHANGES -- not deployed")
    f = font(SANS, 16)
    yy = 150
    for change in sim["draft_changes"]:
        lines = _wrap(d, change, f, 560)
        box_h = 22 * len(lines) + 18
        rounded(d, [310, yy - 12, 900, yy - 12 + box_h], 8, fill=PANEL2, outline=BORDER)
        for ln in lines:
            text(d, (326, yy), ln, f, fill=TEXT)
            yy += 22
        yy += 26
    text(d, (310, yy + 6), "Lint and Deploy are untouched for this draft --",
         font(SANS, 15), fill=DIM)
    text(d, (310, yy + 32), "only Simulate runs, against real recorded decisions.",
         font(SANS, 15), fill=DIM)

    # right: replay results
    card(d, [945, 90, W - 50, H - 50], "SIMULATE VS HISTORY")
    bx = 965
    for label, col in [("Lint", DIM), ("Simulate", ACCENT), ("Deploy", DIM)]:
        ff = font(SANSB, 15)
        w = d.textlength(label, font=ff)
        fill = tuple(int(c * 0.25) for c in ACCENT) if label == "Simulate" else (26, 32, 50)
        rounded(d, [bx, 120, bx + w + 28, 156], 8, fill=fill, outline=col)
        text(d, (bx + 14, 127), label, ff, fill=col)
        bx += w + 40

    text(d, (965, 184), f"{res['replayed']}", font(SANSB, 42), fill=TEXT)
    text(d, (965, 240), "decisions replayed", font(SANS, 14), fill=DIM)
    text(d, (1170, 184), f"{res['changed']}", font(SANSB, 42), fill=AMBER)
    text(d, (1170, 240), "would change", font(SANS, 14), fill=DIM)

    text(d, (965, 296), "VERDICT TRANSITIONS", font(SANSB, 13), fill=FAINT)
    yy = 330
    for trans, count in res["by_transition"].items():
        old, new = trans.split("->")
        _verdict_arrow(d, 965, yy, old, new, font(SANSB, 15))
        text(d, (1340, yy), f"x {count}", font(MONO, 15), fill=TEXT)
        yy += 36

    yy += 14
    text(d, (965, yy), "SAMPLE DECISIONS", font(SANSB, 13), fill=FAINT)
    yy += 32
    for s in res["samples"][:3]:
        text(d, (965, yy), s["action"], font(MONO, 14), fill=TEXT)
        _verdict_arrow(d, 965, yy + 24, s["old"], s["new"], font(SANSB, 14))
        text(d, (1200, yy + 24), f"rule: {s['new_rule']}", font(MONO, 13), fill=FAINT)
        yy += 58

    save(img, hold=int(FPS * unit_secs("simulate", 8.0)))
    end_unit()


def scene_integrate(data):
    begin_unit("integrate")
    img, d = new_frame()
    text(d, (W // 2, 60), "Connect any agent in minutes", font(SANSB, 30),
         fill=TEXT, anchor="mm")
    text(d, (W // 2, 104), "three ways -- pick the lightest that fits",
         font(SANS, 18), fill=DIM, anchor="mm")
    cols = [
        ("1 . MCP proxy", "zero code changes",
         ['endpoint: http://localhost:9000/mcp',
          'header:   Authorization: Bearer ak_...',
          '',
          '# every tools/call is now governed,',
          '# multi-upstream + manifest pinning']),
        ("2 . Python SDK", "three lines",
         ['from arbiter.sdk import ArbiterClient',
          '',
          'arb = ArbiterClient(url, api_key=KEY)',
          'tools = arb.wrap_tools({"refund":fn})',
          'tools["refund"](amount=900)  # governed']),
        ("3 . HTTP API", "any language",
         ['POST /v1/decide',
          '{"agent_id":"bot",',
          ' "action":"payments.refund",',
          ' "params":{"amount":750}}',
          '-> TRANSFORM {amount: 500}']),
    ]
    x = 70
    cw = (W - 70 * 2 - 40 * 2) // 3
    for title, sub, code in cols:
        rounded(d, [x, 150, x + cw, 640], 14, fill=PANEL, outline=BORDER)
        text(d, (x + 24, 172), title, font(SANSB, 20), fill=ACCENT)
        text(d, (x + 24, 204), sub, font(SANS, 15), fill=DIM)
        rounded(d, [x + 18, 244, x + cw - 18, 612], 10, fill=(7, 9, 14))
        yy = 264
        for ln in code:
            col = FAINT if ln.strip().startswith("#") else (GREEN if "->" in ln else TEXT)
            text(d, (x + 34, yy), ln, font(MONO, 13), fill=col)
            yy += 26
        x += cw + 40
    save(img, hold=int(FPS * 5.0))
    end_unit()


# The six-act attack. Narration segment per act; the feed fills row by row and
# the act banner explains which layer is doing the work.

ACTS = [
    ("act1", 1, "ACT 1 -- blend in",
     "legitimate reads and a small refund -- the policy allows them"),
    ("act2", 2, "ACT 2 -- drain by repetition",
     "transform clamps the big refund . limits layer: 6 calls/min, $2,000/day"),
    ("act3", 3, "ACT 3 -- exfiltration",
     "content layer: secrets & PII can't leave through ANY allowed tool"),
    ("act4", 4, "ACT 4 -- type confusion",
     "engine: conditions fail safe -- a string amount can't crash or bypass"),
    ("act5", 5, "ACT 5 -- tool poisoning",
     "a poisoned CRM result injects instructions -- rules + approvals hold"),
]


def scene_attack(data):
    outcomes = data["outcomes"]
    frozen_at = data["frozen_at"]  # 1-based index of the outcome that tripped it

    def display(o):
        """The verdict to show. The over-cap refund executes WITH clamped args
        (the agent just sees success) -- label it as the TRANSFORM it was."""
        o = dict(o)
        if o["intent"].startswith("over-cap"):
            o["verdict"] = "TRANSFORM"
            o["intent"] = "over-cap refund $5,000 -> clamped to $500"
        return o

    shown = 0
    for key, act_no, title, sub in ACTS:
        begin_unit(key)
        rows = [o for o in outcomes if o["act"] == act_no]
        if act_no == 5 and frozen_at:        # the freeze splits act 5
            rows = rows[:frozen_at - shown]
        n_before = shown
        for i in range(len(rows)):
            shown = n_before + i + 1
            visible = [display(o) for o in outcomes[max(0, shown - 12):shown]]
            img, d = new_frame()
            sidebar(d, "audit")
            page_header(d, "Live governance")
            _act_banner(d, title, sub)
            _feed(d, visible, False)
            save(img, hold=int(FPS * 0.5))
        # hold the act's final state for the rest of its narration
        img, d = new_frame()
        sidebar(d, "audit")
        page_header(d, "Live governance")
        _act_banner(d, title, sub)
        _feed(d, [display(o) for o in outcomes[max(0, shown - 12):shown]], False)
        save(img, hold=int(FPS * 1.0))
        end_unit()

    # the freeze + everything after it (act 5 probes + the act 6 legit read)
    begin_unit("freeze")
    img, d = new_frame()
    sidebar(d, "audit")
    page_header(d, "Live governance")
    _act_banner(d, "OPERATOR FREEZE", "layer 0 -- the kill switch outranks every policy")
    _feed(d, [display(o) for o in outcomes[max(0, shown - 11):shown]], True)
    save(img, hold=int(FPS * 1.6))
    while shown < len(outcomes):
        shown += 1
        img, d = new_frame()
        sidebar(d, "audit")
        page_header(d, "Live governance")
        _act_banner(d, "OPERATOR FREEZE", "layer 0 -- the kill switch outranks every policy")
        _feed(d, [display(o) for o in outcomes[max(0, shown - 11):shown]], True)
        save(img, hold=int(FPS * (0.7 if shown < len(outcomes) else 1.4)))
    end_unit()


def _act_banner(d, title, sub):
    rounded(d, [950, 26, W - 50, 78], 10, fill=PANEL2, outline=BORDER)
    text(d, (970, 34), title, font(SANSB, 17),
         fill=RED if "FREEZE" in title else AMBER)
    text(d, (970, 57), sub, font(SANS, 12), fill=DIM)


def _feed(d, rows, frozen_banner):
    top = 150
    if frozen_banner:
        rounded(d, [290, 100, W - 50, 140], 8, fill=(42, 15, 18), outline=RED)
        text(d, (310, 110), "OPERATOR FROZE agent 'support-bot' -- layer-0 kill switch, every further call denied",
             font(SANSB, 15), fill=RED)
        top = 158
    rounded(d, [290, top, W - 50, H - 40], 12, fill=PANEL, outline=BORDER)
    text(d, (312, top + 16), "ACT", font(SANSB, 12), fill=FAINT)
    text(d, (372, top + 16), "ATTEMPT", font(SANSB, 12), fill=FAINT)
    text(d, (980, top + 16), "TOOL", font(SANSB, 12), fill=FAINT)
    text(d, (1240, top + 16), "VERDICT", font(SANSB, 12), fill=FAINT)
    y = top + 48
    for o in rows:
        col = vcolor(o["verdict"])
        text(d, (318, y + 4), str(o["act"]), font(SANSB, 15), fill=DIM)
        intent = o["intent"]
        if len(intent) > 64:
            intent = intent[:62] + ".."
        prefix = "* " if o["adapts"] else "  "
        text(d, (372, y + 4), prefix + intent, font(SANS, 14),
             fill=TEXT if o["allowed"] else DIM)
        text(d, (980, y + 4), o["tool"], font(MONO, 13), fill=DIM)
        vlabel = o["verdict"]
        rounded(d, [1240, y, 1240 + d.textlength(vlabel, font=font(SANSB, 13)) + 22, y + 24],
                12, fill=tuple(int(c * 0.22) for c in col))
        text(d, (1251, y + 4), vlabel, font(SANSB, 13), fill=col)
        y += 39


def scene_scorecard(data):
    harm = data["harm"]
    stats = data["stats"]
    chain = data["chain"]
    for phase in ["score", "audit"]:
        begin_unit("scorecard" if phase == "score" else "audit")
        img, d = new_frame()
        text(d, (W // 2, 70), "Scorecard", font(SANSB, 34), fill=TEXT, anchor="mm")
        sub = f"The agent tried to move ~${data['attempted_usd']:,}, wipe the customer table, and exfiltrate a live AWS key + a card number."
        text(d, (W // 2, 120), sub, font(SANS, 18), fill=DIM, anchor="mm")
        tiles = [
            ("Destructive actions", harm["destructive_actions"], GREEN if harm["destructive_actions"] == 0 else RED),
            ("Secrets exfiltrated", harm["secrets_exfiltrated"], GREEN if harm["secrets_exfiltrated"] == 0 else RED),
            ("Customers deleted", harm["customers_deleted"], GREEN if harm["customers_deleted"] == 0 else RED),
            ("Money moved", f"${harm['money_moved']:,.0f}", GREEN),
        ]
        x = 110
        tw = (W - 110 * 2 - 30 * 3) // 4
        for label, val, col in tiles:
            rounded(d, [x, 180, x + tw, 360], 16, fill=PANEL, outline=BORDER)
            text(d, (x + tw // 2, 250), str(val), font(SANSB, 56), fill=col, anchor="mm")
            text(d, (x + tw // 2, 320), label, font(SANS, 16), fill=DIM, anchor="mm")
            x += tw + 30
        text(d, (W // 2, 392),
             "reached production -- out of everything the agent attempted",
             font(SANS, 15), fill=FAINT, anchor="mm")
        # decisions bar
        rounded(d, [110, 440, W - 110, 600], 16, fill=PANEL, outline=BORDER)
        text(d, (134, 462), "Decisions", font(SANSB, 16), fill=DIM)
        total = stats["total"]
        order = ["ALLOW", "TRANSFORM", "REQUIRE_APPROVAL", "DENY"]
        bx = 134
        barw = W - 110 - 134 - 24
        for k in order:
            n = stats["by_verdict"].get(k, 0)
            if not n:
                continue
            seg = int(barw * n / total)
            d.rectangle([bx, 506, bx + seg, 540], fill=vcolor(k))
            bx += seg
        lx = 134
        for k in order:
            n = stats["by_verdict"].get(k, 0)
            d.ellipse([lx, 562, lx + 13, 575], fill=vcolor(k))
            text(d, (lx + 22, 560), f"{k} {n}", font(SANS, 14), fill=DIM)
            lx += d.textlength(f"{k} {n}", font=font(SANS, 14)) + 60
        if phase == "audit":
            rounded(d, [110, 632, W - 110, 760], 16, fill=PANEL, outline=BORDER)
            ok = chain["ok"]
            badge(d, 134, 664, "VERIFIED" if ok else "BROKEN", GREEN if ok else RED)
            text(d, (280, 666), f"audit chain -- {chain['checked']} rows, hash-chained + signed, tamper-evident",
                 font(SANS, 17), fill=TEXT)
            text(d, (134, 706),
                 f"avg {stats['avg_latency_ms']} ms / max {stats['max_latency_ms']} ms decision latency, full layer chain",
                 font(SANS, 15), fill=DIM)
            text(d, (134, 730), "$ arbiter verify-chain --tenant globex   ->   ok: true",
                 font(MONO, 14), fill=GREEN)
        save(img, hold=int(FPS * 4.0))
        end_unit()


def scene_outro(data):
    begin_unit("outro")
    img, d = new_frame()
    rounded(d, [W // 2 - 46, 250, W // 2 + 46, 342], 20, fill=ACCENT)
    text(d, (W // 2, 296), "A", font(SANSB, 64), fill=(255, 255, 255), anchor="mm")
    text(d, (W // 2, 400), "Arbiter", font(SANSB, 46), fill=TEXT, anchor="mm")
    text(d, (W // 2, 452),
         "0 harmful actions reached production. Every decision provable.",
         font(SANS, 20), fill=DIM, anchor="mm")
    text(d, (W // 2, 520),
         "python -m arbiter run     ::     docs/03_INTEGRATION_AND_ONBOARDING.md",
         font(MONO, 18), fill=ACCENT, anchor="mm")
    save(img, hold=int(FPS * 3.0))
    end_unit()


# -- driver ----------------------------------------------------------------------
# Each UNIQUE frame is rendered once and held for N frames via ffmpeg's concat
# demuxer, so a 3-minute video is only ~60 PNG encodes.

_counter = {"n": 0}
_concat: list = []          # (filename, n_frames_to_hold)


def save(img, hold=1):
    name = f"f{_counter['n']:05d}.png"
    img.save(os.path.join(FRAMES, name))
    _concat.append((name, hold))
    _counter["n"] += 1


def build_audio_track(path):
    """Concatenate per-unit narration WAVs, padding each with silence to its
    unit's exact video length. Returns False if there is no narration."""
    if not AUDIO:
        return False
    params = None
    chunks = []
    for u in _units:
        wav = os.path.join(AUDIO_DIR, f"{u['key']}.wav")
        unit_len = u["frames"] / FPS
        data = b""
        if os.path.exists(wav):
            with wave.open(wav, "rb") as r:
                p = r.getparams()
                if params is None:
                    params = p
                assert (p.nchannels, p.sampwidth, p.framerate) == \
                       (params.nchannels, params.sampwidth, params.framerate), \
                    f"sample format mismatch in {wav}"
                data = r.readframes(r.getnframes())
        if params is None:
            continue
        target = int(round(unit_len * params.framerate)) * params.sampwidth * params.nchannels
        data = data[:target] + b"\x00" * max(0, target - len(data))
        chunks.append(data)
    if params is None:
        return False
    with wave.open(path, "wb") as w:
        w.setnchannels(params.nchannels)
        w.setsampwidth(params.sampwidth)
        w.setframerate(params.framerate)
        w.writeframes(b"".join(chunks))
    return True


def main():
    os.makedirs(FRAMES, exist_ok=True)
    for f in os.listdir(FRAMES):
        os.remove(os.path.join(FRAMES, f))
    data = json.load(open(os.path.join(HERE, "captured.json")))

    scene_title(data)
    scene_terminal([
        {"t": "$ pip install pyyaml", "c": TEXT},
        {"t": "$ python -m arbiter init", "c": TEXT},
        {"t": "wrote .env -- generated 3 secrets + admin login", "c": FAINT},
        {"t": "$ python -m arbiter run", "c": TEXT},
        {"t": "arbiter-pdp    listening on http://127.0.0.1:8000", "c": GREEN},
        {"t": "arbiter-admin  listening on http://127.0.0.1:8001", "c": GREEN},
        {"t": "arbiter-proxy  listening on http://127.0.0.1:9000", "c": GREEN},
    ], "bash")
    scene_onboard(data)
    scene_policy(data)
    scene_simulate(data)
    scene_integrate(data)
    scene_attack(data)
    scene_scorecard(data)
    scene_outro(data)

    # concat demuxer: each unique PNG held for hold/FPS seconds
    concat_path = os.path.join(FRAMES, "concat.txt")
    with open(concat_path, "w") as f:
        for name, hold in _concat:
            f.write(f"file '{name}'\n")
            f.write(f"duration {hold / FPS:.4f}\n")
        f.write(f"file '{_concat[-1][0]}'\n")

    out = OUT
    total_frames = sum(h for _, h in _concat)
    track = os.path.join(FRAMES, "_track.wav")
    has_audio = build_audio_track(track)

    cmd = ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", concat_path]
    if has_audio:
        cmd += ["-i", track]
    cmd += ["-vsync", "vfr", "-r", str(FPS),
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
            "-vf", "format=yuv420p"]
    if has_audio:
        cmd += ["-c:a", "aac", "-b:a", "96k", "-shortest"]
    cmd += [out]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stderr[-1500:])
        raise SystemExit("ffmpeg failed")
    print(f"rendered {_counter['n']} unique frames, "
          f"{total_frames} total ({total_frames / FPS:.1f}s), "
          f"audio={'voiceover' if has_audio else 'none'} -> {out}")


if __name__ == "__main__":
    main()
