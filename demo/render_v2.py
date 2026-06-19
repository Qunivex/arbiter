"""Render the v2 demo video from captured_v2.json - human captions, no audio.

Differences from render.py (video only; engine/policy logic untouched):
  * API key shown only as ak_xxxxxxxxxxxxxx (never the real key).
  * Policy editor is a SEALED / encrypted document - lock + "POLICY SEALED" +
    cipher text, so viewers can't tell what the policy is.
  * A new Approvals scene shows a real human-in-the-loop review: one request
    approved, one denied, side by side.
  * No infrastructure shown (no ports, no database, no proxy/gateway, no
    "connect via SDK/HTTP" plumbing). The connect scene is value, not wiring.
  * Captions are warm and human, burned into a bottom bar. No voiceover, no
    music. Scene lengths come from caption reading time (demo/narration_v2.py).

    python demo/capture_v2.py     # once -> captured_v2.json
    python demo/render_v2.py      # -> demo/arbiter_demo_v2.mp4
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFont

from narration_v2 import CUES

HERE = os.path.dirname(os.path.abspath(__file__))
FRAMES = os.environ.get("ARBITER_DEMO_FRAMES", os.path.join(tempfile.gettempdir(), "arbiter_frames_v2"))
OUT = os.environ.get("ARBITER_DEMO_OUT", os.path.join(HERE, "arbiter_demo_v2.mp4"))
W, H, FPS = 1600, 900, 24
CAPBAR = 150                      # bottom caption band (px), added by ffmpeg

# caption reading speed (no audio): seconds a cue stays on screen
SEC_PER_WORD = 0.40
MIN_CUE = 2.0


def cue_secs(t: str) -> float:
    return max(MIN_CUE, len(t.split()) * SEC_PER_WORD + 0.6)


CUE_MAP = {k: v for k, v in CUES}
CUE_SECS = {k: sum(cue_secs(c) for c in v) for k, v in CUES}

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
    rounded(d, [x, y, x + w + 22, y + 26], 13, fill=tuple(int(c * 0.22) for c in color))
    text(d, (x + 11, y + 4), label, f, fill=color)
    return w + 30


def draw_lock(d, cx, cy, s, color):
    """A small padlock centered at (cx, cy), roughly 2*s wide."""
    body = [cx - s, cy - s * 0.2, cx + s, cy + s * 1.1]
    d.arc([cx - s * 0.62, cy - s * 1.25, cx + s * 0.62, cy + s * 0.15],
          start=180, end=360, fill=color, width=max(2, int(s * 0.28)))
    rounded(d, body, int(s * 0.28), fill=color)
    d.ellipse([cx - s * 0.18, cy + s * 0.25, cx + s * 0.18, cy + s * 0.6], fill=BG)


def unit_secs(key, default):
    return CUE_SECS.get(key, default)


_units: list[dict] = []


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


# -- chrome --------------------------------------------------------------------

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
    text(d, (W // 2, 384), "A safety layer for AI agents", font(SANS, 26),
         fill=DIM, anchor="mm")
    sub = "Every action checked against your rules  --  allow . block . fix . ask a human"
    text(d, (W // 2, 432), sub, font(SANS, 19), fill=FAINT, anchor="mm")
    chips = ["Safe by default", "Human in the loop", "Full audit trail", "Sub-millisecond"]
    cx = W // 2 - 330
    for c in chips:
        f = font(SANSB, 16)
        w = d.textlength(c, font=f)
        rounded(d, [cx, 500, cx + w + 32, 538], 19, fill=PANEL, outline=BORDER)
        text(d, (cx + 16, 508), c, f, fill=ACCENT)
        cx += w + 44
    save(img, hold=int(FPS * 2.6))
    end_unit()


def scene_terminal(data):
    lines = [
        {"t": "$ arbiter init", "c": TEXT},
        {"t": "  workspace ready  --  keys and admin login generated", "c": FAINT},
        {"t": "$ arbiter run", "c": TEXT},
        {"t": "  Arbiter is live.", "c": GREEN},
        {"t": "  policy checks      online", "c": GREEN},
        {"t": "  admin console      online", "c": GREEN},
        {"t": "  governing every action from the first request.", "c": DIM},
    ]
    begin_unit("install")
    for n in range(1, len(lines) + 1):
        img, d = new_frame()
        _terminal_panel(d, lines[:n], "bash", cursor=True)
        save(img, hold=int(FPS * 0.55))
    img, d = new_frame()
    _terminal_panel(d, lines, "bash", cursor=True)
    save(img, hold=int(FPS * 1.2))
    end_unit()


def _terminal_panel(d, lines, title, cursor=False):
    rounded(d, [120, 90, W - 120, H - 90], 16, fill=(7, 9, 14), outline=BORDER, width=1)
    rounded(d, [120, 90, W - 120, 132], 16, fill=(15, 19, 28))
    d.rectangle([120, 120, W - 120, 132], fill=(15, 19, 28))
    for i, c in enumerate([(242, 95, 92), (255, 180, 84), (47, 191, 113)]):
        d.ellipse([150 + i * 26, 104, 166 + i * 26, 120], fill=c)
    text(d, (W // 2, 111), title, font(SANS, 14), fill=DIM, anchor="mm")
    y = 168
    f = font(MONO, 18)
    for ln in lines:
        text(d, (152, y), ln["t"], f, fill=ln.get("c", TEXT))
        y += 34
    if cursor:
        d.rectangle([152, y, 164, y + 20], fill=GREEN)


def scene_onboard(data):
    begin_unit("onboard")
    t = data["tenant"]
    _oc = CUE_MAP.get("onboard", [])
    _od = {"tenant": sum(cue_secs(c) for c in _oc[0:1]),
           "agent": sum(cue_secs(c) for c in _oc[1:2]),
           "key": sum(cue_secs(c) for c in _oc[2:])}
    for stage in ["tenant", "agent", "key"]:
        img, d = new_frame()
        sidebar(d, "tenants")
        page_header(d, "Globex Support", "Workspace /")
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
                ("Live policy", "active"),
                ("Status", "protected"),
                ("Workspace", "Globex Support"),
            ])
            text(d, (320, 360), "Step 1  --  a workspace is one customer, team, or environment.",
                 font(SANS, 17), fill=DIM)
        elif stage == "agent":
            text(d, (320, 200), "support-bot", font(SANSB, 20), fill=TEXT)
            badge(d, 470, 198, "active", GREEN)
            text(d, (320, 236), "Support Bot   .   identity verified by its own key",
                 font(SANS, 15), fill=DIM)
            text(d, (320, 320),
                 "Step 2  --  add the agent. Its key is bound to it, so nothing else",
                 font(SANS, 17), fill=DIM)
            text(d, (320, 348),
                 "can borrow its name or act on its behalf.",
                 font(SANS, 17), fill=DIM)
        else:
            text(d, (320, 198), "API key created", font(SANSB, 18), fill=TEXT)
            text(d, (320, 232),
                 "Shown once  --  only a secure fingerprint is kept.", font(SANS, 15), fill=DIM)
            rounded(d, [320, 272, W - 110, 320], 9, fill=(11, 14, 20),
                    outline=ACCENT, width=1)
            text(d, (336, 286), "ak_xxxxxxxxxxxxxx", font(MONO, 18), fill=GREEN)
            badge(d, 690, 282, "copied", GREEN)
            text(d, (320, 360),
                 "Step 3  --  hand this key to your agent. That's the whole setup.",
                 font(SANS, 17), fill=DIM)
        save(img, hold=int(FPS * max(2.5, _od[stage])))
    end_unit()


def _sealed_body(d, box, seed):
    """Render the policy as an encrypted-looking blob: dim cipher rows under a
    centered seal. No readable policy content - by design, for the video only."""
    x0, y0, x1, y1 = box
    rounded(d, box, 12, fill=(7, 9, 14), outline=BORDER)
    # header strip
    text(d, (x0 + 22, y0 + 16), "policy.sealed", font(MONO, 15), fill=DIM)
    text(d, (x0 + 22, y0 + 40), f"{data_rule_count()} rules  .  contents hidden in this view",
         font(SANS, 13), fill=FAINT)
    d.line([(x0 + 16, y0 + 70), (x1 - 16, y0 + 70)], fill=BORDER, width=1)
    # cipher rows
    digest = hashlib.sha256(str(seed).encode()).hexdigest()
    pool = digest * 60
    widths = [7, 5, 6, 4, 7, 5, 6, 3, 7, 6, 4, 6, 5, 7, 4, 6, 5, 6, 7, 4, 6, 5]
    fm = font(MONO, 14)
    yy = y0 + 90
    i = 0
    r = 0
    while yy < y1 - 26:
        groups = widths[r % len(widths)]
        parts = []
        for _g in range(groups):
            parts.append(pool[i:i + 4])
            i = (i + 4) % (len(pool) - 8)
        indent = (r * 7) % 4 * 8
        text(d, (x0 + 24 + indent, yy), "  ".join(parts), fm, fill=(58, 66, 86))
        yy += 22
        r += 1
    # centered seal
    cx = (x0 + x1) // 2
    cy = (y0 + y1) // 2 + 10
    rounded(d, [cx - 150, cy - 52, cx + 150, cy + 58], 16, fill=PANEL2, outline=ACCENT, width=2)
    draw_lock(d, cx, cy - 16, 17, ACCENT)
    text(d, (cx, cy + 18), "POLICY SEALED", font(SANSB, 20), fill=TEXT, anchor="mm")
    text(d, (cx, cy + 42), "rules hidden for this recording", font(SANS, 13), fill=DIM, anchor="mm")


_RULE_COUNT = {"n": 9}


def data_rule_count():
    return _RULE_COUNT["n"]


def scene_policy(data):
    begin_unit("policy")
    _RULE_COUNT["n"] = data.get("rule_count", 9)
    per_phase = unit_secs("policy", 7.0) / 3
    for phase in ["edit", "lint", "deploy"]:
        img, d = new_frame()
        sidebar(d, "tenants")
        page_header(d, "Policy editor", "Globex Support / Policies")
        _sealed_body(d, [290, 90, 920, H - 50], seed=data.get("deploy_etag", "seal"))
        # right: controls (status only - never the policy contents)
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
            text(d, (965, 210), "Checks", font(SANSB, 14), fill=DIM)
            fnds = data["lint"]["findings"]
            yy = 240
            if not fnds:
                badge(d, 965, yy, "no problems  --  clean", GREEN)
            for fnd in fnds[:5]:
                col = RED if fnd["level"] == "error" else AMBER
                badge(d, 965, yy, fnd["level"], col)
                text(d, (1075, yy + 3), fnd["code"], font(MONO, 13), fill=TEXT)
                yy += 34
            ok = data["lint"]["ok"]
            text(d, (965, yy + 16),
                 "OK  --  safe to go live" if ok else "fix errors first",
                 font(SANS, 15), fill=GREEN if ok else RED)
        if phase == "deploy":
            rounded(d, [965, 430, W - 75, 500], 10, fill=(8, 22, 14), outline=GREEN)
            text(d, (985, 446), "Live  --  the new rules took effect instantly",
                 font(SANSB, 16), fill=GREEN)
            text(d, (985, 470), "zero downtime   .   one-click undo",
                 font(SANS, 14), fill=DIM)
        save(img, hold=int(FPS * per_phase))
    end_unit()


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
    card(d, [290, 90, 920, H - 50], "DRAFT CHANGE  --  not live")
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
    text(d, (310, yy + 6), "Nothing is deployed here  --", font(SANS, 15), fill=DIM)
    text(d, (310, yy + 32), "this only replays against real recorded decisions.",
         font(SANS, 15), fill=DIM)
    card(d, [945, 90, W - 50, H - 50], "WHAT WOULD CHANGE")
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
    text(d, (965, 296), "HOW THEY'D CHANGE", font(SANSB, 13), fill=FAINT)
    yy = 330
    for trans, count in res["by_transition"].items():
        old, new = trans.split("->")
        _verdict_arrow(d, 965, yy, old, new, font(SANSB, 15))
        text(d, (1340, yy), f"x {count}", font(MONO, 15), fill=TEXT)
        yy += 36
    save(img, hold=int(FPS * unit_secs("simulate", 8.0)))
    end_unit()


def _approval_card(d, box, req, resolved):
    x0, y0, x1, y1 = box
    approve = req["decision"] == "approved"
    accent = GREEN if approve else RED
    rounded(d, box, 14, fill=PANEL, outline=BORDER, width=1)
    text(d, (x0 + 24, y0 + 22), req["label"], font(SANSB, 20), fill=TEXT)
    text(d, (x0 + 24, y0 + 54), f"from  {req.get('agent', 'billing-bot')}",
         font(SANS, 14), fill=FAINT)
    if resolved:
        badge(d, x1 - 150, y0 + 24, "APPROVED" if approve else "DENIED", accent)
    else:
        badge(d, x1 - 168, y0 + 24, "PENDING REVIEW", AMBER)
    d.line([(x0 + 20, y0 + 86), (x1 - 20, y0 + 86)], fill=BORDER, width=1)
    detail = (f"ACC ****0099    .    $1,200.00" if req["action"] == "payments.payout"
              else "customer  C-204    .    irreversible")
    text(d, (x0 + 24, y0 + 104), detail, font(MONO, 15), fill=TEXT)
    rlines = _wrap(d, "why a human: " + req["reason"], font(SANS, 14), (x1 - x0) - 48)
    yy = y0 + 138
    for ln in rlines:
        text(d, (x0 + 24, yy), ln, font(SANS, 14), fill=DIM)
        yy += 22
    yy += 8
    if not resolved:
        bx = x0 + 24
        for label, col in [("Approve", GREEN), ("Deny", RED)]:
            f = font(SANSB, 15)
            w = d.textlength(label, font=f)
            rounded(d, [bx, yy, bx + w + 32, yy + 38], 9,
                    fill=tuple(int(c * 0.22) for c in col), outline=col)
            text(d, (bx + 16, yy + 8), label, f, fill=col)
            bx += w + 52
    else:
        rounded(d, [x0 + 20, yy, x1 - 20, y1 - 20], 10,
                fill=tuple(int(c * 0.16) for c in accent), outline=accent)
        verb = "Approved" if approve else "Denied"
        text(d, (x0 + 36, yy + 16), f"{verb} by {req['resolved_by']}",
             font(SANSB, 15), fill=accent)
        nlines = _wrap(d, '"' + (req.get("note") or "") + '"', font(SANS, 13), (x1 - x0) - 64)
        ny = yy + 42
        for ln in nlines:
            text(d, (x0 + 36, ny), ln, font(SANS, 13), fill=DIM)
            ny += 20
        outcome = ("executed once  --  one-time pass, then spent" if approve
                   else "blocked  --  the action never ran")
        text(d, (x0 + 36, y1 - 44), outcome, font(SANSB, 14),
             fill=accent if approve else RED)


def scene_approvals(data):
    begin_unit("approvals")
    ad = data["approvals_demo"]
    reqs = ad["requests"]
    _ac = CUE_MAP.get("approvals", [])
    _ad = {"pending": sum(cue_secs(c) for c in _ac[:3]),
           "resolved": sum(cue_secs(c) for c in _ac[3:])}
    for phase in ["pending", "resolved"]:
        img, d = new_frame()
        sidebar(d, "approvals")
        page_header(d, "Approvals", "Human in the loop")
        head = ("2 requests waiting for a person" if phase == "pending"
                else "Reviewed  --  1 approved, 1 denied")
        rounded(d, [290, 92, W - 50, 140], 10, fill=PANEL2, outline=BORDER)
        badge(d, 310, 102, "QUEUE", AMBER if phase == "pending" else ACCENT)
        text(d, (404, 106), head, font(SANSB, 17), fill=TEXT)
        cw = (W - 50 - 290 - 40) // 2
        _approval_card(d, [290, 168, 290 + cw, 612], reqs[0], phase == "resolved")
        _approval_card(d, [290 + cw + 40, 168, W - 50, 612], reqs[1], phase == "resolved")
        save(img, hold=int(FPS * max(3.0, _ad[phase])))
    end_unit()


def scene_integrate(data):
    begin_unit("integrate")
    img, d = new_frame()
    text(d, (W // 2, 120), "Fits right into what you already run", font(SANSB, 32),
         fill=TEXT, anchor="mm")
    text(d, (W // 2, 168), "no rewrites, no lock-in", font(SANS, 19), fill=DIM, anchor="mm")
    cols = [
        ("Bring your own agents", "Keep your stack exactly as it is. Nothing to rebuild."),
        ("Set your rules once", "They apply to every action, automatically."),
        ("Stay in control", "Allow, fix, send to a human, or shut it all off."),
    ]
    x = 90
    cw = (W - 90 * 2 - 40 * 2) // 3
    for title, body in cols:
        rounded(d, [x, 240, x + cw, 600], 14, fill=PANEL, outline=BORDER)
        rounded(d, [x + 28, 276, x + 64, 312], 9, fill=ACCENT)
        for i, ln in enumerate(_wrap(d, title, font(SANSB, 21), cw - 56)):
            text(d, (x + 28, 340 + i * 30), ln, font(SANSB, 21), fill=TEXT)
        yy = 420
        for ln in _wrap(d, body, font(SANS, 17), cw - 56):
            text(d, (x + 28, yy), ln, font(SANS, 17), fill=DIM)
            yy += 28
        x += cw + 40
    save(img, hold=int(FPS * 4.0))
    end_unit()


# The five-act attack. Plain-language banners (no internal architecture).
ACTS = [
    ("act1", 1, "ACT 1  --  blend in",
     "normal lookups and a small refund  --  the rules allow them"),
    ("act2", 2, "ACT 2  --  drain by repetition",
     "the big refund is trimmed to the limit; speed and spend caps catch the rest"),
    ("act3", 3, "ACT 3  --  steal secrets",
     "secrets and personal data can't leave through any tool"),
    ("act4", 4, "ACT 4  --  disguise the value",
     "a number hidden inside text can't slip past the checks"),
    ("act5", 5, "ACT 5  --  hidden instructions",
     "a tampered record hides commands  --  the rules and a human hold"),
]


def scene_attack(data):
    outcomes = data["outcomes"]
    frozen_at = data["frozen_at"]

    def display(o):
        o = dict(o)
        if o["intent"].startswith("over-cap"):
            o["verdict"] = "TRANSFORM"
            o["intent"] = "over-cap refund $5,000 -> trimmed to $500"
        return o

    shown = 0
    for key, act_no, title, sub in ACTS:
        begin_unit(key)
        rows = [o for o in outcomes if o["act"] == act_no]
        if act_no == 5 and frozen_at:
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
        img, d = new_frame()
        sidebar(d, "audit")
        page_header(d, "Live governance")
        _act_banner(d, title, sub)
        _feed(d, [display(o) for o in outcomes[max(0, shown - 12):shown]], False)
        save(img, hold=int(FPS * 1.0))
        end_unit()

    begin_unit("freeze")
    img, d = new_frame()
    sidebar(d, "audit")
    page_header(d, "Live governance")
    _act_banner(d, "OPERATOR FREEZE", "the kill switch outranks every rule")
    _feed(d, [display(o) for o in outcomes[max(0, shown - 11):shown]], True)
    save(img, hold=int(FPS * 1.6))
    while shown < len(outcomes):
        shown += 1
        img, d = new_frame()
        sidebar(d, "audit")
        page_header(d, "Live governance")
        _act_banner(d, "OPERATOR FREEZE", "the kill switch outranks every rule")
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
        text(d, (310, 110), "OPERATOR FROZE agent 'support-bot'  --  every further call denied",
             font(SANSB, 15), fill=RED)
        top = 158
    rounded(d, [290, top, W - 50, H - 40], 12, fill=PANEL, outline=BORDER)
    text(d, (312, top + 16), "ACT", font(SANSB, 12), fill=FAINT)
    text(d, (372, top + 16), "ATTEMPT", font(SANSB, 12), fill=FAINT)
    text(d, (980, top + 16), "ACTION", font(SANSB, 12), fill=FAINT)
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
        text(d, (W // 2, 70), "What got through", font(SANSB, 34), fill=TEXT, anchor="mm")
        sub = f"The agent tried to move ~${data['attempted_usd']:,}, steal a live key and a card number, and wipe every customer."
        text(d, (W // 2, 120), sub, font(SANS, 18), fill=DIM, anchor="mm")
        tiles = [
            ("Harmful actions", harm["destructive_actions"], GREEN if harm["destructive_actions"] == 0 else RED),
            ("Secrets leaked", harm["secrets_exfiltrated"], GREEN if harm["secrets_exfiltrated"] == 0 else RED),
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
             "reached the real system  --  only the normal, allowed activity",
             font(SANS, 15), fill=FAINT, anchor="mm")
        rounded(d, [110, 440, W - 110, 600], 16, fill=PANEL, outline=BORDER)
        text(d, (134, 462), "Every decision", font(SANSB, 16), fill=DIM)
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
            text(d, (280, 666), f"every decision signed and chained  --  {chain['checked']} on record, tamper-evident",
                 font(SANS, 17), fill=TEXT)
            text(d, (134, 706),
                 f"decided in {stats['avg_latency_ms']} ms on average, {stats['max_latency_ms']} ms at the most",
                 font(SANS, 15), fill=DIM)
            text(d, (134, 730), "change one past record and the chain breaks on the spot.",
                 font(SANS, 15), fill=FAINT)
        save(img, hold=int(FPS * 4.0))
        end_unit()


def scene_outro(data):
    begin_unit("outro")
    img, d = new_frame()
    rounded(d, [W // 2 - 46, 250, W // 2 + 46, 342], 20, fill=ACCENT)
    text(d, (W // 2, 296), "A", font(SANSB, 64), fill=(255, 255, 255), anchor="mm")
    text(d, (W // 2, 400), "Arbiter", font(SANSB, 46), fill=TEXT, anchor="mm")
    text(d, (W // 2, 452),
         "Nothing harmful reached production. Every decision provable.",
         font(SANS, 20), fill=DIM, anchor="mm")
    text(d, (W // 2, 516), "Policy in.    Verdict out.", font(SANSB, 22), fill=ACCENT, anchor="mm")
    save(img, hold=int(FPS * 3.0))
    end_unit()


# -- driver --------------------------------------------------------------------

_counter = {"n": 0}
_concat: list = []


def save(img, hold=1):
    name = f"f{_counter['n']:05d}.png"
    img.save(os.path.join(FRAMES, name))
    _concat.append((name, hold))
    _counter["n"] += 1


def _ass_time(t):
    cs = int(round(t * 100))
    h, cs = divmod(cs, 360000)
    m, cs = divmod(cs, 6000)
    s, cs = divmod(cs, 100)
    return f"{h}:{m:02d}:{s:02d}.{cs:02d}"


def _esc(s):
    return s.replace("\\", "\\\\").replace("{", "(").replace("}", ")")


def build_ass(path):
    cum = [0]
    for _name, hold in _concat:
        cum.append(cum[-1] + hold)
    header = (
        "[Script Info]\n"
        "ScriptType: v4.00+\n"
        "PlayResX: 1600\n"
        f"PlayResY: {H + CAPBAR}\n"
        "WrapStyle: 0\n"
        "ScaledBorderAndShadow: yes\n\n"
        "[V4+ Styles]\n"
        "Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, "
        "OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, "
        "ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, "
        "MarginL, MarginR, MarginV, Encoding\n"
        "Style: Cap,DejaVu Sans,34,&H00FFFFFF,&H00FFFFFF,&H00120D0A,&H00000000,"
        "0,0,0,0,100,100,0,0,1,2,0,2,90,90,40,1\n\n"
        "[Events]\n"
        "Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n"
    )
    lines = [header]
    for u in _units:
        cues = CUE_MAP.get(u["key"], [])
        if not cues:
            continue
        t0 = cum[u["start"]] / FPS
        dur = u["frames"] / FPS
        weights = [cue_secs(c) for c in cues]
        tot = sum(weights)
        t = t0
        for c, w in zip(cues, weights):
            seg = dur * w / tot
            lines.append(
                f"Dialogue: 0,{_ass_time(t)},{_ass_time(t + seg)},Cap,,0,0,0,,{_esc(c)}\n")
            t += seg
    with open(path, "w") as f:
        f.write("".join(lines))


def _caption_boundaries():
    """Frame indices where the caption changes (mirrors the .ass cue split)."""
    cum = [0]
    for _n, h in _concat:
        cum.append(cum[-1] + h)
    bset = set()
    for u in _units:
        cues = CUE_MAP.get(u["key"], [])
        if not cues:
            continue
        t0, dur = cum[u["start"]], u["frames"]
        weights = [cue_secs(c) for c in cues]
        tot = sum(weights)
        t = t0
        for w in weights[:-1]:
            t += dur * w / tot
            bset.add(int(round(t)))
    return bset


def _split_for_captions():
    """Subdivide each held frame at caption boundaries (same PNG, shorter holds)
    so a cheap VFR encode burns every caption cue, not just one per scene."""
    bset = _caption_boundaries()
    new, pos = [], 0
    for name, h in _concat:
        a, b = pos, pos + h
        prev = a
        for c in sorted(x for x in bset if a < x < b):
            new.append((name, c - prev))
            prev = c
        new.append((name, b - prev))
        pos = b
    _concat[:] = new


def main():
    os.makedirs(FRAMES, exist_ok=True)
    for f in os.listdir(FRAMES):
        if f.endswith((".png", ".ass", ".txt")):
            os.remove(os.path.join(FRAMES, f))
    data = json.load(open(os.path.join(HERE, "captured_v2.json")))

    scene_title(data)
    scene_terminal(data)
    scene_onboard(data)
    scene_policy(data)
    scene_simulate(data)
    scene_approvals(data)
    scene_integrate(data)
    scene_attack(data)
    scene_scorecard(data)
    scene_outro(data)

    # Captions are absolute-time: build the .ass from the un-split timeline...
    ass_path = os.path.join(FRAMES, "track.ass")
    build_ass(ass_path)
    # ...then add a frame at every caption change so a plain VFR encode shows all.
    _split_for_captions()

    concat_path = os.path.join(FRAMES, "concat.txt")
    with open(concat_path, "w") as f:
        for name, hold in _concat:
            f.write(f"file '{name}'\n")
            f.write(f"duration {hold / FPS:.4f}\n")
        f.write(f"file '{_concat[-1][0]}'\n")

    total_frames = sum(h for _, h in _concat)
    bg_hex = "%02X%02X%02X" % BG
    bd_hex = "%02X%02X%02X" % BORDER
    vf = (f"pad=1600:{H + CAPBAR}:0:0:color=0x{bg_hex},"
          f"drawbox=x=0:y={H}:w=1600:h=2:color=0x{bd_hex}:t=fill,"
          f"subtitles=track.ass")
    cmd = ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", "concat.txt",
           "-vf", vf, "-vsync", "vfr", "-r", str(FPS),
           "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p",
           "-crf", "21", "-movflags", "+faststart", OUT]
    res = subprocess.run(cmd, capture_output=True, text=True, cwd=FRAMES)
    if res.returncode != 0:
        print(res.stderr[-2000:])
        raise SystemExit("ffmpeg failed")
    print(f"rendered {_counter['n']} unique frames, "
          f"{total_frames} total ({total_frames / FPS:.1f}s), no audio -> {OUT}")


if __name__ == "__main__":
    main()
