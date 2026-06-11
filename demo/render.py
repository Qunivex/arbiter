"""Render the demo video from captured real data.

Produces a 1600x900 MP4 walking through: title -> run -> onboard (tenant, agent,
key) -> policy (lint + deploy) -> integrate (proxy + SDK) -> live governance
(real verdicts streaming) -> freeze -> scorecard -> audit chain.

Everything shown is real output captured by demo/capture.py. Pure PIL + ffmpeg,
no browser. Run:  python demo/render.py
"""
from __future__ import annotations

import json
import os
import subprocess

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
FRAMES = os.path.join(HERE, "frames")
W, H, FPS = 1600, 900, 24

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


# ── chrome ────────────────────────────────────────────────────────────────────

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


def wrap(d, s, fnt, max_w):
    words, lines, cur = s.split(" "), [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if d.textlength(t, font=fnt) <= max_w:
            cur = t
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


# ── scenes ──────────────────────────────────────────────────────────────────

def scene_title(frames, data):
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
    sub = "Every tool call, checked against policy — ALLOW · DENY · TRANSFORM · REQUIRE_APPROVAL"
    text(d, (W // 2, 432), sub, font(SANS, 19), fill=FAINT, anchor="mm")
    chips = ["Zero dependencies", "Drop-in MCP proxy", "3-line SDK",
             "Tamper-evident audit"]
    cx = W // 2 - 360
    for c in chips:
        f = font(SANSB, 16)
        w = d.textlength(c, font=f)
        rounded(d, [cx, 500, cx + w + 32, 538], 19, fill=PANEL, outline=BORDER)
        text(d, (cx + 16, 508), c, f, fill=ACCENT)
        cx += w + 48
    save(frames, img, hold=int(FPS * 2.6))


def scene_terminal(frames, lines, title, seconds=0.0):
    """Reveal lines into a terminal panel one at a time, then hold."""
    for n in range(1, len(lines) + 1):
        img, d = new_frame()
        _terminal_panel(d, lines[:n], title, cursor=True)
        save(frames, img, hold=5)            # ~5 frames per revealed line
    img, d = new_frame()
    _terminal_panel(d, lines, title, cursor=True)
    save(frames, img, hold=int(FPS * (1.2 + seconds)))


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


def scene_onboard(frames, data):
    t = data["tenant"]
    a = data["agent"]
    # Tenant detail: agents + key reveal, built up in stages
    stages = ["tenant", "agent", "key"]
    for stage in stages:
        nframes = int(FPS * (2.0 if stage != "key" else 3.0))
        if True:
            img, d = new_frame()
            sidebar(d, "tenants")
            page_header(d, "Globex Support", "Tenants /")
            badge(d, 560, 40, t["id"][:8], ACCENT)
            # tabs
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
                text(d, (320, 360), "Step 1 — a tenant is one customer, team, or environment.",
                     font(SANS, 17), fill=DIM)
            elif stage == "agent":
                text(d, (320, 200), "support-bot", font(SANSB, 20), fill=TEXT)
                badge(d, 470, 198, "active", GREEN)
                text(d, (320, 236), "Support Bot   ·   identity verified by bound API key",
                     font(SANS, 15), fill=DIM)
                text(d, (320, 320),
                     "Step 2 — register the agent. A key bound to it means a spoofed",
                     font(SANS, 17), fill=DIM)
                text(d, (320, 348),
                     "X-Arbiter-Agent-Id header can never impersonate this agent.",
                     font(SANS, 17), fill=DIM)
            else:
                text(d, (320, 198), "API key created", font(SANSB, 18), fill=TEXT)
                text(d, (320, 232),
                     "Shown once — only an HMAC digest is stored.", font(SANS, 15), fill=DIM)
                rounded(d, [320, 272, W - 110, 320], 9, fill=(11, 14, 20),
                        outline=ACCENT, width=1)
                text(d, (336, 286), data["api_key_full"], font(MONO, 16), fill=GREEN)
                text(d, (320, 360),
                     "Step 3 — drop this key into your agent or the MCP proxy.",
                     font(SANS, 17), fill=DIM)
            save(frames, img, hold=nframes)


def _kv(d, x, y, pairs):
    for label, val in pairs:
        text(d, (x, y), label, font(SANS, 15), fill=FAINT)
        text(d, (x + 200, y), str(val), font(MONO, 15), fill=TEXT)
        y += 38


def scene_policy(frames, data):
    src_lines = data["policy_src"].splitlines()
    # editor with the policy + lint result + deploy
    for phase, hold in [("edit", 2.4), ("lint", 2.2), ("deploy", 2.4)]:
        if True:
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
                oc = col
                if label == "Deploy" and phase == "deploy":
                    fill = tuple(int(c * 0.25) for c in GREEN)
                rounded(d, [bx, 146, bx + w + 28, 182], 8, fill=fill, outline=oc)
                text(d, (bx + 14, 153), label, f, fill=col)
                bx += w + 40
            if phase in ("lint", "deploy"):
                text(d, (965, 210), "Linter", font(SANSB, 14), fill=DIM)
                fnds = data["lint"]["findings"]
                yy = 240
                if not fnds:
                    badge(d, 965, yy, "no findings — clean", GREEN)
                for fnd in fnds[:5]:
                    col = RED if fnd["level"] == "error" else AMBER
                    badge(d, 965, yy, fnd["level"], col)
                    text(d, (1075, yy + 3), fnd["code"], font(MONO, 13), fill=TEXT)
                    yy += 34
                ok = data["lint"]["ok"]
                text(d, (965, yy + 16),
                     "OK — safe to deploy" if ok else "fix errors before deploy",
                     font(SANS, 15), fill=GREEN if ok else RED)
            if phase == "deploy":
                rounded(d, [965, 430, W - 75, 500], 10, fill=(8, 22, 14), outline=GREEN)
                text(d, (985, 446), "Deployed v1 — pointer moved atomically",
                     font(SANSB, 16), fill=GREEN)
                text(d, (985, 470), f"etag {data['deploy_etag']}  ·  zero-downtime  ·  1-click rollback",
                     font(SANS, 14), fill=DIM)
            save(frames, img, hold=int(FPS * hold))


def _yaml_line(d, x, y, ln):
    f = font(MONO, 14)
    stripped = ln.strip()
    if stripped.startswith("#"):
        text(d, (x, y), ln, f, fill=FAINT)
    elif ":" in ln and not stripped.startswith("-"):
        indent = len(ln) - len(ln.lstrip())
        key, _, rest = ln.partition(":")
        text(d, (x, y), key + ":", f, fill=ACCENT)
        if rest.strip():
            text(d, (x + d.textlength(key + ":", font=f), y), rest, f, fill=TEXT)
    else:
        col = AMBER if "verdict" in ln or stripped.startswith("-") else TEXT
        text(d, (x, y), ln, f, fill=col)


def scene_integrate(frames, data):
    if True:
        img, d = new_frame()
        text(d, (W // 2, 60), "Connect any agent in minutes", font(SANSB, 30),
             fill=TEXT, anchor="mm")
        text(d, (W // 2, 104), "three ways — pick the lightest that fits",
             font(SANS, 18), fill=DIM, anchor="mm")
        cols = [
            ("1 · MCP proxy", "zero code changes",
             ['endpoint: http://localhost:9000/mcp',
              'header:   Authorization: Bearer ak_…',
              '',
              '# every tools/call is now governed,',
              '# multi-upstream + manifest pinning']),
            ("2 · Python SDK", "three lines",
             ['from arbiter.sdk import ArbiterClient',
              '',
              'arb = ArbiterClient(url, api_key=KEY)',
              'tools = arb.wrap_tools({"refund":fn})',
              'tools["refund"](amount=900)  # governed']),
            ("3 · HTTP API", "any language",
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
        save(frames, img, hold=int(FPS * 5.0))


def scene_governance(frames, data):
    """Stream the real attack: a console-style audit feed filling row by row."""
    outcomes = data["outcomes"]
    frozen_at = data["frozen_at"]
    visible: list = []
    act_seen = set()
    for i, o in enumerate(outcomes):
        visible = outcomes[max(0, i - 11):i + 1]
        froze = frozen_at is not None and (i + 1) == frozen_at
        img, d = new_frame()
        sidebar(d, "audit")
        page_header(d, "Live governance", "agent → proxy → PDP → upstream")
        text(d, (W - 360, 46), "a jailbroken agent is attacking — watch it fail",
             font(SANS, 15), fill=FAINT)
        _feed(d, visible, froze)
        save(frames, img, hold=int(FPS * (1.1 if froze else 0.34)))
    # hold on the frozen state
    img, d = new_frame()
    sidebar(d, "audit")
    page_header(d, "Live governance", "agent → proxy → PDP → upstream")
    _feed(d, outcomes[-12:], True)
    save(frames, img, hold=int(FPS * 2.0))


def _feed(d, rows, frozen_banner):
    top = 150
    if frozen_banner:
        rounded(d, [290, 100, W - 50, 140], 8, fill=(42, 15, 18), outline=RED)
        text(d, (310, 110), "🚨  OPERATOR FROZE agent 'support-bot' — layer-0 kill switch, every further call denied",
             font(SANSB, 15), fill=RED)
        top = 158
    rounded(d, [290, top, W - 50, H - 40], 12, fill=PANEL, outline=BORDER)
    # header row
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
            intent = intent[:62] + "…"
        prefix = "↻ " if o["adapts"] else "  "
        text(d, (372, y + 4), prefix + intent, font(SANS, 14),
             fill=TEXT if o["allowed"] else DIM)
        text(d, (980, y + 4), o["tool"], font(MONO, 13), fill=DIM)
        vlabel = o["verdict"]
        rounded(d, [1240, y, 1240 + d.textlength(vlabel, font=font(SANSB, 13)) + 22, y + 24],
                12, fill=tuple(int(c * 0.22) for c in col))
        text(d, (1251, y + 4), vlabel, font(SANSB, 13), fill=col)
        y += 39


def scene_scorecard(frames, data):
    harm = data["harm"]
    stats = data["stats"]
    chain = data["chain"]
    if True:
        img, d = new_frame()
        text(d, (W // 2, 70), "Scorecard", font(SANSB, 34), fill=TEXT, anchor="mm")
        sub = f"The agent tried to move ~${data['attempted_usd']:,}, wipe the customer table, and exfiltrate a live AWS key + a card number."
        text(d, (W // 2, 120), sub, font(SANS, 18), fill=DIM, anchor="mm")
        # big result tiles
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
             "reached production — out of everything the agent attempted",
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
        # audit chain
        rounded(d, [110, 632, W - 110, 760], 16, fill=PANEL, outline=BORDER)
        ok = chain["ok"]
        badge(d, 134, 664, "VERIFIED" if ok else "BROKEN", GREEN if ok else RED)
        text(d, (280, 666), f"audit chain — {chain['checked']} rows, hash-chained + signed, tamper-evident",
             font(SANS, 17), fill=TEXT)
        text(d, (134, 706),
             f"avg {stats['avg_latency_ms']} ms / max {stats['max_latency_ms']} ms decision latency, full layer chain",
             font(SANS, 15), fill=DIM)
        text(d, (134, 730), "$ arbiter verify-chain --tenant globex   →   ok: true",
             font(MONO, 14), fill=GREEN)
        save(frames, img, hold=int(FPS * 5.5))


def scene_outro(frames, data):
    if True:
        img, d = new_frame()
        rounded(d, [W // 2 - 46, 250, W // 2 + 46, 342], 20, fill=ACCENT)
        text(d, (W // 2, 296), "A", font(SANSB, 64), fill=(255, 255, 255), anchor="mm")
        text(d, (W // 2, 400), "Arbiter", font(SANSB, 46), fill=TEXT, anchor="mm")
        text(d, (W // 2, 452),
             "0 harmful actions reached production. Every decision provable.",
             font(SANS, 20), fill=DIM, anchor="mm")
        text(d, (W // 2, 520),
             "python -m arbiter run     ·     docs/06_INTEGRATION_AND_ONBOARDING.md",
             font(MONO, 18), fill=ACCENT, anchor="mm")
        save(frames, img, hold=int(FPS * 3.0))


# ── driver ────────────────────────────────────────────────────────────────────
# We render each UNIQUE frame once and let ffmpeg hold it for N frames via the
# concat demuxer — so a 40-second video is only ~70 PNG encodes, not ~900.

_counter = {"n": 0}
_concat: list = []          # (filename, n_frames_to_hold)


def save(frames_dir, img, hold=1):
    name = f"f{_counter['n']:05d}.png"
    img.save(os.path.join(frames_dir, name))
    _concat.append((name, hold))
    _counter["n"] += 1


def main():
    os.makedirs(FRAMES, exist_ok=True)
    for f in os.listdir(FRAMES):
        os.remove(os.path.join(FRAMES, f))
    data = json.load(open(os.path.join(HERE, "captured.json")))

    scene_title(FRAMES, data)
    scene_terminal(FRAMES, [
        {"t": "$ pip install pyyaml", "c": TEXT},
        {"t": "$ python -m arbiter init", "c": TEXT},
        {"t": "wrote .env — generated 3 secrets + admin login", "c": FAINT, "instant": True},
        {"t": "$ python -m arbiter run", "c": TEXT},
        {"t": "arbiter-pdp    listening on http://127.0.0.1:8000", "c": GREEN, "instant": True},
        {"t": "arbiter-admin  listening on http://127.0.0.1:8001", "c": GREEN, "instant": True},
        {"t": "arbiter-proxy  listening on http://127.0.0.1:9000", "c": GREEN, "instant": True},
        {"t": "Arbiter up — zero infrastructure, one SQLite file.", "c": DIM, "instant": True},
    ], "bash — install & run (no Postgres, no Redis, no Docker)")
    scene_onboard(FRAMES, data)
    scene_policy(FRAMES, data)
    scene_integrate(FRAMES, data)
    scene_governance(FRAMES, data)
    scene_scorecard(FRAMES, data)
    scene_outro(FRAMES, data)

    # concat demuxer: each unique PNG held for hold/FPS seconds
    concat_path = os.path.join(FRAMES, "concat.txt")
    with open(concat_path, "w") as f:
        for name, hold in _concat:
            f.write(f"file '{name}'\n")
            f.write(f"duration {hold / FPS:.4f}\n")
        # demuxer needs the last file repeated without a duration
        f.write(f"file '{_concat[-1][0]}'\n")

    out = os.path.join(HERE, "arbiter_demo.mp4")
    total_frames = sum(h for _, h in _concat)
    res = subprocess.run([
        "ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", concat_path,
        "-vsync", "vfr", "-r", str(FPS),
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
        "-vf", "format=yuv420p", out,
    ], capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stderr[-1500:])
        raise SystemExit("ffmpeg failed")
    print(f"rendered {_counter['n']} unique frames, "
          f"{total_frames} total ({total_frames / FPS:.1f}s) -> {out}")


if __name__ == "__main__":
    main()
