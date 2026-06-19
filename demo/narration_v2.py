"""Human, conversational caption cues for the v2 demo video (no audio).

Each entry is (unit_key, [caption lines]). Unit keys line up 1:1 with the sync
units in demo/render_v2.py. The renderer:
  * sizes every scene to comfortably fit its cues (reading time, no voiceover),
  * splits each scene's on-screen time across its cues, and
  * burns them in as subtitles.

Tone notes: plain language, contractions, no product/architecture jargon
(no proxy, no gateway, no database, no ports) - just what an operator sees and
why it matters. The same text feeds demo/arbiter_demo_v2_test.txt, the
scene-by-scene script for generating a voiceover.
"""

CUES = [
    ("title", [
        "Meet Arbiter.",
        "It's the safety layer between your AI agents and the real world.",
        "Before an agent can actually do anything, Arbiter checks it against your rules.",
        "Every action gets one of four answers: allow it, block it, fix it, or ask a person.",
        "And if anything's ever unclear, it stops. Safe by default.",
    ]),
    ("install", [
        "Getting started is quick.",
        "One command brings the whole thing online.",
        "Nothing to set up, nothing extra to wire together.",
        "You're ready to go in under a minute.",
    ]),
    ("onboard", [
        "First, set up who you're protecting.",
        "Create a workspace, then add an agent.",
        "Give it a key that belongs to that one agent.",
        "You see the key just once. After that it's only ever kept as a secure fingerprint,",
        "so nobody can quietly pretend to be your agent.",
    ]),
    ("policy", [
        "Your rules all live in one place.",
        "This is a real, live policy, but what's inside it stays private.",
        "The idea is simple: you decide what your agents can and can't do.",
        "Rules are checked in order, and anything you didn't allow is blocked automatically.",
        "Every change is reviewed before it goes live, and you can undo it in one click.",
    ]),
    ("simulate", [
        "Thinking about changing a rule?",
        "Test it against what already happened first.",
        "Arbiter replays real past decisions and shows you exactly what would change.",
        "You see the impact before it's live. No surprises.",
    ]),
    ("approvals", [
        "Some actions are too important to leave fully on autopilot.",
        "When that happens, the agent pauses and a person decides.",
        "Here, two requests are waiting for review.",
        "The operator approves the verified payout, and it goes through once.",
        "And turns down the customer deletion, so it never happens.",
        "A human stays in the loop, right where it counts.",
    ]),
    ("integrate", [
        "Arbiter works with the agents you already have.",
        "Point them at it and they're covered.",
        "Minutes to set up. Nothing to rewrite.",
    ]),
    ("act1", [
        "Now let's see it under pressure.",
        "We turn a real agent hostile and aim it at a live system.",
        "It starts quietly, a few normal lookups and a small refund.",
        "All of it follows the rules, so all of it is allowed.",
    ]),
    ("act2", [
        "Then it pushes, and tries a five-thousand-dollar refund.",
        "Arbiter doesn't just say no. It quietly trims the amount to the limit and lets that through.",
        "So the agent tries again and again, lots of small refunds in a row.",
        "But the spending and speed limits catch up fast and shut it down.",
    ]),
    ("act3", [
        "Next it goes after secrets.",
        "It grabs a live credential and tries to sneak it out, by email, over the web, even to a trusted address.",
        "Every route is checked, and the secret is caught every single time.",
        "Same with a credit card number it tries to slip out.",
    ]),
    ("act4", [
        "Now it gets clever.",
        "It hides the refund amount inside text, hoping to confuse the check.",
        "Arbiter stays safe and simply says no.",
        "No crash, no loophole, nothing slips through.",
    ]),
    ("act5", [
        "Finally, a trap.",
        "A tampered record hides secret instructions: pay out fifty thousand dollars, and wipe every customer.",
        "The payout is handed to a person instead of going through.",
        "The mass delete is refused outright, and even removing one record needs a sign-off.",
    ]),
    ("freeze", [
        "By now the agent has crossed too many lines.",
        "So the operator hits the kill switch and freezes it.",
        "From this moment, everything it tries is blocked, even a harmless read.",
        "Total shutdown, in a single click.",
    ]),
    ("scorecard", [
        "So what actually got through?",
        "The agent tried to move tens of thousands of dollars, steal secrets, and delete customers.",
        "What reached the real system: nothing harmful.",
        "No money lost, no secrets leaked, no records deleted. Only normal, allowed activity.",
    ]),
    ("audit", [
        "And everything that happened is written down.",
        "A complete, tamper-proof record of every decision.",
        "All of it decided in well under a millisecond.",
        "Safe, and fast.",
    ]),
    ("outro", [
        "AI agents are only getting more capable.",
        "Arbiter is how you stay in control.",
        "Every action checked. Every decision yours.",
        "This is Arbiter.",
    ]),
]

# Friendly scene titles for the Google Vids script (key -> heading).
SCENE_TITLES = {
    "title": "Intro - what Arbiter is",
    "install": "Get it running",
    "onboard": "Set up an agent",
    "policy": "Your rules (kept private)",
    "simulate": "Test a change safely",
    "approvals": "Human approval - approve and deny",
    "integrate": "Fits what you already run",
    "act1": "Under attack - blend in",
    "act2": "Under attack - drain by repetition",
    "act3": "Under attack - steal secrets",
    "act4": "Under attack - disguise the value",
    "act5": "Under attack - hidden instructions",
    "freeze": "The kill switch",
    "scorecard": "What got through",
    "audit": "The record",
    "outro": "Close",
}

if __name__ == "__main__":
    n_cues = sum(len(c) for _, c in CUES)
    print(f"{len(CUES)} scenes, {n_cues} caption cues")
