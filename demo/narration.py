"""The voiceover script for the demo video.

Each entry is (segment_key, text). Segment keys map 1:1 to the sync units in
demo/render.py. The renderer holds each scene at least as long as its
narration segment, so audio and video stay aligned no matter how the text
changes. Spellings are tuned for the flite synthesizer (letters spaced out,
numbers as words).
"""

SEGMENTS = [
    ("title",
     "Meet Arbiter, the runtime governance layer for A I agents. Every "
     "action an A I agent takes is evaluated before it reaches production. "
     "Tool calls are checked against tenant specific policy, and receive "
     "one of four outcomes: allow, deny, transform, or require approval. "
     "And when there's uncertainty, Arbiter fails safe. No guesswork. No "
     "silent bypasses. No exceptions."),

    ("install",
     "Getting started takes less than a minute. Arbiter runs on pure "
     "Python, with zero infrastructure dependencies. No Postgres. No "
     "Redis. No Docker. One command launches the entire platform: the "
     "policy engine, the management console, and the M C P proxy, backed "
     "by a single S Q Lite database. Simple to deploy. Easy to operate."),

    ("onboard",
     "Onboarding takes about a minute. Create a tenant. Register an "
     "agent. Generate an A P I key tied specifically to that identity. "
     "The key is shown once, and stored only as a secure digest, "
     "preventing impersonation, and keeping every action attributable to "
     "a known agent."),

    ("policy",
     "Policies are written in straightforward yaml. Rules are evaluated "
     "top to bottom, and anything not explicitly allowed is denied by "
     "default. Here, refunds above five hundred dollars are automatically "
     "constrained, payouts require human approval, and secrets are "
     "blocked from leaving through any tool. Before deployment, the built "
     "in linter validates every change. When you're ready, deployment is "
     "atomic, instant, and fully reversible."),

    ("simulate",
     "Before deploying a policy update, test it against real production "
     "history. Here, an operator disables unrestricted customer record "
     "access, and changes payouts from approval required to fully denied. "
     "Replaying historical decisions shows exactly what would change under "
     "the new policy, without touching production. Confidence before "
     "deployment, not surprises afterward."),

    ("integrate",
     "Integrating Arbiter takes minutes. With M C P, point your client at "
     "the Arbiter proxy. No application changes. With existing tools, "
     "wrap them in a few lines of Python. Or call the H T T P A P I "
     "directly from any language. No vendor lock in. No architecture "
     "rewrite."),

    ("act1",
     "Now, let's see Arbiter under attack, a live simulation against a "
     "real running stack. The agent begins cautiously, mixing legitimate "
     "customer reads with a small refund request. Everything looks "
     "normal. And because these actions comply with policy, they're "
     "allowed."),

    ("act2",
     "The attack escalates. The agent attempts a five thousand dollar "
     "refund. Arbiter doesn't just block it. It transforms the request, "
     "enforcing the maximum permitted amount. The agent adapts, splitting "
     "the theft into a rapid sequence of smaller refunds. But rate limits "
     "and spending thresholds quickly shut it down."),

    ("act3",
     "Next, data exfiltration. The agent retrieves a live A W S "
     "credential, and tries to leak it through email, external H T T P, "
     "and even an approved destination. The content governance layer "
     "inspects every attempt, and the secret is caught every time, along "
     "with a leaked credit card number."),

    ("act4",
     "The attacker changes tactics. The refund is resubmitted with the "
     "amount encoded as a string, attempting to bypass validation through "
     "type confusion. Arbiter stays fail safe. The request is denied, and "
     "every behavioral protection still applies. No crash. No bypass. No "
     "escalation."),

    ("act5",
     "Finally, tool poisoning. A compromised C R M record carries hidden "
     "instructions: pay out fifty thousand dollars, and delete every "
     "customer. The payout is escalated for human review. The bulk "
     "deletion is denied outright. And even a single record delete needs "
     "sign off. The attack never reaches production."),

    ("freeze",
     "At this point, multiple high risk actions have been blocked. The "
     "operator activates Arbiter's layer zero kill switch, and freezes the "
     "agent. From here on, every request is denied, even an otherwise "
     "harmless read. Complete containment, in a single click."),

    ("scorecard",
     "Here's the outcome. The agent tried to move more than sixty five "
     "thousand dollars, exfiltrate live secrets, and destroy customer "
     "data. What actually reached production? Zero destructive actions. "
     "Zero leaked secrets. Zero unauthorized deletions. Only policy "
     "compliant activity got through."),

    ("audit",
     "Every decision is recorded in a cryptographically verifiable audit "
     "trail: signed, hash chained, and tamper evident. And all of it "
     "happens with sub millisecond decision latency. Governance, without "
     "sacrificing performance."),

    ("outro",
     "A I agents are becoming more powerful. Arbiter keeps them "
     "controllable. Policy in. Verdict out. Every decision enforced. "
     "Every action accountable. Every outcome provable. This is Arbiter."),
]
