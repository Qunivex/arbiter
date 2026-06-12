# Arbiter Documentation

Read in order if you're new. Each doc stands alone but they cross-reference.

| Doc | What it answers | Read it when |
|---|---|---|
| [00_ASSESSMENT](00_ASSESSMENT.md) | Is the idea sound? What's right and wrong in the code today? | First day; before arguing about priorities |
| [01_THREAT_MODEL](01_THREAT_MODEL.md) | Who attacks us, where, and what stops them (or doesn't yet) | Before any security-relevant PR — every PR cites it |
| [02_TARGET_ARCHITECTURE](02_TARGET_ARCHITECTURE.md) | What the world-class version looks like | Before designing any new feature |
| [03_BUILD_PLAN](03_BUILD_PLAN.md) | The sequenced path there, task by task, with acceptance criteria | When picking up work |
| [04_ONBOARDING](04_ONBOARDING.md) | How to set up, how the code flows, house rules, first tasks | Day one, hands on keyboard |
| [05_ENTERPRISE_READINESS](05_ENTERPRISE_READINESS.md) | GitOps, policy-change governance, hybrid deployment, org scale, protocol abstraction | Before enterprise conversations; before designing new tables/APIs |
| [STRATEGY](STRATEGY.md) | Market position and competitive landscape (pre-dates the docs above) | Context for roadmap debates |

External standards this project is measured against: OWASP Top 10 for Agentic
Applications (2026), NSA/CISA MCP security guidance, MCP specification
(authorization: OAuth 2.1 + PKCE), EU AI Act Article 12 (logging).
