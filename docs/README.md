# Arbiter Documentation

Arbiter is a **runtime governance** layer for AI agents: every tool call an agent
makes passes through a layered, fail-closed decision chain before it can have an
effect. These three docs cover the why, the what, and the how.

| Doc | What it answers |
|---|---|
| **[03_INTEGRATION_AND_ONBOARDING](03_INTEGRATION_AND_ONBOARDING.md)** | **Start here.** Run it, connect an agent (proxy / SDK / HTTP), the policy language, and the monitor → enforce customer-onboarding path. |
| [01_THREAT_MODEL](01_THREAT_MODEL.md) | What Arbiter protects and from whom — the agent-runtime threats it governs, mapped to OWASP's Top 10 for Agentic Applications. |
| [02_ARCHITECTURE](02_ARCHITECTURE.md) | How it's built — the layered decision chain (freeze → rules → limits → content → behavior), the codebase map, identity, audit, and the policy lifecycle. |

The build history (assessment, build plan, and the earlier FastAPI MVP it
replaced) lives in git history and on the `MVP2` branch.

External standards Arbiter is measured against: OWASP Top 10 for Agentic
Applications (2026), NSA/CISA MCP security guidance, the MCP specification, and
EU AI Act Article 12 (logging).
