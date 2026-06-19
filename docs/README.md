# Arbiter Documentation

> **How to run Arbiter is covered in one place: the [root README](../README.md).**
> These docs cover the why and the how-it-works.

Arbiter is a **runtime governance** layer for AI agents: every tool call an agent
makes passes through a layered, fail-closed decision chain before it can have an
effect.

| Doc | What it answers |
|---|---|
| **[03_INTEGRATION_AND_ONBOARDING](03_INTEGRATION_AND_ONBOARDING.md)** | **Start here.** Connect an agent (proxy / SDK / HTTP), the policy language, and the monitor → enforce customer-onboarding path. |
| [01_THREAT_MODEL](01_THREAT_MODEL.md) | What Arbiter protects and from whom — the agent-runtime threats it governs, mapped to OWASP's Top 10 for Agentic Applications. |
| [02_ARCHITECTURE](02_ARCHITECTURE.md) | How it's built — the layered decision chain (freeze → rules → limits → content → behavior), the codebase map, identity, audit, and the policy lifecycle. |
| [RUNBOOK_MVP2](RUNBOOK_MVP2.md) | *Historical* — the runbook for the old `MVP2` branch. Kept for reference; nothing in it applies to `main`. |

The build history (assessment, build plan, and the earlier FastAPI MVP it
replaced) lives in git history and on the `MVP2` branch.

External standards Arbiter is measured against: OWASP Top 10 for Agentic
Applications (2026), NSA/CISA MCP security guidance, the MCP specification, and
EU AI Act Article 12 (logging).
