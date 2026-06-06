"""LangGraph-based SRE autopilot agent.

Drives an Anthropic Claude tool-use loop through the Arbiter MCP proxy so
every tool call is gated by tenant policy in real time.
"""
__version__ = "0.1.0"
