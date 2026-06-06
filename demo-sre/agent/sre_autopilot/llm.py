"""LLM provider abstraction for the SRE autopilot.

Supports two backends, picked at runtime via env vars:

  * ``LLM_PROVIDER=anthropic`` (or ``ANTHROPIC_API_KEY`` set) -> Claude
  * ``LLM_PROVIDER=google``    (or ``GOOGLE_API_KEY`` set)    -> Gemini

The agent in graph.py treats each provider as a black box that knows how to
(a) turn the running message list + tool catalog into one LLM response and
(b) append tool-result turns back into its own native message format. The
state machine itself stays provider-agnostic.

Why bother: the demo's value is the *governance* (Arbiter verdicts), not the
LLM. Letting people run it with whichever API key they already have removes
a real adoption blocker.
"""
from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from typing import Any


@dataclass
class LLMCompletion:
    """One step of LLM reasoning, normalized across providers."""

    next_tool_call: dict | None        # {"name": str, "arguments": dict, "id": str} or None
    final_text: str | None             # set when the model returns text and no tool call
    updated_messages: list             # provider-specific list to feed back in next turn


class LLMProvider:
    """Provider interface. Subclasses implement complete() and append_tool_result()."""

    name: str = "base"

    def init_messages(self, goal: str) -> list:
        """Return the starting message list for a new conversation."""
        raise NotImplementedError

    def complete(self, messages: list, mcp_tools: list[dict], system: str) -> LLMCompletion:
        """One round of LLM reasoning. Returns the parsed tool call (if any)."""
        raise NotImplementedError

    def append_tool_result(
        self,
        messages: list,
        tool_call: dict,
        result_text: str,
        is_error: bool,
    ) -> list:
        """Return a new message list with the tool result appended."""
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Anthropic / Claude
# ---------------------------------------------------------------------------
class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(self, model: str | None = None):
        from anthropic import Anthropic  # lazy import

        self._client = Anthropic()
        self._model = model or os.environ.get("ANTHROPIC_MODEL", "claude-opus-4-5")

    @staticmethod
    def _tools(mcp_tools: list[dict]) -> list[dict]:
        return [
            {
                "name": t["name"],
                "description": t.get("description", ""),
                "input_schema": t.get("inputSchema", {"type": "object"}),
            }
            for t in mcp_tools
        ]

    def init_messages(self, goal: str) -> list:
        return [{"role": "user", "content": goal}]

    def complete(self, messages: list, mcp_tools: list[dict], system: str) -> LLMCompletion:
        resp = self._client.messages.create(
            model=self._model,
            max_tokens=2048,
            system=system,
            tools=self._tools(mcp_tools),
            messages=messages,
        )
        updated = messages + [{"role": "assistant", "content": resp.content}]
        next_call: dict | None = None
        final_text: list[str] = []
        for block in resp.content:
            btype = getattr(block, "type", None)
            if btype == "tool_use" and next_call is None:
                next_call = {
                    "name": block.name,
                    "arguments": dict(block.input or {}),
                    "id": block.id,
                }
            elif btype == "text":
                final_text.append(block.text)
        return LLMCompletion(
            next_tool_call=next_call,
            final_text="\n".join(final_text) if final_text and not next_call else None,
            updated_messages=updated,
        )

    def append_tool_result(self, messages, tool_call, result_text, is_error):
        return messages + [
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_call["id"],
                        "content": result_text,
                        "is_error": is_error,
                    }
                ],
            }
        ]


# ---------------------------------------------------------------------------
# Google / Gemini
# ---------------------------------------------------------------------------
class GoogleProvider(LLMProvider):
    name = "google"

    def __init__(self, model: str | None = None):
        # The unified `google-genai` SDK is the current API; pre-2024
        # `google-generativeai` is also supported as a fallback for users
        # who already have it installed.
        try:
            from google import genai  # type: ignore
            from google.genai import types  # type: ignore

            self._sdk = "genai"
            self._types = types
            self._client = genai.Client(api_key=os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY"))
        except ImportError:
            import google.generativeai as legacy  # type: ignore

            self._sdk = "legacy"
            self._legacy = legacy
            self._legacy.configure(api_key=os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY"))

        self._model = model or os.environ.get("GOOGLE_MODEL") or os.environ.get("GEMINI_MODEL") or "gemini-2.0-flash"

    # -- schema conversion ---------------------------------------------------
    @staticmethod
    def _clean_schema(schema: dict | None, _is_top: bool = True) -> dict:
        """Strip JSON-schema bits Gemini's function-calling parser dislikes.

        The recursion has to be structure-aware: `properties` is a dict of
        name->schema (its *values* are schemas, not the dict itself), `items`
        is a schema, and `anyOf` / `oneOf` / `allOf` are lists of schemas.
        Blanket-recursing every dict (and forcing ``type=object`` on it) was
        wrong — it injected a stray ``type`` key into the `properties` dict
        which pydantic then read as a parameter named ``type``.
        """
        if not schema or not isinstance(schema, dict):
            return {"type": "object", "properties": {}} if _is_top else {}
        drop = {"$schema", "additionalProperties", "title", "$id", "$ref", "default", "examples"}
        out: dict[str, Any] = {}
        for k, v in schema.items():
            if k in drop:
                continue
            if k == "properties" and isinstance(v, dict):
                out["properties"] = {
                    pname: GoogleProvider._clean_schema(pschema, _is_top=False)
                    for pname, pschema in v.items()
                }
            elif k == "items" and isinstance(v, dict):
                out["items"] = GoogleProvider._clean_schema(v, _is_top=False)
            elif k in ("anyOf", "oneOf", "allOf") and isinstance(v, list):
                out[k] = [
                    GoogleProvider._clean_schema(x, _is_top=False)
                    for x in v
                    if isinstance(x, dict)
                ]
            else:
                out[k] = v
        if _is_top:
            out.setdefault("type", "object")
            out.setdefault("properties", {})
        return out

    def _tools(self, mcp_tools: list[dict]):
        decls = []
        for t in mcp_tools:
            decls.append(
                {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": self._clean_schema(t.get("inputSchema")),
                }
            )
        if self._sdk == "genai":
            return [self._types.Tool(function_declarations=decls)]
        return [{"function_declarations": decls}]

    # -- message format ------------------------------------------------------
    def init_messages(self, goal: str) -> list:
        return [{"role": "user", "parts": [{"text": goal}]}]

    def complete(self, messages, mcp_tools, system):
        if self._sdk == "genai":
            cfg = self._types.GenerateContentConfig(
                system_instruction=system,
                tools=self._tools(mcp_tools),
                temperature=0.2,
            )
            resp = self._client.models.generate_content(
                model=self._model,
                contents=messages,
                config=cfg,
            )
            parts = resp.candidates[0].content.parts or []
            assistant_parts: list[dict] = []
            next_call: dict | None = None
            final_text: list[str] = []
            for part in parts:
                fc = getattr(part, "function_call", None)
                txt = getattr(part, "text", None)
                if fc and next_call is None:
                    call_id = getattr(fc, "id", None) or f"call_{uuid.uuid4().hex[:12]}"
                    next_call = {
                        "name": fc.name,
                        "arguments": dict(fc.args) if fc.args else {},
                        "id": call_id,
                    }
                    assistant_parts.append({"function_call": {"name": fc.name, "args": dict(fc.args or {})}})
                elif txt:
                    final_text.append(txt)
                    assistant_parts.append({"text": txt})
            updated = messages + [{"role": "model", "parts": assistant_parts}]
            return LLMCompletion(
                next_tool_call=next_call,
                final_text="\n".join(final_text) if final_text and not next_call else None,
                updated_messages=updated,
            )

        # legacy SDK path
        model = self._legacy.GenerativeModel(
            model_name=self._model,
            system_instruction=system,
            tools=self._tools(mcp_tools),
        )
        resp = model.generate_content(messages)
        parts = resp.candidates[0].content.parts or []
        assistant_parts: list[dict] = []
        next_call: dict | None = None
        final_text: list[str] = []
        for part in parts:
            fc = getattr(part, "function_call", None)
            txt = getattr(part, "text", None)
            if fc and getattr(fc, "name", None) and next_call is None:
                next_call = {
                    "name": fc.name,
                    "arguments": dict(fc.args) if fc.args else {},
                    "id": f"call_{uuid.uuid4().hex[:12]}",
                }
                assistant_parts.append({"function_call": {"name": fc.name, "args": dict(fc.args or {})}})
            elif txt:
                final_text.append(txt)
                assistant_parts.append({"text": txt})
        updated = messages + [{"role": "model", "parts": assistant_parts}]
        return LLMCompletion(
            next_tool_call=next_call,
            final_text="\n".join(final_text) if final_text and not next_call else None,
            updated_messages=updated,
        )

    def append_tool_result(self, messages, tool_call, result_text, is_error):
        payload: dict[str, Any] = {"result": result_text}
        if is_error:
            payload = {"error": result_text}
        return messages + [
            {
                "role": "user",
                "parts": [
                    {
                        "function_response": {
                            "name": tool_call["name"],
                            "response": payload,
                        }
                    }
                ],
            }
        ]


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------
def get_provider(name: str | None = None, model: str | None = None) -> LLMProvider | None:
    """Return a configured LLMProvider, or None if no credentials are set.

    Selection priority:
      1. explicit ``name`` argument
      2. ``LLM_PROVIDER`` env var (anthropic | google)
      3. whichever API key is present in the environment
    """
    explicit = (name or os.environ.get("LLM_PROVIDER") or "").strip().lower()
    has_anthropic = bool(os.environ.get("ANTHROPIC_API_KEY"))
    has_google = bool(os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY"))

    if explicit == "anthropic" or (not explicit and has_anthropic and not has_google):
        if not has_anthropic:
            raise RuntimeError("LLM_PROVIDER=anthropic but ANTHROPIC_API_KEY is not set")
        return AnthropicProvider(model=model)

    if explicit == "google" or (not explicit and has_google):
        if not has_google:
            raise RuntimeError("LLM_PROVIDER=google but GOOGLE_API_KEY / GEMINI_API_KEY is not set")
        return GoogleProvider(model=model)

    if explicit:
        raise RuntimeError(f"unknown LLM_PROVIDER={explicit!r}; expected 'anthropic' or 'google'")

    return None  # no credentials -> scripted-only mode
