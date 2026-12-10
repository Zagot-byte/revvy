"""Anthropic API provider adapter."""
import json
import os
import uuid
from revvy.llm.base import Caps, Message, Reply, ToolCall, Usage
from revvy.llm.http import post_json

# ctx_max by model family (approximate; user can override via config)
_CTX_TABLE = {
    "claude-3-5": 200000,
    "claude-3": 200000,
    "claude-sonnet": 200000,
    "claude-opus": 200000,
    "claude-haiku": 200000,
    "claude-fable": 200000,
}


def _ctx_for_model(model: str) -> int:
    for prefix, ctx in _CTX_TABLE.items():
        if prefix in model.lower():
            return ctx
    return 100000  # safe default


class AnthropicProvider:
    name = "anthropic"

    def __init__(
        self,
        model: str,
        base_url: str = "https://api.anthropic.com",
        api_key_env: str = "ANTHROPIC_API_KEY",
        version: str = "2023-06-01",
        max_tokens_default: int = 4096,
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._api_key = os.environ.get(api_key_env, "")
        self._version = version
        self.remote = True  # always remote
        self._max_tokens_default = max_tokens_default

    def _headers(self) -> dict:
        return {
            "x-api-key": self._api_key,
            "anthropic-version": self._version,
            "content-type": "application/json",
            # Prompt caching beta
            "anthropic-beta": "prompt-caching-2024-07-31",
        }

    def capabilities(self) -> Caps:
        return Caps(
            tools=True,
            structured=True,
            thinking=True,
            ctx_max=_ctx_for_model(self.model),
            parallel_default=4,
        )

    def chat(
        self,
        messages: list[Message],
        *,
        tools: list[dict] | None = None,
        schema: dict | None = None,
        think: bool = False,
        max_tokens: int,
        ctx: int,
    ) -> Reply:
        # Separate system message from rest
        system_content = []
        user_messages = []

        for m in messages:
            if m.role == "system":
                system_content.append({"type": "text", "text": m.content})
            else:
                user_messages.append(m)

        # Map to Anthropic message format
        ant_msgs = []
        for m in user_messages:
            if m.role == "tool":
                # Tool results are user messages with tool_result blocks
                ant_msgs.append({
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": m.tool_call_id or "",
                        "content": m.content,
                    }],
                })
            elif m.role == "assistant" and m.tool_calls:
                content_blocks = []
                if m.content:
                    content_blocks.append({"type": "text", "text": m.content})
                for tc in m.tool_calls:
                    content_blocks.append({
                        "type": "tool_use",
                        "id": tc.id,
                        "name": tc.name,
                        "input": tc.args,
                    })
                ant_msgs.append({"role": "assistant", "content": content_blocks})
            elif m.role == "assistant":
                ant_msgs.append({"role": "assistant", "content": m.content})
            else:
                ant_msgs.append({"role": "user", "content": m.content})

        body: dict = {
            "model": self.model,
            "max_tokens": max_tokens,
            "messages": ant_msgs,
        }

        if system_content:
            # Mark first system block for caching (shared prefix across episodes)
            if system_content:
                system_content[-1]["cache_control"] = {"type": "ephemeral"}
            body["system"] = system_content

        # Structured output via forced tool call
        if schema:
            forced_tool = {
                "name": "submit_note",
                "description": "Submit your analysis of the function.",
                "input_schema": schema,
            }
            existing_tools = [
                {"name": t["function"]["name"],
                 "description": t["function"].get("description", ""),
                 "input_schema": t["function"].get("parameters", {})}
                for t in (tools or [])
                if t.get("function", {}).get("name") != "submit_note"
            ]
            body["tools"] = existing_tools + [forced_tool]
            body["tool_choice"] = {"type": "tool", "name": "submit_note"}
        elif tools:
            body["tools"] = [
                {
                    "name": t["function"]["name"],
                    "description": t["function"].get("description", ""),
                    "input_schema": t["function"].get("parameters", {}),
                }
                for t in tools
            ]

        if think:
            body["thinking"] = {"type": "enabled", "budget_tokens": min(10000, max_tokens // 2)}

        raw = post_json(f"{self.base_url}/v1/messages", body, self._headers())

        # Parse response
        content_text = ""
        thinking_text = ""
        tool_calls = []

        for block in raw.get("content", []):
            btype = block.get("type")
            if btype == "text":
                content_text += block.get("text", "")
            elif btype == "thinking":
                thinking_text += block.get("thinking", "")
            elif btype == "tool_use":
                tool_calls.append(ToolCall(
                    id=block.get("id", str(uuid.uuid4())),
                    name=block.get("name", ""),
                    args=block.get("input", {}),
                ))

        u = raw.get("usage", {})
        usage = Usage(
            prompt_tokens=u.get("input_tokens", 0),
            output_tokens=u.get("output_tokens", 0),
            cached_tokens=u.get("cache_read_input_tokens", 0),
        )

        stop_reason = raw.get("stop_reason", "end_turn")
        finish_map = {
            "end_turn": "stop",
            "tool_use": "tool_calls",
            "max_tokens": "length",
        }
        finish = finish_map.get(stop_reason, "stop")
        if tool_calls:
            finish = "tool_calls"

        return Reply(
            content=content_text,
            tool_calls=tool_calls,
            usage=usage,
            finish=finish,
            thinking=thinking_text,
            raw=raw,
        )
