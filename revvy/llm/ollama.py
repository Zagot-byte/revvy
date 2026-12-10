"""Ollama provider adapter."""
import json
import uuid
from revvy.llm.base import Caps, Message, Reply, ToolCall, Usage
from revvy.llm.http import get_json, post_json


def _is_local(host: str) -> bool:
    h = host.lower().split("://")[-1].split(":")[0].split("/")[0]
    return h in ("localhost", "127.0.0.1", "::1", "0.0.0.0")


class OllamaProvider:
    name = "ollama"

    def __init__(self, host: str, model: str, keep_alive: str = "30m"):
        self.host = host.rstrip("/")
        self.model = model
        self.keep_alive = keep_alive
        self.remote = not _is_local(host)
        self._caps: Caps | None = None

    def capabilities(self) -> Caps:
        if self._caps:
            return self._caps
        try:
            data = post_json(
                f"{self.host}/api/show",
                {"model": self.model},
                {},
                timeout=15,
                retries=1,
            )
        except Exception:
            self._caps = Caps()
            return self._caps

        caps_list = data.get("capabilities", [])
        model_info = data.get("model_info", {})

        # ctx_max: look for <arch>.context_length
        ctx_max = None
        for k, v in model_info.items():
            if k.endswith(".context_length") and isinstance(v, int):
                ctx_max = v
                break

        self._caps = Caps(
            tools="tools" in caps_list,
            structured="completion" in caps_list,  # format= requires completion
            thinking="thinking" in caps_list,
            ctx_max=ctx_max,
            parallel_default=1,  # local
        )
        return self._caps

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
        caps = self.capabilities()

        # Map Message → Ollama format
        ollama_msgs = []
        for m in messages:
            if m.role == "tool":
                ollama_msgs.append({
                    "role": "tool",
                    "content": m.content,
                    "tool_name": m.name or "",
                })
            elif m.role == "assistant" and m.tool_calls:
                ollama_msgs.append({
                    "role": "assistant",
                    "content": m.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {"name": tc.name, "arguments": json.dumps(tc.args)},
                        }
                        for tc in m.tool_calls
                    ],
                })
            else:
                ollama_msgs.append({"role": m.role, "content": m.content})

        body: dict = {
            "model": self.model,
            "messages": ollama_msgs,
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {
                "num_ctx": ctx,
                "num_predict": max_tokens,
                "temperature": 0.2,
            },
        }

        if tools and caps.tools:
            body["tools"] = tools

        if schema and not tools:
            body["format"] = schema

        if think and caps.thinking:
            body["think"] = True

        raw = post_json(f"{self.host}/api/chat", body, {})

        msg = raw.get("message", {})
        content = msg.get("content", "")
        thinking = msg.get("thinking", "")

        # Parse tool calls
        tool_calls = []
        for tc in msg.get("tool_calls", []):
            fn = tc.get("function", {})
            args_raw = fn.get("arguments", {})
            if isinstance(args_raw, str):
                try:
                    args_raw = json.loads(args_raw)
                except Exception:
                    args_raw = {}
            tool_calls.append(ToolCall(
                id=tc.get("id", str(uuid.uuid4())),
                name=fn.get("name", ""),
                args=args_raw,
            ))

        usage = Usage(
            prompt_tokens=raw.get("prompt_eval_count", 0),
            output_tokens=raw.get("eval_count", 0),
        )

        finish_map = {
            "stop": "stop",
            "tool_calls": "tool_calls",
            "length": "length",
        }
        finish = finish_map.get(raw.get("done_reason", "stop"), "stop")
        if tool_calls:
            finish = "tool_calls"

        return Reply(
            content=content,
            tool_calls=tool_calls,
            usage=usage,
            finish=finish,
            thinking=thinking,
            raw=raw,
        )
