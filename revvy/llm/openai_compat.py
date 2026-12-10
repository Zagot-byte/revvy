"""OpenAI-compatible provider adapter (OpenAI, llama.cpp, LM Studio, vLLM, etc.)."""
import json
import os
import uuid
from revvy.llm.base import Caps, Message, Reply, ToolCall, Usage
from revvy.llm.http import get_json, post_json


def _is_local(url: str) -> bool:
    h = url.lower().split("://")[-1].split(":")[0].split("/")[0]
    return h in ("localhost", "127.0.0.1", "::1", "0.0.0.0")


class OpenAICompatProvider:
    name = "openai"

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key_env: str = "",
        extra_headers: dict | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._api_key = os.environ.get(api_key_env, "") if api_key_env else ""
        self._extra_headers = extra_headers or {}
        self.remote = not _is_local(base_url)
        self._caps: Caps | None = None
        self._structured_broken = False  # cached if server rejects json_schema

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self._api_key:
            h["Authorization"] = f"Bearer {self._api_key}"
        h.update(self._extra_headers)
        return h

    def capabilities(self) -> Caps:
        if self._caps:
            return self._caps
        ctx_max = None
        try:
            data = get_json(f"{self.base_url}/models", self._headers(), timeout=10)
            for m in data.get("data", []):
                if m.get("id") == self.model:
                    ctx_max = (
                        m.get("context_length")
                        or m.get("max_model_len")
                        or m.get("max_context_length")
                    )
                    break
        except Exception:
            pass

        # Try llama.cpp /props
        if ctx_max is None:
            try:
                props = get_json(
                    self.base_url.rsplit("/v1", 1)[0] + "/props",
                    {},
                    timeout=5,
                )
                ctx_max = props.get("n_ctx")
            except Exception:
                pass

        self._caps = Caps(
            tools=True,  # assume; will discover if request fails
            structured=True,
            thinking=False,
            ctx_max=ctx_max,
            parallel_default=4 if self.remote else 1,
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
        # Map Message → OpenAI format
        oai_msgs = []
        for m in messages:
            if m.role == "tool":
                oai_msgs.append({
                    "role": "tool",
                    "tool_call_id": m.tool_call_id or "",
                    "content": m.content,
                })
            elif m.role == "assistant" and m.tool_calls:
                oai_msgs.append({
                    "role": "assistant",
                    "content": m.content or None,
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
                oai_msgs.append({"role": m.role, "content": m.content})

        body: dict = {
            "model": self.model,
            "messages": oai_msgs,
            "max_tokens": max_tokens,
            "temperature": 0.2,
        }

        if tools:
            body["tools"] = tools

        if schema and not tools and not self._structured_broken:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "note", "schema": schema, "strict": True},
            }

        from revvy.llm.http import ProviderRequestError
        try:
            raw = post_json(
                f"{self.base_url}/chat/completions",
                body,
                self._headers(),
            )
        except ProviderRequestError as e:
            if "response_format" in str(e) and schema:
                # Server doesn't support json_schema; fall back
                self._structured_broken = True
                del body["response_format"]
                raw = post_json(
                    f"{self.base_url}/chat/completions",
                    body,
                    self._headers(),
                )
            else:
                raise

        choice = raw.get("choices", [{}])[0]
        msg = choice.get("message", {})
        content = msg.get("content") or ""
        finish_reason = choice.get("finish_reason", "stop")

        # Parse tool calls
        tool_calls = []
        for tc in msg.get("tool_calls", []):
            fn = tc.get("function", {})
            args_raw = fn.get("arguments", "{}")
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

        u = raw.get("usage", {})
        usage = Usage(
            prompt_tokens=u.get("prompt_tokens", 0),
            output_tokens=u.get("completion_tokens", 0),
            cached_tokens=u.get("prompt_tokens_details", {}).get("cached_tokens", 0),
        )

        finish_map = {"stop": "stop", "tool_calls": "tool_calls", "length": "length"}
        finish = finish_map.get(finish_reason, "stop")
        if tool_calls:
            finish = "tool_calls"

        return Reply(
            content=content,
            tool_calls=tool_calls,
            usage=usage,
            finish=finish,
            raw=raw,
        )
