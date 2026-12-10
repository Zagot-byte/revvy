"""Replay provider: returns pre-recorded LLM responses from trail.jsonl."""
import hashlib
import json
from pathlib import Path
from revvy.llm.base import Caps, Message, Reply, ToolCall, Usage
from revvy.llm.base import ProviderError


def _request_hash(messages: list[Message], tools, schema, think: bool) -> str:
    """Stable hash of a chat request for replay matching."""
    key = {
        "messages": [
            {"role": m.role, "content": m.content,
             "tool_calls": [{"name": tc.name, "args": tc.args} for tc in m.tool_calls],
             "tool_call_id": m.tool_call_id}
            for m in messages
        ],
        "tools": tools,
        "schema": schema,
        "think": think,
    }
    return hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()[:16]


class ReplayProvider:
    name = "replay"
    remote = False

    def __init__(self, trail_path: str):
        self._trail_path = Path(trail_path)
        self._responses: dict[str, list[dict]] = {}  # hash -> [raw_response, ...]
        self._consumed: dict[str, int] = {}  # hash -> next index
        self._load()

    def _load(self) -> None:
        if not self._trail_path.exists():
            return
        with self._trail_path.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev.get("ev") == "llm_response":
                    h = ev.get("request_hash", "")
                    if h:
                        self._responses.setdefault(h, []).append(ev)

    def capabilities(self) -> Caps:
        return Caps(tools=True, structured=True, thinking=True, ctx_max=None, parallel_default=1)

    def chat(
        self,
        messages: list[Message],
        *,
        tools=None,
        schema=None,
        think: bool = False,
        max_tokens: int = 1024,
        ctx: int = 8192,
    ) -> Reply:
        h = _request_hash(messages, tools, schema, think)
        responses = self._responses.get(h, [])
        idx = self._consumed.get(h, 0)

        if idx >= len(responses):
            raise ProviderError(
                f"Replay: no recorded response for hash {h}. "
                f"Ensure the trail was recorded with matching messages."
            )

        self._consumed[h] = idx + 1
        ev = responses[idx]

        # Parse stored reply
        content = ev.get("content", "")
        thinking = ev.get("thinking", "")
        raw_tcs = ev.get("tool_calls", [])
        raw_usage = ev.get("usage", {})
        finish = ev.get("finish", "stop")

        tool_calls = [
            ToolCall(id=tc.get("id", f"r_{i}"), name=tc["name"], args=tc.get("args", {}))
            for i, tc in enumerate(raw_tcs)
        ]

        usage = Usage(
            prompt_tokens=raw_usage.get("prompt_tokens", 0),
            output_tokens=raw_usage.get("output_tokens", 0),
            cached_tokens=raw_usage.get("cached_tokens", 0),
        )

        return Reply(
            content=content,
            tool_calls=tool_calls,
            usage=usage,
            finish=finish,
            thinking=thinking,
        )
