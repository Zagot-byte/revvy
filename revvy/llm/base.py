"""LLM base types: Message, Reply, ToolCall, Usage, Caps."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Literal


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict


@dataclass
class Message:
    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None  # for tool messages


@dataclass
class Usage:
    prompt_tokens: int
    output_tokens: int
    cached_tokens: int = 0


@dataclass
class Caps:
    tools: bool = False
    structured: bool = False
    thinking: bool = False
    ctx_max: int | None = None
    parallel_default: int = 1


@dataclass
class Reply:
    content: str
    tool_calls: list[ToolCall]
    usage: Usage
    finish: Literal["stop", "tool_calls", "length", "error"]
    thinking: str = ""
    raw: dict | None = None


class ProviderError(Exception):
    pass


class ProviderAuthError(ProviderError):
    pass


class ProviderRequestError(ProviderError):
    pass
