"""Create provider from config dict."""
from revvy.llm.ollama import OllamaProvider
from revvy.llm.openai_compat import OpenAICompatProvider
from revvy.llm.anthropic import AnthropicProvider
from revvy.llm.replay import ReplayProvider


def make_provider(config: dict):
    """Create and return a provider from the config dict."""
    llm_cfg = config.get("llm", {})
    provider = llm_cfg.get("provider", "ollama")

    if provider == "ollama":
        ollama_cfg = llm_cfg.get("ollama", {})
        return OllamaProvider(
            host=ollama_cfg.get("host", "http://localhost:11434"),
            model=llm_cfg.get("model", ""),
            keep_alive=ollama_cfg.get("keep_alive", "30m"),
        )

    elif provider == "openai":
        oai_cfg = llm_cfg.get("openai", {})
        return OpenAICompatProvider(
            base_url=oai_cfg.get("base_url", "https://api.openai.com/v1"),
            model=llm_cfg.get("model", ""),
            api_key_env=oai_cfg.get("api_key_env", "OPENAI_API_KEY"),
            extra_headers=oai_cfg.get("extra_headers", {}),
        )

    elif provider == "anthropic":
        ant_cfg = llm_cfg.get("anthropic", {})
        return AnthropicProvider(
            model=llm_cfg.get("model", ""),
            base_url=ant_cfg.get("base_url", "https://api.anthropic.com"),
            api_key_env=ant_cfg.get("api_key_env", "ANTHROPIC_API_KEY"),
            version=ant_cfg.get("version", "2023-06-01"),
            max_tokens_default=llm_cfg.get("anthropic", {}).get("max_tokens", 4096),
        )

    elif provider == "replay":
        replay_cfg = llm_cfg.get("replay", {})
        trail = replay_cfg.get("trail", "")
        if not trail:
            raise ValueError("replay provider requires llm.replay.trail path")
        return ReplayProvider(trail_path=trail)

    else:
        raise ValueError(f"Unknown provider: {provider!r}. Valid: ollama, openai, anthropic, replay")
