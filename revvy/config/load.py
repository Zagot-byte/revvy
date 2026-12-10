#!/usr/bin/env python3
"""Config loading with precedence: defaults < user file < project file < env < flags.

See docs/2-usage.md config section.
"""
from __future__ import annotations
import os
import sys
import tomllib
from pathlib import Path
from copy import deepcopy


def _defaults_path() -> Path:
    return Path(__file__).parent / "defaults.toml"


def _user_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "")
    if xdg:
        return Path(xdg) / "revvy" / "config.toml"
    if sys.platform == "darwin":
        # Also check Library/Application Support
        mac = Path.home() / "Library" / "Application Support" / "revvy" / "config.toml"
        if mac.exists():
            return mac
    return Path.home() / ".config" / "revvy" / "config.toml"


def _project_config_path() -> Path:
    return Path.cwd() / "revvy.toml"


def load(cli_flags: dict | None = None, config_file: str | None = None) -> dict:
    """
    Load config from all layers, returning the merged dict.
    cli_flags: dict of overrides from command-line args.
    config_file: explicit path to override user/project configs.
    """
    # Layer 1: defaults
    config = tomllib.loads(_defaults_path().read_text())

    # Layer 2+3: user and project (or explicit)
    if config_file:
        paths = [Path(config_file)]
    else:
        paths = [_user_config_path(), _project_config_path()]

    for p in paths:
        if p.exists():
            try:
                override = tomllib.loads(p.read_text())
                config = _deep_merge(config, override)
            except Exception as e:
                # Non-fatal: bad config file → warn, continue
                import sys
                print(f"revvy: warning: config file {p}: {e}", file=sys.stderr)

    # Layer 4: environment variables REVVY_<SECTION>_<KEY>
    for key, val in os.environ.items():
        if not key.startswith("REVVY_"):
            continue
        parts = key[6:].lower().split("_", 2)
        if len(parts) == 2:
            section, k = parts
            if section in config and isinstance(config[section], dict):
                config[section][k] = _coerce(val, config[section].get(k))
        elif len(parts) >= 3:
            section, subsection, k = parts[0], parts[1], parts[2]
            if (section in config and isinstance(config[section], dict)
                    and subsection in config[section]
                    and isinstance(config[section][subsection], dict)):
                config[section][subsection][k] = _coerce(val, config[section][subsection].get(k))

    # Layer 5: CLI flags (passed as flat dict like {"llm.model": "qwen3:14b"})
    if cli_flags:
        for dotkey, val in cli_flags.items():
            parts = dotkey.split(".", 1)
            if len(parts) == 2:
                section, k = parts
                if section in config:
                    if isinstance(config[section], dict):
                        config[section][k] = val
            elif len(parts) == 1:
                config[parts[0]] = val

    return config


def _deep_merge(base: dict, override: dict) -> dict:
    result = deepcopy(base)
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def _coerce(val: str, existing):
    """Coerce env string to the type of the existing value."""
    if existing is None:
        return val
    if isinstance(existing, bool):
        return val.lower() in ("1", "true", "yes")
    if isinstance(existing, int):
        try:
            return int(val)
        except ValueError:
            return val
    if isinstance(existing, float):
        try:
            return float(val)
        except ValueError:
            return val
    return val
