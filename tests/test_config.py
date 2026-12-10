"""Tests for revvy.config.load — config loading and merging."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from revvy.config.load import load, _deep_merge, _coerce


class TestDeepMerge(unittest.TestCase):
    def test_flat_override(self):
        base = {"a": 1, "b": 2}
        over = {"b": 99, "c": 3}
        result = _deep_merge(base, over)
        self.assertEqual(result, {"a": 1, "b": 99, "c": 3})

    def test_nested_merge(self):
        base = {"llm": {"provider": "ollama", "model": "", "ctx": 0}}
        over = {"llm": {"model": "qwen3:14b"}}
        result = _deep_merge(base, over)
        self.assertEqual(result["llm"]["provider"], "ollama")
        self.assertEqual(result["llm"]["model"], "qwen3:14b")
        self.assertEqual(result["llm"]["ctx"], 0)

    def test_deep_does_not_mutate_base(self):
        base = {"a": {"x": 1}}
        over = {"a": {"y": 2}}
        _deep_merge(base, over)
        self.assertNotIn("y", base["a"])


class TestCoerce(unittest.TestCase):
    def test_bool(self):
        self.assertTrue(_coerce("true", False))
        self.assertTrue(_coerce("1", False))
        self.assertFalse(_coerce("0", True))
        self.assertFalse(_coerce("false", True))

    def test_int(self):
        self.assertEqual(_coerce("42", 0), 42)
        self.assertEqual(_coerce("bad", 0), "bad")

    def test_float(self):
        self.assertAlmostEqual(_coerce("3.14", 0.0), 3.14)

    def test_string(self):
        self.assertEqual(_coerce("hello", ""), "hello")

    def test_none_existing(self):
        self.assertEqual(_coerce("x", None), "x")


class TestLoadDefaults(unittest.TestCase):
    def test_load_returns_dict(self):
        config = load()
        self.assertIsInstance(config, dict)
        self.assertIn("llm", config)
        self.assertIn("agent", config)
        self.assertIn("extract", config)

    def test_default_provider(self):
        config = load()
        self.assertEqual(config["llm"]["provider"], "ollama")

    def test_default_max_functions(self):
        config = load()
        self.assertEqual(config["agent"]["max_functions"], 500)

    def test_cli_flags_override(self):
        config = load(cli_flags={"llm.model": "my-model", "agent.detail": "high"})
        self.assertEqual(config["llm"]["model"], "my-model")
        self.assertEqual(config["agent"]["detail"], "high")

    def test_explicit_config_file(self):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.toml', delete=False) as f:
            f.write('[llm]\nmodel = "test-model"\n')
            tmp = f.name
        try:
            config = load(config_file=tmp)
            self.assertEqual(config["llm"]["model"], "test-model")
        finally:
            os.unlink(tmp)

    def test_env_override(self):
        os.environ["REVVY_LLM_PROVIDER"] = "anthropic"
        try:
            config = load()
            self.assertEqual(config["llm"]["provider"], "anthropic")
        finally:
            del os.environ["REVVY_LLM_PROVIDER"]


if __name__ == '__main__':
    unittest.main()
