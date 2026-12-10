"""Tests for revvy.names.swap — name substitution in decompiled C."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from revvy.names.swap import swap_names, _norm


class _MockStore:
    def __init__(self, name_map):
        self._map = name_map  # {name: addr}

    def name_map(self):
        return self._map


class TestSwapNames(unittest.TestCase):
    def test_basic_substitution(self):
        store = _MockStore({"read_input": "0x1000"})
        text = "int FUN_001000(char *buf) { return FUN_001000(buf); }"
        result = swap_names(text, store)
        # First occurrence shows original in brackets
        self.assertIn("read_input [FUN_001000]", result)
        # Subsequent occurrences use just the new name
        self.assertIn("read_input(buf)", result)

    def test_no_match(self):
        store = _MockStore({"read_input": "0x1000"})
        text = "int FUN_002000(void) { return 0; }"
        result = swap_names(text, store)
        self.assertEqual(result, text)

    def test_empty_text(self):
        store = _MockStore({"read_input": "0x1000"})
        self.assertEqual(swap_names("", store), "")

    def test_multiple_functions(self):
        store = _MockStore({
            "open_file": "0x1000",
            "read_data": "0x2000",
        })
        text = "FUN_001000() { FUN_002000(); FUN_002000(); }"
        result = swap_names(text, store)
        self.assertIn("open_file [FUN_001000]", result)
        self.assertIn("read_data [FUN_002000]", result)
        # Second FUN_002000 should NOT have bracket annotation
        import re
        matches = re.findall(r'read_data \[FUN_002000\]', result)
        self.assertEqual(len(matches), 1, "bracket annotation should appear only once")

    def test_norm(self):
        self.assertEqual(_norm("0x001000"), "0x1000")
        self.assertEqual(_norm("0x1000"), "0x1000")
        self.assertEqual(_norm("0x0"), "0x0")


class TestSwapNamesEdge(unittest.TestCase):
    def test_leading_zeros(self):
        store = _MockStore({"my_fn": "0x1000"})
        # Various leading zero forms
        for token in ["FUN_001000", "FUN_0001000", "FUN_00001000"]:
            result = swap_names(f"call {token}()", store)
            self.assertIn("my_fn", result, f"failed for token {token}")

    def test_word_boundary(self):
        store = _MockStore({"foo": "0x1234"})
        text = "PREFIX_FUN_001234_SUFFIX"
        result = swap_names(text, store)
        # Should NOT replace inside larger token
        self.assertNotIn("foo", result)
        # But should replace standalone
        result2 = swap_names("call FUN_001234()", store)
        self.assertIn("foo", result2)


if __name__ == '__main__':
    unittest.main()
