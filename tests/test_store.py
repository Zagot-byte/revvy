"""Tests for revvy.facts.store — FactStore implementation."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from revvy.facts.store import FileStore


class TestFileStore(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self._store = FileStore(self._tmp)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp)

    def _write_fn(self, addr, **kwargs):
        """Helper: write a function JSON file."""
        fn = {"addr": addr, "name": f"FUN_{addr[2:].upper()}", "size": 32,
              "n_instructions": 8, "callees": [], "strings": [], "vars": [],
              "disasm": [], "consts": [], "xrefs": [], "data_refs": [], "imports_used": []}
        fn.update(kwargs)
        p = Path(self._tmp) / "fn" / f"{addr}.json"
        p.parent.mkdir(exist_ok=True)
        p.write_text(json.dumps(fn))

    def test_meta_roundtrip(self):
        meta = {"binary": {"name": "test", "sha256": "abc"}, "format": {"kind": "elf"}}
        (Path(self._tmp) / "meta.json").write_text(json.dumps(meta))
        result = self._store.meta()
        self.assertEqual(result["binary"]["name"], "test")

    def test_function_lookup(self):
        self._write_fn("0x1000", name="main")
        fn = self._store.function("0x1000")
        self.assertIsNotNone(fn)
        self.assertEqual(fn["name"], "main")

    def test_function_canon_lookup(self):
        self._write_fn("0x1000", name="main")
        # Try different address formats
        self.assertIsNotNone(self._store.function("0X001000"))
        self.assertIsNotNone(self._store.function("1000"))

    def test_note_roundtrip(self):
        self._write_fn("0x1000")
        note = {
            "addr": "0x1000",
            "status": "verified",
            "summary": "Entry point",
            "claims": [],
            "name": "entry",
            "name_guess": "entry",
            "params": {}, "locals": {}, "tags": [],
        }
        self._store.put_note("0x1000", note)
        result = self._store.note("0x1000")
        self.assertIsNotNone(result)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["name"], "entry")

    def test_note_atomic_write(self):
        # Verify .tmp file is not left behind after put_note
        self._write_fn("0x1000")
        note = {"addr": "0x1000", "status": "auto", "summary": "test"}
        self._store.put_note("0x1000", note)
        tmp_files = list(Path(self._tmp).glob("**/*.tmp"))
        self.assertEqual(tmp_files, [])

    def test_name_map(self):
        self._write_fn("0x1000", name="known_name")
        self._write_fn("0x2000", name="FUN_2000")
        # functions() reads functions.json — write it
        index = [
            {"addr": "0x1000", "name": "known_name"},
            {"addr": "0x2000", "name": "FUN_2000"},
        ]
        (Path(self._tmp) / "functions.json").write_text(json.dumps(index))
        # Put note with new name for 0x2000
        self._store.put_note("0x2000", {
            "addr": "0x2000", "status": "verified",
            "summary": "test", "name": "my_func", "name_guess": "my_func",
        })
        nm = self._store.name_map()
        self.assertIn("known_name", nm)
        self.assertIn("my_func", nm)
        self.assertNotIn("FUN_2000", nm)

    def test_functions_index(self):
        self._write_fn("0x1000")
        self._write_fn("0x2000")
        # Build index manually — store reads functions.json
        index = [{"addr": "0x1000", "name": "fn1"}, {"addr": "0x2000", "name": "fn2"}]
        (Path(self._tmp) / "functions.json").write_text(json.dumps(index))
        funcs = self._store.functions()
        self.assertEqual(len(funcs), 2)

    def test_strings(self):
        strings = [{"addr": "0x3000", "value": "hello"}, {"addr": "0x3010", "value": "world"}]
        (Path(self._tmp) / "strings.json").write_text(json.dumps(strings))
        result = self._store.strings()
        self.assertEqual(len(result), 2)

    def test_imports(self):
        imports = [{"name": "read", "type": "func"}, {"name": "write", "type": "func"}]
        (Path(self._tmp) / "imports.json").write_text(json.dumps(imports))
        result = self._store.imports()
        self.assertEqual(len(result), 2)

    def test_callgraph(self):
        edges = [{"from": "0x1000", "to": "0x2000", "kind": "call"}]
        (Path(self._tmp) / "callgraph.json").write_text(json.dumps(edges))
        result = self._store.callgraph()
        self.assertEqual(len(result), 1)

    def test_missing_function_returns_falsy(self):
        result = self._store.function("0xdeadbeef")
        # Returns None or empty dict — both falsy
        self.assertFalse(result)

    def test_missing_note_returns_none(self):
        result = self._store.note("0xdeadbeef")
        self.assertIsNone(result)


if __name__ == '__main__':
    unittest.main()
