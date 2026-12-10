"""Tests for revvy.verify.evidence — claim verification logic."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from revvy.verify.evidence import verify_note, verify_names, _canon, _normalise_int


class _MockStore:
    def __init__(self, notes=None):
        self._notes = notes or {}

    def note(self, addr):
        return self._notes.get(addr)

    def function(self, addr):
        return None

    def resolve(self, target):
        return target

    def name_map(self):
        return {}


def _make_fn(**kwargs):
    base = {
        "addr": "0x1000",
        "name": "test_fn",
        "callees": [],
        "strings": [],
        "consts": [],
        "disasm": [],
        "body": [],
        "xrefs": [],
        "data_refs": [],
        "imports_used": [],
        "vars": [],
    }
    base.update(kwargs)
    return base


class TestCallEvidence(unittest.TestCase):
    def _fn(self):
        return _make_fn(
            callees=[
                {"at": "0x1010", "to": "0x2000", "name": "printf", "kind": "direct"},
                {"at": "0x1020", "to": "0x2010", "name": "malloc", "kind": "direct"},
                {"at": "0x1030", "to": "0x2020", "name": "free",   "kind": "direct"},
            ]
        )

    def _claim(self, text, evidence):
        return {"text": text, "evidence": evidence}

    def test_call_at_valid(self):
        fn = self._fn()
        raw = {"claims": [
            self._claim("calls printf", [{"kind": "call", "at": "0x1010", "callee": "printf"}])
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")
        self.assertEqual(len(r["failures"]), 0)

    def test_call_at_wrong_addr(self):
        fn = self._fn()
        raw = {"claims": [
            self._claim("calls printf", [{"kind": "call", "at": "0xdeadbeef", "callee": "printf"}])
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "unverified")
        self.assertGreater(len(r["failures"]), 0)

    def test_call_name_only_unique(self):
        fn = self._fn()
        raw = {"claims": [
            self._claim("calls malloc", [{"kind": "call", "callee": "malloc"}])
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_call_name_not_called(self):
        fn = self._fn()
        raw = {"claims": [
            self._claim("calls open", [{"kind": "call", "callee": "open"}])
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "unverified")

    def test_call_at_wrong_callee_name(self):
        fn = self._fn()
        raw = {"claims": [
            self._claim("calls printf", [{"kind": "call", "at": "0x1010", "callee": "malloc"}])
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "unverified")


class TestStringEvidence(unittest.TestCase):
    def _fn(self):
        return _make_fn(
            strings=[
                {"at": "0x1050", "addr": "0x3000", "value": "Hello world"},
                {"at": "0x1060", "addr": "0x3020", "value": "Error: %s"},
            ]
        )

    def test_string_by_value(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "prints hello", "evidence": [{"kind": "string", "value": "Hello world"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_string_substring(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "prints error", "evidence": [{"kind": "string", "value": "Error"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_string_not_found(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "prints secret", "evidence": [{"kind": "string", "value": "secret"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "unverified")

    def test_string_by_addr(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "uses string", "evidence": [{"kind": "string", "addr": "0x3000"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_string_addr_wrong_value(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "prints bye",
             "evidence": [{"kind": "string", "addr": "0x3000", "value": "Goodbye"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "unverified")


class TestImportEvidence(unittest.TestCase):
    def _fn(self):
        return _make_fn(imports_used=["read", "write", "close"])

    def test_import_found(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "reads from fd", "evidence": [{"kind": "import", "name": "read"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_import_case_insensitive(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "reads", "evidence": [{"kind": "import", "name": "READ"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_import_not_used(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "opens file", "evidence": [{"kind": "import", "name": "open"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "unverified")


class TestConstEvidence(unittest.TestCase):
    def _fn(self):
        return _make_fn(consts=[
            {"at": "0x1008", "value": "0x41"},
            {"at": "0x1012", "value": "255"},
        ])

    def test_const_by_value(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "uses 0x41", "evidence": [{"kind": "const", "value": "0x41"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_const_decimal_hex_equiv(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "uses 65", "evidence": [{"kind": "const", "value": "65"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_const_at(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "uses 0x41", "evidence": [{"kind": "const", "at": "0x1008"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_const_wrong_value(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "uses 0xff", "evidence": [{"kind": "const", "value": "0xff"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        # 255 decimal == 0xff, so this should pass
        self.assertEqual(r["status"], "verified")

    def test_const_truly_wrong(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "uses 0x1337", "evidence": [{"kind": "const", "value": "0x1337"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "unverified")


class TestLineEvidence(unittest.TestCase):
    def _fn(self):
        return _make_fn(disasm=[
            ["0x1000", "push", "rbp"],
            ["0x1001", "mov", "rsp,rbp"],
            ["0x1004", "call", "printf"],
        ])

    def test_line_valid(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "calls at 0x1004", "evidence": [{"kind": "line", "at": "0x1004"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "verified")

    def test_line_outside(self):
        fn = self._fn()
        raw = {"claims": [
            {"text": "blah", "evidence": [{"kind": "line", "at": "0xdeadbeef"}]}
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "unverified")


class TestVerifyNames(unittest.TestCase):
    def _fn(self):
        return _make_fn(vars=[
            {"name": "param1", "kind": "param", "type": "int *"},
            {"name": "local_buf", "kind": "local", "type": "char[64]"},
            {"name": "local_len", "kind": "local", "type": "int"},
        ])

    def test_valid_rename(self):
        fn = self._fn()
        raw = {
            "name_guess": "read_input",
            "params": {"param1": "buf"},
            "locals": {"local_buf": "input_buffer"},
        }
        p, l, failures = verify_names(raw, fn)
        self.assertIn("buf", p.values())
        self.assertIn("input_buffer", l.values())
        self.assertEqual(failures, [])

    def test_invalid_name_guess(self):
        fn = self._fn()
        raw = {"name_guess": "FUN_001234", "params": {}, "locals": {}}
        p, l, failures = verify_names(raw, fn)
        self.assertGreater(len(failures), 0)

    def test_nonexistent_local(self):
        fn = self._fn()
        raw = {"name_guess": "my_func", "params": {}, "locals": {"does_not_exist": "foo"}}
        p, l, failures = verify_names(raw, fn)
        self.assertGreater(len(failures), 0)

    def test_param_as_local_rejected(self):
        fn = self._fn()
        raw = {"name_guess": "fn", "params": {}, "locals": {"param1": "new_name"}}
        p, l, failures = verify_names(raw, fn)
        self.assertGreater(len(failures), 0)

    def test_invalid_var_name(self):
        fn = self._fn()
        raw = {"name_guess": "fn", "params": {}, "locals": {"local_buf": "123bad"}}
        p, l, failures = verify_names(raw, fn)
        self.assertGreater(len(failures), 0)


class TestCanon(unittest.TestCase):
    def test_hex_normalisation(self):
        self.assertEqual(_canon("0x001000"), "0x1000")
        self.assertEqual(_canon("0X001000"), "0x1000")
        self.assertEqual(_canon("FUN_001000"), "0x1000")
        self.assertEqual(_canon("0"), "0x0")

    def test_normalise_int(self):
        self.assertEqual(_normalise_int("0x41"), "65")
        self.assertEqual(_normalise_int("65"), "65")
        self.assertEqual(_normalise_int("0xFF"), "255")
        self.assertIsNone(_normalise_int(""))
        self.assertIsNone(_normalise_int("hello"))


class TestMultiClaim(unittest.TestCase):
    def test_partial_status(self):
        fn = _make_fn(
            callees=[{"at": "0x1010", "to": "0x2000", "name": "puts", "kind": "direct"}],
            strings=[{"at": "0x1050", "addr": "0x3000", "value": "hello"}],
        )
        raw = {"claims": [
            {"text": "calls puts", "evidence": [{"kind": "call", "callee": "puts"}]},
            {"text": "prints secret", "evidence": [{"kind": "string", "value": "secret"}]},
        ]}
        r = verify_note(raw, fn, _MockStore())
        self.assertEqual(r["status"], "partial")
        self.assertEqual(len(r["good_claims"]), 1)
        self.assertEqual(len(r["bad_claims"]), 1)


if __name__ == '__main__':
    unittest.main()
