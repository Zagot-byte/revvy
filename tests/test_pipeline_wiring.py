"""Integration: gate -> r2 -> ghidra -> normalise -> frontier must leave real artifacts.

Unit tests passed while the pipeline was broken (wrong filenames, swallowed
errors), so this runs the real driver on a tiny sample with no LLM reachable
and asserts on the files the early stages produce. Skipped without Ghidra/r2.
"""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

SAMPLE = Path(__file__).parent / "samples" / "hello"
GHIDRA = os.environ.get("GHIDRA_DIR") or "/opt/ghidra"
EARLY = ("gate", "r2", "ghidra", "normalise", "noise", "frontier")


@unittest.skipUnless(
    SAMPLE.exists() and shutil.which("r2") and Path(GHIDRA, "support").exists(),
    "needs tests/samples/hello, radare2 and Ghidra",
)
class PipelineWiring(unittest.TestCase):
    def test_early_stages_produce_artifacts(self):
        from revvy.cli import main

        with tempfile.TemporaryDirectory() as out:
            # LLM is unreachable on purpose: only the early stages are under test.
            main(["run", str(SAMPLE), "--ghidra", GHIDRA, "--no-apply",
                  "--no-rewrite", "--provider", "ollama", "--model", "none",
                  "--out", out])
            dirs = [p for p in Path(out).iterdir() if p.is_dir()]
            self.assertTrue(dirs, "no work dir created")
            work = dirs[0]
            for name in ("meta.json", "functions.json", "frontier.json"):
                self.assertTrue((work / name).exists(),
                                f"{name} missing: {sorted(p.name for p in work.iterdir())}")
            self.assertTrue(json.loads((work / "functions.json").read_text()),
                            "normalise produced no functions")
            trail = work / "trail.jsonl"
            if trail.exists():
                errs = [json.loads(l) for l in trail.read_text().splitlines()
                        if '"ev": "error"' in l]
                bad = [e for e in errs if e.get("stage") in EARLY]
                self.assertFalse(bad, bad)


if __name__ == "__main__":
    unittest.main()
