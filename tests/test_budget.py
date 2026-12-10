"""Tests for revvy.agent.budget — token budget calculation."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from revvy.agent.budget import Budget, DETAIL_LIMITS


class TestBudgetScaling(unittest.TestCase):
    def test_all_budgets_scale_with_ctx(self):
        b8k = Budget(8192)
        b32k = Budget(32768)
        # Larger context → larger budgets
        self.assertGreater(b32k.decomp_max, b8k.decomp_max)
        self.assertGreater(b32k.callees_max, b8k.callees_max)
        self.assertGreater(b32k.hard_stop, b8k.hard_stop)

    def test_detail_levels(self):
        b_low    = Budget(16384, "low")
        b_normal = Budget(16384, "normal")
        b_high   = Budget(16384, "high")
        self.assertLess(b_low.summary_words, b_normal.summary_words)
        self.assertLess(b_normal.summary_words, b_high.summary_words)
        self.assertLess(b_low.claims_max, b_normal.claims_max)

    def test_caps_respected(self):
        # Even with huge ctx, should not exceed caps
        b = Budget(1_000_000)
        self.assertLessEqual(b.decomp_max, 16000)
        self.assertLessEqual(b.callees_max, 6000)

    def test_estimate_round_trip(self):
        b = Budget(16384)
        text = "hello world " * 100
        est = b.estimate(text)
        # Should be in a reasonable range (120 chars / 3.5 ≈ 34 tokens)
        self.assertGreater(est, 10)
        self.assertLess(est, 500)

    def test_truncate(self):
        b = Budget(16384)
        text = "x" * 10000
        truncated = b.truncate(text, 100)
        self.assertLessEqual(b.estimate(truncated), 110)  # allow small overshoot
        self.assertLess(len(truncated), len(text))

    def test_truncate_no_op_on_short_text(self):
        b = Budget(16384)
        text = "short text"
        self.assertEqual(b.truncate(text, 1000), text)

    def test_recalibrate(self):
        b = Budget(16384)
        original_cpt = b.chars_per_token
        # Simulate seeing 1000 chars = 400 tokens (2.5 chars/tok)
        b.recalibrate(1000, 400)
        # Should move toward 2.5
        self.assertLess(b.chars_per_token, original_cpt)

    def test_unknown_detail_falls_back_to_normal(self):
        b = Budget(16384, "baddetail")
        b_normal = Budget(16384, "normal")
        self.assertEqual(b.claims_max, b_normal.claims_max)


if __name__ == '__main__':
    unittest.main()
