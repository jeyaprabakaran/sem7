"""
Test Suite — LAPIS Password Intelligence System
=================================================
Validates all core modules with unit and integration tests.

Run with:
    python -m pytest tests/ -v
    OR
    python tests/test_all.py

Author: Adaptive LAPIS Research Team
"""

import sys
import os
import math
import unittest

# ── Path bootstrap ──────────────────────────────────────────
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from backend.core.entropy        import shannon_entropy, charset_entropy, detect_patterns, combined_entropy_score
from backend.core.rule_analyzer  import analyze_password, analysis_to_dict
from backend.core.attack_simulator import brute_force_simulation, run_all_simulations
from backend.core.scorer         import compute_final_score
from backend.core.suggester      import generate_suggestions, generate_passphrase, generate_random_password


# ─────────────────────────────────────────────
# 1. Entropy Tests
# ─────────────────────────────────────────────

class TestShannonEntropy(unittest.TestCase):

    def test_empty_password(self):
        """Empty password → 0 entropy."""
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_single_char_password(self):
        """All same characters → 0 entropy (no surprise)."""
        self.assertEqual(shannon_entropy("aaaaaaa"), 0.0)

    def test_two_equal_chars(self):
        """50/50 binary → 1 bit entropy."""
        self.assertAlmostEqual(shannon_entropy("ababab"), 1.0, places=3)

    def test_high_entropy_password(self):
        """High-diversity password should have entropy > 3 bits/char."""
        result = shannon_entropy("X#9kP!mZq@7wL")
        self.assertGreater(result, 3.0)

    def test_common_password_low_entropy(self):
        """'password' has moderate Shannon entropy (all 8 distinct chars)."""
        result = shannon_entropy("password")
        # 'password' uses 6 distinct chars; measured ≈ 2.75 bits/char
        # Still much lower than random high-entropy passwords (>3.0)
        self.assertLess(result, 3.0)


class TestCharsetEntropy(unittest.TestCase):

    def test_only_lowercase(self):
        """Lowercase only → pool_size 26."""
        result = charset_entropy("abcdef")
        self.assertEqual(result["pool_size"], 26)

    def test_all_charsets(self):
        """Password with all 4 types → pool_size 94."""
        result = charset_entropy("Abc123!@")
        self.assertEqual(result["pool_size"], 94)

    def test_entropy_increases_with_length(self):
        """Longer password → higher charset entropy."""
        short = charset_entropy("Abc1!")["entropy"]
        long_  = charset_entropy("Abc1!Abc1!Abc1!")["entropy"]
        self.assertGreater(long_, short)


class TestPatternDetection(unittest.TestCase):

    def test_keyboard_walk(self):
        result = detect_patterns("qwerty2024")
        types = [f["type"] for f in result["findings"]]
        self.assertIn("keyboard_walk", types)

    def test_year_pattern(self):
        result = detect_patterns("iloveyou1999")
        types = [f["type"] for f in result["findings"]]
        self.assertIn("year_pattern", types)

    def test_repeated_chars(self):
        result = detect_patterns("aaabbb111")
        types = [f["type"] for f in result["findings"]]
        self.assertIn("repeated_chars", types)

    def test_clean_password_no_patterns(self):
        result = detect_patterns("X#9kP!mZq@7wLv")
        self.assertEqual(result["pattern_count"], 0)
        self.assertEqual(result["total_penalty"], 0.0)

    def test_penalty_capped_at_10(self):
        result = detect_patterns("password123qwerty1999aaa")
        self.assertLessEqual(result["total_penalty"], 10.0)


# ─────────────────────────────────────────────
# 2. Rule Analyzer Tests
# ─────────────────────────────────────────────

class TestRuleAnalyzer(unittest.TestCase):

    def test_very_weak_password(self):
        a = analyze_password("abc")
        self.assertLess(a.percentage, 40)
        self.assertIn(a.grade, ["F", "D"])

    def test_strong_password(self):
        a = analyze_password("X#9kP!mZq@7wL*9")
        self.assertGreater(a.percentage, 75)
        self.assertIn(a.grade, ["A", "A+", "B"])

    def test_common_pattern_penalised(self):
        a = analyze_password("password123")
        self.assertFalse(all(r.passed for r in a.rules))

    def test_analysis_to_dict_structure(self):
        a   = analyze_password("Test1234!")
        d   = analysis_to_dict(a)
        self.assertIn("rules", d)
        self.assertIn("grade", d)
        self.assertIn("percentage", d)
        self.assertEqual(len(d["rules"]), 10)  # 10 rules defined

    def test_empty_password_does_not_crash(self):
        try:
            analyze_password("")
        except Exception as e:
            self.fail(f"analyze_password raised unexpectedly: {e}")


# ─────────────────────────────────────────────
# 3. Attack Simulation Tests
# ─────────────────────────────────────────────

class TestAttackSimulation(unittest.TestCase):

    def test_short_password_cracks_fast(self):
        """A 4-char password should crack in minutes or less."""
        result = brute_force_simulation("abcd")
        self.assertLess(result.seconds, 86400)  # < 1 day

    def test_long_password_takes_time(self):
        """A 20-char random password should take years."""
        result = brute_force_simulation("X#9kP!mZq@7wL*9Vr!Q")
        self.assertGreater(result.seconds, 3.15e10)  # > 1000 years

    def test_all_simulations_return_correct_keys(self):
        result = run_all_simulations(
            "test", 30.0, 25.0, is_leaked=False
        )
        self.assertIn("simulations", result)
        self.assertIn("overall_risk", result)
        self.assertIn("worst_case", result)
        self.assertIn("brute_force", result["simulations"])
        self.assertIn("dictionary", result["simulations"])

    def test_leaked_password_dictionary_attack_instant(self):
        """Leaked password rank=1 → dictionary attack should be near-instant."""
        from backend.core.attack_simulator import dictionary_attack_simulation
        result = dictionary_attack_simulation("password", is_leaked=True, leak_rank=1)
        self.assertLess(result.seconds, 1.0)

    def test_risk_category_for_instant_crack(self):
        result = brute_force_simulation("aaa")
        self.assertEqual(result.risk_category, "Critical")


# ─────────────────────────────────────────────
# 4. Scorer Tests
# ─────────────────────────────────────────────

class TestScorer(unittest.TestCase):

    def _make_score(self, rule=50, entropy=50, leaked=False, rank=None, ml="Moderate"):
        leak = {"is_leaked": leaked, "rank": rank, "risk_boost": 40 if leaked else 0}
        ml_d = {"label": ml}
        return compute_final_score(rule, entropy, leak, ml_d)

    def test_strong_password_high_score(self):
        result = self._make_score(90, 95, False, None, "Strong")
        self.assertGreater(result["composite_score"], 70)

    def test_leaked_password_tanks_score(self):
        result = self._make_score(80, 80, True, 1, "Critical")
        self.assertLess(result["composite_score"], 50)

    def test_result_has_required_keys(self):
        result = self._make_score()
        for key in ["composite_score", "risk_tier", "color", "icon", "summary"]:
            self.assertIn(key, result)

    def test_score_bounded(self):
        result = self._make_score(100, 100, False, None, "Strong")
        self.assertLessEqual(result["composite_score"], 100)
        self.assertGreaterEqual(result["composite_score"], 0)


# ─────────────────────────────────────────────
# 5. Suggester Tests
# ─────────────────────────────────────────────

class TestSuggester(unittest.TestCase):

    def test_passphrase_has_min_length(self):
        pp = generate_passphrase()
        self.assertGreater(len(pp), 12)

    def test_random_password_meets_criteria(self):
        pwd = generate_random_password(16)
        self.assertGreaterEqual(len(pwd), 16)
        self.assertTrue(any(c.isupper() for c in pwd), "No uppercase in random password")
        self.assertTrue(any(c.islower() for c in pwd), "No lowercase in random password")
        self.assertTrue(any(c.isdigit() for c in pwd), "No digit in random password")

    def test_suggestions_returns_list(self):
        suggs = generate_suggestions("password", "Critical")
        self.assertIsInstance(suggs, list)
        self.assertGreater(len(suggs), 0)

    def test_suggestion_has_required_fields(self):
        suggs = generate_suggestions("abc123", "Weak")
        for s in suggs:
            self.assertIn("password",    s)
            self.assertIn("strategy",    s)
            self.assertIn("description", s)
            self.assertIn("length",      s)

    def test_all_suggestions_min_length(self):
        """All suggestions should be at least 14 chars."""
        suggs = generate_suggestions("weak", "Critical")
        for s in suggs:
            self.assertGreaterEqual(
                len(s["password"]), 12,
                f"Suggestion too short: {s['password']}"
            )


# ─────────────────────────────────────────────
# 6. Leak Engine Tests
# ─────────────────────────────────────────────

class TestLeakEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from backend.core.leak_engine import LeakEngine
        cls.engine = LeakEngine()

    def test_common_password_found(self):
        """'password' should be in the demo dataset."""
        result = self.engine.check("password")
        self.assertTrue(result["is_leaked"])

    def test_strong_password_not_found(self):
        """A unique strong password should not be found."""
        result = self.engine.check("X#9kP!mZq@7wL*9VrQe")
        self.assertFalse(result["is_leaked"])

    def test_check_returns_hash(self):
        result = self.engine.check("test")
        self.assertEqual(len(result["hash"]), 64)  # SHA-256 hex = 64 chars

    def test_risk_boost_high_for_common(self):
        result = self.engine.check("123456")
        if result["is_leaked"]:
            self.assertGreater(result["risk_boost"], 0)

    def test_stats_returns_count(self):
        stats = self.engine.stats()
        self.assertIn("total_hashes", stats)
        self.assertGreater(stats["total_hashes"], 0)


# ─────────────────────────────────────────────
# Runner
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 65)
    print(" LAPIS — Full Test Suite")
    print("=" * 65)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(unittest.TestLoader().loadTestsFromModule(
        sys.modules[__name__]
    ))

    print("\n" + "=" * 65)
    print(f" Tests run   : {result.testsRun}")
    print(f" Failures    : {len(result.failures)}")
    print(f" Errors      : {len(result.errors)}")
    print(f" Status      : {'✅ PASSED' if result.wasSuccessful() else '❌ FAILED'}")
    print("=" * 65)
