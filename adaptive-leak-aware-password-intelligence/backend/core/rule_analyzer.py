"""
Rule-Based Password Strength Analyzer
=======================================
Implements NIST SP 800-63B-aligned and industry-standard password
strength rules. Assigns scores, generates feedback, and classifies
password quality using a weighted multi-factor system.

Author: Adaptive LAPIS Research Team
Reference: NIST SP 800-63B, OWASP Password Strength Guidelines
"""

import re
import math
from dataclasses import dataclass, field
from typing import List


# ─────────────────────────────────────────────
# Rule Definitions
# ─────────────────────────────────────────────

@dataclass
class RuleResult:
    rule_id:     str
    description: str
    passed:      bool
    score:       float
    max_score:   float
    feedback:    str


@dataclass
class RuleAnalysis:
    password_length:  int
    rules:            List[RuleResult]
    total_score:      float
    max_score:        float
    percentage:       float
    grade:            str    # A, B, C, D, F
    category:         str    # Very Weak → Very Strong
    positive_feedback: List[str]
    improvement_tips:  List[str]


# ─────────────────────────────────────────────
# Individual Rule Checks
# ─────────────────────────────────────────────

def _check_length(pwd: str) -> RuleResult:
    n = len(pwd)
    if n >= 16:
        score, feedback = 20, "Excellent length (16+ chars) ✓"
    elif n >= 12:
        score, feedback = 16, "Good length (12–15 chars) ✓"
    elif n >= 10:
        score, feedback = 12, "Acceptable length (10–11 chars)"
    elif n >= 8:
        score, feedback = 8,  "Minimum length met (8–9 chars) — aim for 12+"
    elif n >= 6:
        score, feedback = 4,  "Short password — 6-7 chars is weak"
    else:
        score, feedback = 0,  "Password is dangerously short"

    return RuleResult(
        rule_id="R01_LENGTH",
        description="Password length",
        passed=n >= 8,
        score=score,
        max_score=20,
        feedback=feedback,
    )


def _check_uppercase(pwd: str) -> RuleResult:
    has = bool(re.search(r"[A-Z]", pwd))
    count = len(re.findall(r"[A-Z]", pwd))
    if count >= 3:   score = 10
    elif count >= 1: score = 7
    else:            score = 0

    return RuleResult(
        rule_id="R02_UPPERCASE",
        description="Contains uppercase letters",
        passed=has,
        score=score,
        max_score=10,
        feedback="Good use of uppercase" if has else "Add UPPERCASE letters",
    )


def _check_lowercase(pwd: str) -> RuleResult:
    has   = bool(re.search(r"[a-z]", pwd))
    count = len(re.findall(r"[a-z]", pwd))
    score = min(10, count * 2) if has else 0

    return RuleResult(
        rule_id="R03_LOWERCASE",
        description="Contains lowercase letters",
        passed=has,
        score=min(score, 10),
        max_score=10,
        feedback="Good use of lowercase" if has else "Add lowercase letters",
    )


def _check_digits(pwd: str) -> RuleResult:
    digits = re.findall(r"[0-9]", pwd)
    count  = len(digits)
    if count >= 3:   score, msg = 10, "Multiple digits used ✓"
    elif count == 2: score, msg = 8,  "Two digits present"
    elif count == 1: score, msg = 6,  "Only one digit — add more"
    else:            score, msg = 0,  "No digits — add numbers for strength"

    return RuleResult(
        rule_id="R04_DIGITS",
        description="Contains numeric digits",
        passed=count > 0,
        score=score,
        max_score=10,
        feedback=msg,
    )


def _check_special(pwd: str) -> RuleResult:
    special = re.findall(r"[^a-zA-Z0-9]", pwd)
    count   = len(special)
    if count >= 3:   score, msg = 15, "Rich use of special characters ✓"
    elif count == 2: score, msg = 12, "Good special character use"
    elif count == 1: score, msg = 8,  "One special char — add more"
    else:            score, msg = 0,  "No special characters — add !@#$%^&*"

    return RuleResult(
        rule_id="R05_SPECIAL",
        description="Contains special characters",
        passed=count > 0,
        score=score,
        max_score=15,
        feedback=msg,
    )


def _check_charset_diversity(pwd: str) -> RuleResult:
    """Reward passwords that use all four character classes."""
    types_used = 0
    if re.search(r"[a-z]", pwd): types_used += 1
    if re.search(r"[A-Z]", pwd): types_used += 1
    if re.search(r"[0-9]", pwd): types_used += 1
    if re.search(r"[^a-zA-Z0-9]", pwd): types_used += 1

    scores = {1: 0, 2: 5, 3: 10, 4: 15}
    score  = scores.get(types_used, 0)
    passed = types_used >= 3

    return RuleResult(
        rule_id="R06_DIVERSITY",
        description="Character set diversity",
        passed=passed,
        score=score,
        max_score=15,
        feedback=f"Uses {types_used}/4 character types" + (" ✓" if passed else " — use all 4 types"),
    )


def _check_no_repetition(pwd: str) -> RuleResult:
    """Penalise excessive character repetition."""
    repeat = re.search(r"(.)\1{2,}", pwd)
    has_repeat = repeat is not None

    # Check for sequential repeats of same block
    double_block = len(pwd) > 4 and any(
        pwd[i:i+2] == pwd[i+2:i+4]
        for i in range(len(pwd)-3)
    )

    if has_repeat or double_block:
        score = 0
        msg   = "Avoid repeated characters or patterns (aaa, abab)"
    else:
        score = 10
        msg   = "No excessive repetition ✓"

    return RuleResult(
        rule_id="R07_NO_REPEAT",
        description="Avoids character repetition",
        passed=not has_repeat,
        score=score,
        max_score=10,
        feedback=msg,
    )


def _check_no_common_pattern(pwd: str) -> RuleResult:
    """Penalise passwords matching common patterns (keyboard walks, dict words)."""
    lowered = pwd.lower()
    common  = ["password", "qwerty", "123456", "letmein", "admin",
               "welcome", "monkey", "iloveyou", "dragon", "master",
               "sunshine", "princess", "soccer", "batman"]

    matched = [w for w in common if w in lowered]
    if matched:
        score = 0
        msg   = f"Contains common word/pattern: {matched[0]}"
    else:
        score = 10
        msg   = "No common weak patterns detected ✓"

    return RuleResult(
        rule_id="R08_NO_COMMON",
        description="Avoids common patterns",
        passed=not bool(matched),
        score=score,
        max_score=10,
        feedback=msg,
    )


def _check_no_sequential(pwd: str) -> RuleResult:
    """Flag sequential runs: 123, abc, xyz."""
    seq_pat = re.search(
        r"(012|123|234|345|456|567|678|789|890|"
        r"abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|"
        r"nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)",
        pwd, re.IGNORECASE
    )
    passed = seq_pat is None
    return RuleResult(
        rule_id="R09_NO_SEQ",
        description="Avoids sequential characters",
        passed=passed,
        score=5 if passed else 0,
        max_score=5,
        feedback="No sequential patterns ✓" if passed else
                 f"Sequential pattern '{seq_pat.group()}' detected — avoid abc, 123",
    )


def _check_no_spaces(pwd: str) -> RuleResult:
    """Bonus point for password using spaces (passphrase style) or no leading/trailing spaces."""
    has_spaces = " " in pwd.strip()
    has_leading_trailing = pwd != pwd.strip()

    if has_leading_trailing:
        score, msg, passed = 0, "Avoid leading/trailing spaces", False
    else:
        score, msg, passed = 5, "Clean spacing ✓", True

    return RuleResult(
        rule_id="R10_SPACING",
        description="No leading/trailing spaces",
        passed=passed,
        score=score,
        max_score=5,
        feedback=msg,
    )


# ─────────────────────────────────────────────
# Grade & Category Mapping
# ─────────────────────────────────────────────

def _grade(pct: float) -> tuple:
    if pct >= 90: return "A+", "Very Strong"
    if pct >= 80: return "A",  "Strong"
    if pct >= 70: return "B",  "Moderately Strong"
    if pct >= 60: return "C",  "Moderate"
    if pct >= 45: return "D",  "Weak"
    return "F", "Very Weak"


# ─────────────────────────────────────────────
# Master Analysis Function
# ─────────────────────────────────────────────

RULE_FUNCTIONS = [
    _check_length,
    _check_uppercase,
    _check_lowercase,
    _check_digits,
    _check_special,
    _check_charset_diversity,
    _check_no_repetition,
    _check_no_common_pattern,
    _check_no_sequential,
    _check_no_spaces,
]


def analyze_password(password: str) -> RuleAnalysis:
    """
    Run all rules against the password and produce a comprehensive
    RuleAnalysis object with scores, feedback, and improvement tips.
    """
    rules      = [fn(password) for fn in RULE_FUNCTIONS]
    total      = sum(r.score for r in rules)
    max_total  = sum(r.max_score for r in rules)
    pct        = round((total / max_total) * 100, 1)
    grade, cat = _grade(pct)

    positive = [r.feedback for r in rules if r.passed and "✓" in r.feedback]
    tips     = [r.feedback for r in rules if not r.passed]

    return RuleAnalysis(
        password_length   = len(password),
        rules             = rules,
        total_score       = total,
        max_score         = max_total,
        percentage        = pct,
        grade             = grade,
        category          = cat,
        positive_feedback = positive,
        improvement_tips  = tips,
    )


def analysis_to_dict(a: RuleAnalysis) -> dict:
    return {
        "password_length":   a.password_length,
        "total_score":       a.total_score,
        "max_score":         a.max_score,
        "percentage":        a.percentage,
        "grade":             a.grade,
        "category":          a.category,
        "positive_feedback": a.positive_feedback,
        "improvement_tips":  a.improvement_tips,
        "rules": [
            {
                "rule_id":     r.rule_id,
                "description": r.description,
                "passed":      r.passed,
                "score":       r.score,
                "max_score":   r.max_score,
                "feedback":    r.feedback,
            }
            for r in a.rules
        ],
    }


# ─────────────────────────────────────────────
# Standalone test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    test_passwords = [
        "password123",
        "Tr0ub4dor&3",
        "qwerty2024",
        "X#9kP!mZq@7wL*9",
        "aaa",
        "iloveyou1999!",
    ]

    for pwd in test_passwords:
        a = analyze_password(pwd)
        print(f"\n{'─'*50}")
        print(f"Password  : {pwd}")
        print(f"Score     : {a.total_score}/{a.max_score} ({a.percentage}%)")
        print(f"Grade     : {a.grade} — {a.category}")
        if a.improvement_tips:
            print(f"Tips      : {a.improvement_tips[0]}")
