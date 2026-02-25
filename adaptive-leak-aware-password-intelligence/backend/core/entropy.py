"""
Entropy & Probability Modeling Module
======================================
Implements Shannon entropy, charset entropy, and pattern-based scoring
for the Adaptive Leak-Aware Password Intelligence System.

Author: Adaptive LAPIS Research Team
Purpose: Defensive cybersecurity research — password risk assessment
"""

import math
import re
from collections import Counter


# ─────────────────────────────────────────────
# Character Set Definitions
# ─────────────────────────────────────────────

CHARSETS = {
    "lowercase": (r"[a-z]", 26),
    "uppercase": (r"[A-Z]", 26),
    "digits":    (r"[0-9]", 10),
    "special":   (r"[^a-zA-Z0-9]", 32),
}

# Common keyboard walk patterns
KEYBOARD_WALKS = [
    "qwerty", "qwertyuiop", "asdf", "asdfghjkl", "zxcvbn",
    "1234567890", "12345", "123456", "1234567", "12345678",
    "password", "passw0rd", "admin", "letmein", "welcome",
    "monkey", "dragon", "master", "sunshine", "princess",
    "qwer1234", "abc123", "iloveyou", "ninja", "solo",
]

# Repeating pattern regex
REPEAT_PATTERN    = re.compile(r"(.)\1{2,}")           # aaa, 111
SEQUENCE_PATTERN  = re.compile(r"(012|123|234|345|456|567|678|789|890|"
                                r"abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|"
                                r"jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|"
                                r"stu|tuv|uvw|vwx|wxy|xyz)", re.IGNORECASE)
YEAR_PATTERN      = re.compile(r"(19[5-9]\d|20[0-2]\d)")
DATE_PATTERN      = re.compile(r"\b(0?[1-9]|[12]\d|3[01])[/\-](0?[1-9]|1[0-2])\b")
LEET_MAP          = str.maketrans("@3!10$", "aeiios")  # simple leet normalization


# ─────────────────────────────────────────────
# Shannon Entropy
# ─────────────────────────────────────────────

def shannon_entropy(password: str) -> float:
    """
    Calculate Shannon entropy of a password string.

    H = -Σ p(x) * log2(p(x))

    Higher entropy → more unpredictability.
    Max theoretical entropy for a truly random password is log2(charset_size).
    """
    if not password:
        return 0.0

    length = len(password)
    freq = Counter(password)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 4)


# ─────────────────────────────────────────────
# Charset Entropy (Theoretical)
# ─────────────────────────────────────────────

def charset_entropy(password: str) -> dict:
    """
    Calculate theoretical (charset-based) entropy.

    Formula: H = L × log2(N)
    where L = password length, N = charset pool size

    Returns both the raw value and the detected charsets.
    """
    pool_size = 0
    detected = []

    for name, (pattern, size) in CHARSETS.items():
        if re.search(pattern, password):
            pool_size += size
            detected.append(name)

    if pool_size == 0:
        return {"entropy": 0.0, "pool_size": 0, "charsets": []}

    H = len(password) * math.log2(pool_size)
    return {
        "entropy": round(H, 4),
        "pool_size": pool_size,
        "charsets": detected,
        "length": len(password),
    }


# ─────────────────────────────────────────────
# Pattern Detection Engine
# ─────────────────────────────────────────────

def detect_patterns(password: str) -> dict:
    """
    Identify common weakening patterns in a password and return a
    structured report with per-pattern penalties.
    """
    findings = []
    penalty = 0.0

    pwd_lower = password.lower()
    pwd_leet  = password.lower().translate(LEET_MAP)

    # 1. Keyboard walk detection
    for walk in KEYBOARD_WALKS:
        if walk in pwd_lower or walk in pwd_leet:
            findings.append({
                "type": "keyboard_walk",
                "match": walk,
                "description": f"Contains common keyboard pattern: '{walk}'",
            })
            penalty += 2.0
            break  # one penalty per type

    # 2. Year-based patterns
    years = YEAR_PATTERN.findall(password)
    if years:
        findings.append({
            "type": "year_pattern",
            "match": years,
            "description": f"Contains year(s): {years}",
        })
        penalty += 1.5

    # 3. Repeated characters (aaa, 111)
    repeats = REPEAT_PATTERN.findall(password)
    if repeats:
        findings.append({
            "type": "repeated_chars",
            "match": repeats,
            "description": f"Repeated character sequences detected",
        })
        penalty += 1.5

    # 4. Sequential character strings (abc, 123)
    sequences = SEQUENCE_PATTERN.findall(password)
    if sequences:
        findings.append({
            "type": "sequential_chars",
            "match": sequences,
            "description": f"Sequential character patterns detected: {sequences}",
        })
        penalty += 1.0

    # 5. Date patterns
    dates = DATE_PATTERN.findall(password)
    if dates:
        findings.append({
            "type": "date_pattern",
            "match": dates,
            "description": f"Date-like pattern detected",
        })
        penalty += 1.0

    # 6. All-same-case check
    if password.islower() or password.isupper():
        findings.append({
            "type": "single_case",
            "match": None,
            "description": "Password uses only one character case",
        })
        penalty += 0.5

    # 7. Leet-speak normalized match against common words
    common_words = ["password", "passw0rd", "p4ssword", "admin", "qwerty",
                    "letmein", "welcome", "monkey", "dragon", "login"]
    for word in common_words:
        if word in pwd_leet:
            findings.append({
                "type": "dictionary_word",
                "match": word,
                "description": f"Common word '{word}' (or its leet variant) detected",
            })
            penalty += 2.5
            break

    return {
        "findings": findings,
        "total_penalty": round(min(penalty, 10.0), 2),  # cap penalty at 10
        "pattern_count": len(findings),
    }


# ─────────────────────────────────────────────
# Combined Entropy Score
# ─────────────────────────────────────────────

def combined_entropy_score(password: str) -> dict:
    """
    Compute a composite entropy score (0–100) combining:
    - Shannon entropy
    - Charset entropy (normalized)
    - Pattern penalties

    Returns a rich dict for use by the scoring engine.
    """
    shannon  = shannon_entropy(password)
    charset  = charset_entropy(password)
    patterns = detect_patterns(password)

    # Normalize shannon (max ~4 bits/char for real-world passwords)
    shannon_norm  = min(shannon / 4.0, 1.0) * 40   # max 40 pts

    # Normalize charset entropy (scale: 0–200 bits → 0–60 pts)
    charset_raw   = charset["entropy"]
    charset_norm  = min(charset_raw / 200.0, 1.0) * 60  # max 60 pts

    base_score    = shannon_norm + charset_norm
    penalty       = patterns["total_penalty"] * 2  # each penalty point → 2 pts deducted
    final_score   = max(0.0, round(base_score - penalty, 2))

    return {
        "shannon_entropy":  shannon,
        "charset_entropy":  charset,
        "patterns":         patterns,
        "base_score":       round(base_score, 2),
        "penalty":          round(penalty, 2),
        "entropy_score":    min(final_score, 100.0),  # cap at 100
    }


# ─────────────────────────────────────────────
# Standalone test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    test_passwords = [
        "password123",
        "Tr0ub4dor&3",
        "qwerty2024",
        "X#9kP!mZq@7wL",
        "aaaaaa",
        "iloveyou1999",
    ]

    for pwd in test_passwords:
        result = combined_entropy_score(pwd)
        print(f"\n[{pwd}]")
        print(f"  Shannon Entropy : {result['shannon_entropy']} bits/char")
        print(f"  Charset Entropy : {result['charset_entropy']['entropy']} bits")
        print(f"  Entropy Score   : {result['entropy_score']} / 100")
        print(f"  Penalties       : {result['penalty']} ({result['patterns']['pattern_count']} patterns)")
