"""
Attack Simulation Engine
==========================
Mathematically simulates brute-force, dictionary, hybrid, and GPU-based attacks
to estimate crack time and categorise risk.

ETHICAL NOTE: This module performs ONLY mathematical estimation.
No actual password cracking, rainbow tables, or hash reversal is performed.
Intended solely for defensive security awareness and education.

Author: Adaptive LAPIS Research Team
"""

import math
from dataclasses import dataclass
from typing import Optional


# ─────────────────────────────────────────────
# Attack Speed Constants (guesses per second)
# Based on publicly available GPU benchmarks (Hashcat, 2024)
# ─────────────────────────────────────────────

ATTACK_SPEEDS = {
    "CPU_single":       1_000,           # 1 K/s  — single-core CPU
    "CPU_multi":        100_000,         # 100 K/s — multi-core CPU
    "GPU_mid":          1_000_000_000,   # 1 B/s  — mid-range GPU (RTX 3060)
    "GPU_high":         10_000_000_000,  # 10 B/s — high-end GPU (RTX 4090)
    "GPU_cluster":      100_000_000_000, # 100 B/s — GPU cluster / cloud attack
    "ASIC_theoretical": 1_000_000_000_000,  # 1 T/s — theoretical ASIC
}

# Dictionary sizes
DICTIONARY_SIZES = {
    "rockyou":    14_344_391,   # RockYou wordlist
    "crackstation": 1_493_677_782,  # CrackStation combined
    "hybrid_variants": 500_000_000, # dictionary + mutations
}

# Human-readable time formatting thresholds
TIME_THRESHOLDS = [
    (1,                 "less than a second"),
    (60,                "{:.0f} second(s)"),
    (3_600,             "{:.1f} minute(s)"),
    (86_400,            "{:.1f} hour(s)"),
    (2_592_000,         "{:.1f} day(s)"),
    (31_536_000,        "{:.1f} month(s)"),
    (3_153_600_000,     "{:.1f} year(s)"),
    (float("inf"),      "centuries (computationally infeasible)"),
]


@dataclass
class AttackResult:
    attack_type:    str
    guesses_needed: float
    speed_gps:      float           # guesses per second
    seconds:        float
    human_time:     str
    risk_category:  str             # Low, Medium, High, Critical
    confidence:     str             # explanation


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _format_time(seconds: float) -> str:
    """Convert raw seconds to a human-readable time string."""
    if seconds < 1:
        return "less than a second"

    divisors = [
        (60,          "second(s)",  1),
        (3600,        "minute(s)",  60),
        (86400,       "hour(s)",    3600),
        (2592000,     "day(s)",     86400),
        (31536000,    "month(s)",   2592000),
        (3.15e9,      "year(s)",    31536000),
    ]

    for limit, unit, divisor in divisors:
        if seconds < limit:
            val = seconds / divisor
            return f"{val:.1f} {unit}"

    years = seconds / 31536000
    if years > 1e12:
        return "centuries (computationally infeasible)"
    return f"{years:.2e} year(s)"


def _risk_category(seconds: float) -> str:
    """Map estimated crack time to risk category."""
    if seconds < 1:
        return "Critical"
    if seconds < 3600:          # < 1 hour
        return "Critical"
    if seconds < 86400:         # < 1 day
        return "High"
    if seconds < 2_592_000:     # < 1 month
        return "High"
    if seconds < 31_536_000:    # < 1 year
        return "Medium"
    if seconds < 3.15e9:        # < 100 years
        return "Low"
    return "Very Low"


# ─────────────────────────────────────────────
# Charset Pool Size Estimation
# ─────────────────────────────────────────────

def estimate_charset_pool(password: str) -> int:
    """
    Determine the effective charset pool size for brute-force estimation.
    Reflects what an attacker must search through character by character.
    """
    pool = 0
    import re
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"[0-9]", password): pool += 10
    if re.search(r"[^a-zA-Z0-9]", password): pool += 32
    return max(pool, 26)  # at least lowercase alphabet


# ─────────────────────────────────────────────
# Attack Simulations
# ─────────────────────────────────────────────

def brute_force_simulation(password: str, speed_key: str = "GPU_high") -> AttackResult:
    """
    Brute-force attack simulation.

    Keyspace = charset_pool ^ length
    Time = Keyspace / Speed (worst-case: entire search space)
    Expected time ≈ Keyspace / (2 × Speed)  (average case)
    """
    length     = len(password)
    pool       = estimate_charset_pool(password)
    keyspace   = pool ** length
    speed      = ATTACK_SPEEDS[speed_key]
    seconds    = keyspace / (2 * speed)   # average case

    return AttackResult(
        attack_type    = "Brute-Force",
        guesses_needed = keyspace,
        speed_gps      = speed,
        seconds        = seconds,
        human_time     = _format_time(seconds),
        risk_category  = _risk_category(seconds),
        confidence     = f"Pool={pool}, Length={length}, Keyspace=10^{math.log10(keyspace):.1f}",
    )


def dictionary_attack_simulation(
    password: str,
    is_leaked: bool = False,
    leak_rank: Optional[int] = None,
    speed_key: str = "GPU_high"
) -> AttackResult:
    """
    Dictionary attack simulation.

    If the password is in a known wordlist (e.g. RockYou), time is nearly instant.
    Otherwise, estimate based on the size of known dictionaries.
    """
    speed = ATTACK_SPEEDS[speed_key]

    if is_leaked and leak_rank is not None:
        # Attacker tries most common first — crack time is proportional to rank
        guesses  = max(1, leak_rank)
        seconds  = guesses / speed
        confidence = f"Found in leaked dataset at rank #{leak_rank:,}"
    elif is_leaked:
        guesses  = 1
        seconds  = 0.0
        confidence = "Password found in top of leaked dataset"
    else:
        # Try through full rockyou then crackstation
        guesses  = DICTIONARY_SIZES["rockyou"]
        seconds  = guesses / speed
        confidence = "Not found in common wordlists; estimated full dict traversal"

    return AttackResult(
        attack_type    = "Dictionary Attack",
        guesses_needed = guesses,
        speed_gps      = speed,
        seconds        = seconds,
        human_time     = _format_time(seconds),
        risk_category  = _risk_category(seconds),
        confidence     = confidence,
    )


def hybrid_attack_simulation(
    password: str,
    entropy_score: float,
    speed_key: str = "GPU_high"
) -> AttackResult:
    """
    Hybrid attack simulation (dictionary + rule mutations).

    Models attacks that take dictionary words and apply:
    - Leet substitutions (a→@, e→3, etc.)
    - Appended digits/years (password2024)
    - Capitalisation rules
    - Common suffix/prefix patterns

    Effective keyspace is reduced from full brute-force.
    """
    speed   = ATTACK_SPEEDS[speed_key]

    # Hybrid keyspace: wordlist × mutation_rules
    wordlist_size    = DICTIONARY_SIZES["rockyou"]
    mutation_factor  = 1000   # typical rule count in Hashcat
    guesses          = wordlist_size * mutation_factor

    # Adjust by entropy — higher entropy makes hybrid less effective
    efficiency = max(0.01, 1.0 - (entropy_score / 100.0))
    effective_guesses = guesses * efficiency

    seconds = effective_guesses / speed

    return AttackResult(
        attack_type    = "Hybrid Attack",
        guesses_needed = effective_guesses,
        speed_gps      = speed,
        seconds        = seconds,
        human_time     = _format_time(seconds),
        risk_category  = _risk_category(seconds),
        confidence     = (
            f"Wordlist={wordlist_size:,} × {mutation_factor} rules, "
            f"entropy-adjusted efficiency={efficiency:.2%}"
        ),
    )


def gpu_crack_estimation(
    password: str,
    charset_entropy_bits: float,
    speed_key: str = "GPU_high"
) -> AttackResult:
    """
    GPU-accelerated cracking estimation.

    Uses charset_entropy (H bits) to calculate expected time.
    Keyspace ≈ 2^H (theoretical)
    Time = 2^H / (2 × GPU_speed)  [average case]

    This mirrors real-world GPU benchmarks for MD5/NTLM/SHA-256.
    """
    speed    = ATTACK_SPEEDS[speed_key]
    keyspace = 2 ** charset_entropy_bits
    seconds  = keyspace / (2 * speed)

    return AttackResult(
        attack_type    = "GPU Cracking (SHA-256 benchmark)",
        guesses_needed = keyspace,
        speed_gps      = speed,
        seconds        = seconds,
        human_time     = _format_time(seconds),
        risk_category  = _risk_category(seconds),
        confidence     = (
            f"Charset entropy={charset_entropy_bits:.1f} bits, "
            f"Keyspace=2^{charset_entropy_bits:.1f}, "
            f"Speed={speed/1e9:.0f} B/s ({speed_key})"
        ),
    )


# ─────────────────────────────────────────────
# Master Simulation Runner
# ─────────────────────────────────────────────

def run_all_simulations(
    password: str,
    entropy_score: float,
    charset_entropy_bits: float,
    is_leaked: bool = False,
    leak_rank: Optional[int] = None,
    speed_key: str = "GPU_high",
) -> dict:
    """
    Run all four attack simulations and return a consolidated result.
    The worst-case (fastest crack) determines the overall risk.
    """
    results = {
        "brute_force":  brute_force_simulation(password, speed_key),
        "dictionary":   dictionary_attack_simulation(password, is_leaked, leak_rank, speed_key),
        "hybrid":       hybrid_attack_simulation(password, entropy_score, speed_key),
        "gpu_crack":    gpu_crack_estimation(password, charset_entropy_bits, speed_key),
    }

    # Find worst-case (minimum time = highest risk)
    worst = min(results.values(), key=lambda r: r.seconds)

    RISK_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Very Low": 0}
    overall_risk = max(
        (r.risk_category for r in results.values()),
        key=lambda x: RISK_ORDER.get(x, 0),
    )

    return {
        "simulations":   {k: _result_to_dict(v) for k, v in results.items()},
        "worst_case":    _result_to_dict(worst),
        "overall_risk":  overall_risk,
        "speed_profile": speed_key,
        "gpu_speed_gps": ATTACK_SPEEDS[speed_key],
    }


def _result_to_dict(r: AttackResult) -> dict:
    return {
        "attack_type":    r.attack_type,
        "guesses_needed": r.guesses_needed,
        "speed_gps":      r.speed_gps,
        "seconds":        r.seconds,
        "human_time":     r.human_time,
        "risk_category":  r.risk_category,
        "confidence":     r.confidence,
    }


# ─────────────────────────────────────────────
# Standalone test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    test_cases = [
        ("password123",   30.0, 40.0,  True, 1),
        ("Tr0ub4dor&3",   72.0, 95.0,  False, None),
        ("X#9kP!mZq@7wL", 95.0, 140.0, False, None),
    ]

    for pwd, ent, cse, leaked, rank in test_cases:
        res = run_all_simulations(pwd, ent, cse, leaked, rank)
        print(f"\n{'='*55}")
        print(f"Password    : {pwd}")
        print(f"Overall Risk: {res['overall_risk']}")
        print(f"Worst Case  : {res['worst_case']['human_time']} ({res['worst_case']['attack_type']})")
        for k, sim in res["simulations"].items():
            print(f"  [{sim['attack_type']:30s}] {sim['human_time']:35s} → {sim['risk_category']}")
