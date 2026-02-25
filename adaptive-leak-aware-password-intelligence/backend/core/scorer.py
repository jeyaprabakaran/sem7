"""
Final Risk Scorer
==================
Combines all sub-scores from the various analysis engines into a single,
weighted composite risk score and generates the final assessment report.

Weighted Scoring Formula:
  Final Score = (
      W_rule    × rule_score          +  (0.25)
      W_entropy × entropy_score       +  (0.30)
      W_leak    × leak_score          +  (0.25)
      W_ml      × ml_score            +  (0.20)
  ) / 100

Where each component is normalised to 0–100.

Author: Adaptive LAPIS Research Team
"""

from typing import Optional

# Weight distribution (must sum to 1.0)
WEIGHTS = {
    "rule":    0.25,
    "entropy": 0.30,
    "leak":    0.25,
    "ml":      0.20,
}

# ML label → normalised penalty score (higher = weaker password)
ML_LABEL_SCORES = {
    "Strong":   90.0,
    "Moderate": 55.0,
    "Weak":     25.0,
    "Critical": 5.0,
    "Unknown":  50.0,
}

# Risk tier thresholds
RISK_TIERS = [
    (80, "Very Strong", "#00e676", "🛡️"),
    (65, "Strong",      "#69f0ae", "✅"),
    (50, "Moderate",    "#ffca28", "⚠️"),
    (35, "Weak",        "#ff7043", "🚨"),
    (0,  "Critical",    "#f44336", "☠️"),
]


def compute_final_score(
    rule_percentage:    float,      # 0–100
    entropy_score:      float,      # 0–100
    leak_result:        dict,       # from LeakEngine.check()
    ml_result:          dict,       # from RiskClassifier.classify()
) -> dict:
    """
    Compute the final composite risk score.

    Parameters
    ----------
    rule_percentage : score from rule-based analysis (0–100)
    entropy_score   : combined entropy score (0–100)
    leak_result     : dict from LeakEngine.check()
    ml_result       : dict from RiskClassifier.classify()

    Returns
    -------
    dict with:
      composite_score : float (0–100, higher = stronger)
      risk_tier       : str
      color           : str (hex)
      icon            : str
      component_scores: dict per sub-component
      summary         : str
    """

    # ── Rule score ────────────────────────────────────────
    rule_score = min(max(rule_percentage, 0.0), 100.0)

    # ── Entropy score ─────────────────────────────────────
    ent_score = min(max(entropy_score, 0.0), 100.0)

    # ── Leak score ────────────────────────────────────────
    # If leaked → add a hard penalty (reduce score significantly)
    if leak_result.get("is_leaked", False):
        boost      = leak_result.get("risk_boost", 25.0)
        leak_score = max(0.0, 20.0 - boost * 0.4)  # 0–20 range when leaked
    else:
        leak_score = 100.0                          # not leaked = full score

    # ── ML score ──────────────────────────────────────────
    ml_label  = ml_result.get("label", "Unknown")
    ml_score  = ML_LABEL_SCORES.get(ml_label, 50.0)

    # ── Weighted composite ────────────────────────────────
    composite = (
        WEIGHTS["rule"]    * rule_score +
        WEIGHTS["entropy"] * ent_score  +
        WEIGHTS["leak"]    * leak_score +
        WEIGHTS["ml"]      * ml_score
    )
    composite = round(composite, 2)

    # ── Risk tier assignment ──────────────────────────────
    tier, color, icon = _get_tier(composite)

    # ── Summary message ───────────────────────────────────
    summary = _build_summary(composite, tier, leak_result, ml_label)

    return {
        "composite_score": composite,
        "risk_tier":       tier,
        "color":           color,
        "icon":            icon,
        "component_scores": {
            "rule_score":    round(rule_score, 2),
            "entropy_score": round(ent_score, 2),
            "leak_score":    round(leak_score, 2),
            "ml_score":      round(ml_score, 2),
        },
        "weights": WEIGHTS,
        "ml_label": ml_label,
        "is_leaked": leak_result.get("is_leaked", False),
        "summary": summary,
    }


def _get_tier(score: float) -> tuple:
    """Map composite score to named risk tier."""
    for threshold, name, color, icon in RISK_TIERS:
        if score >= threshold:
            return name, color, icon
    return "Critical", "#f44336", "☠️"


def _build_summary(score: float, tier: str, leak_result: dict, ml_label: str) -> str:
    base = f"Your password scored {score:.0f}/100 and is rated {tier}."

    if leak_result.get("is_leaked"):
        rank = leak_result.get("rank")
        rank_str = f" (ranked #{rank:,} most common)" if rank else ""
        base += (
            f" ⚠️ CRITICAL: This password was found in known data breach records{rank_str}. "
            f"Change it immediately on all accounts."
        )
    elif tier in ("Critical", "Weak"):
        base += " This password is easily guessable. Use a passphrase or password manager."
    elif tier == "Moderate":
        base += " Consider adding length, special characters, or using a passphrase."
    elif tier in ("Strong", "Very Strong"):
        base += " Good job! Remember to use unique passwords for each account."

    base += f" ML Classification: {ml_label}."
    return base


# ─────────────────────────────────────────────
# Standalone test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    test_scenarios = [
        # rule_pct, ent_score, is_leaked, rank, ml_label
        (20.0, 15.0, True,  1,    "Critical"),   # password
        (55.0, 50.0, False, None, "Moderate"),   # medium
        (85.0, 90.0, False, None, "Strong"),     # good
        (95.0, 97.0, False, None, "Strong"),     # excellent
        (10.0, 8.0,  True,  5,    "Weak"),       # terrible
    ]

    for rule_pct, ent, is_l, rank, ml_l in test_scenarios:
        leak  = {"is_leaked": is_l, "rank": rank, "risk_boost": 40 if is_l else 0}
        ml    = {"label": ml_l}
        r     = compute_final_score(rule_pct, ent, leak, ml)

        print(f"{r['icon']} {r['risk_tier']:13s} | Score: {r['composite_score']:5.1f} | ML: {ml_l}")
        print(f"   Rule={r['component_scores']['rule_score']:.1f}  "
              f"Entropy={r['component_scores']['entropy_score']:.1f}  "
              f"Leak={r['component_scores']['leak_score']:.1f}  "
              f"ML={r['component_scores']['ml_score']:.1f}")
