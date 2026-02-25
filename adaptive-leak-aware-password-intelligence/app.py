"""
Flask API — Adaptive Leak-Aware Password Intelligence System
=============================================================
Main application entry point. Exposes REST endpoints consumed by
the frontend dashboard.

Endpoints:
  POST /api/analyze        — Full password analysis
  POST /api/check-leak     — Quick leak check only
  GET  /api/suggestions    — Generate password suggestions
  GET  /api/db-stats       — Leak database statistics
  GET  /                   — Serve the frontend dashboard

Author: Adaptive LAPIS Research Team
"""

import sys
import os
from pathlib import Path

# ── Path bootstrap ──────────────────────────────────────────
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from flask import Flask, request, jsonify, render_template, send_from_directory
from flask_cors import CORS

# ── Internal modules ────────────────────────────────────────
from backend.core.entropy        import combined_entropy_score
from backend.core.rule_analyzer  import analyze_password, analysis_to_dict
from backend.core.attack_simulator import run_all_simulations
from backend.core.scorer         import compute_final_score
from backend.core.suggester      import generate_suggestions
from backend.core.leak_engine    import get_engine
from backend.ml.classifier       import get_classifier


# ── App Setup ───────────────────────────────────────────────
app = Flask(
    __name__,
    template_folder=str(ROOT / "frontend" / "templates"),
    static_folder=str(ROOT / "frontend" / "static"),
)
CORS(app)

# Lazy-load heavy singletons
_leak_engine   = None
_ml_classifier = None

def get_leak_engine():
    global _leak_engine
    if _leak_engine is None:
        _leak_engine = get_engine()
    return _leak_engine

def get_ml_classifier():
    global _ml_classifier
    if _ml_classifier is None:
        _ml_classifier = get_classifier()
    return _ml_classifier


# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    Full password analysis pipeline.

    Request body (JSON):
      { "password": "..." }

    Response (JSON):
      Full structured analysis object.
    """
    data = request.get_json(force=True, silent=True) or {}
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "Password field is required"}), 400

    if len(password) > 256:
        return jsonify({"error": "Password too long (max 256 chars)"}), 400

    # ── 1. Rule-based analysis ──────────────
    rule_result  = analyze_password(password)
    rule_dict    = analysis_to_dict(rule_result)

    # ── 2. Entropy analysis ─────────────────
    entropy_result = combined_entropy_score(password)

    # ── 3. Leak detection ───────────────────
    leak_result = get_leak_engine().check(password)

    # ── 4. Attack simulation ────────────────
    charset_e_bits = entropy_result["charset_entropy"].get("entropy", 0)
    attack_result  = run_all_simulations(
        password         = password,
        entropy_score    = entropy_result["entropy_score"],
        charset_entropy_bits = charset_e_bits,
        is_leaked        = leak_result["is_leaked"],
        leak_rank        = leak_result.get("rank"),
        speed_key        = "GPU_high",
    )

    # ── 5. ML classification ────────────────
    diversity = len(entropy_result["charset_entropy"].get("charsets", []))
    ml_result  = get_ml_classifier().classify(
        length            = len(password),
        shannon_entropy   = entropy_result["shannon_entropy"],
        charset_entropy   = charset_e_bits,
        charset_diversity = diversity,
        pattern_score     = float(entropy_result["patterns"]["pattern_count"]),
        leak_presence     = leak_result["is_leaked"],
    )

    # ── 6. Final composite score ────────────
    final_score = compute_final_score(
        rule_percentage = rule_result.percentage,
        entropy_score   = entropy_result["entropy_score"],
        leak_result     = leak_result,
        ml_result       = ml_result,
    )

    # ── 7. Password suggestions ─────────────
    suggestions = generate_suggestions(
        original_password = password,
        risk_tier         = final_score["risk_tier"],
    )

    response = {
        "password_length": len(password),
        "rule_analysis":   rule_dict,
        "entropy":         entropy_result,
        "leak":            leak_result,
        "attack_simulation": attack_result,
        "ml_classification": ml_result,
        "final_score":     final_score,
        "suggestions":     suggestions,
    }

    return jsonify(response)


@app.route("/api/check-leak", methods=["POST"])
def check_leak():
    """Quick leak-only check without full analysis."""
    data     = request.get_json(force=True, silent=True) or {}
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "Password required"}), 400

    result = get_leak_engine().check(password)
    return jsonify(result)


@app.route("/api/suggestions", methods=["GET", "POST"])
def suggestions():
    """Generate password suggestions."""
    data     = request.get_json(force=True, silent=True) or {}
    original = data.get("password", "")
    tier     = data.get("risk_tier", "Weak")
    n        = min(int(data.get("count", 5)), 10)

    suggs = generate_suggestions(original, tier, n)
    return jsonify({"suggestions": suggs})


@app.route("/api/db-stats", methods=["GET"])
def db_stats():
    """Return leak database statistics."""
    stats = get_leak_engine().stats()
    return jsonify(stats)


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "service": "Adaptive Leak-Aware Password Intelligence System",
        "version": "1.0.0",
    })


# ─────────────────────────────────────────────
# Error Handlers
# ─────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Endpoint not found"}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error", "detail": str(e)}), 500


# ─────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  Adaptive Leak-Aware Password Intelligence System")
    print("  Initialising subsystems...")
    print("=" * 60)

    # Force eager-init of heavy singletons
    print("[>] Loading Leak Engine...")
    get_leak_engine()

    print("[>] Loading ML Classifier...")
    get_ml_classifier()

    print("[>] All subsystems ready.")
    print("=" * 60)
    print("  Dashboard: http://127.0.0.1:5000")
    print("=" * 60)

    app.run(debug=True, host="0.0.0.0", port=5000)
