/**
 * LAPIS — Frontend Dashboard JavaScript
 * ========================================
 * Handles real-time analysis, API calls, UI updates, and animations.
 */

"use strict";

// ─────────────────────────────────────────────
// DOM References
// ─────────────────────────────────────────────
const $  = id => document.getElementById(id);
const $$ = sel => document.querySelectorAll(sel);

const passwordInput   = $("password-input");
const toggleVisBtn    = $("toggle-vis");
const analyseBtn      = $("analyse-btn");
const resultsSection  = $("results-section");
const miniBarFill     = $("mini-bar-fill");
const miniBarLabel    = $("mini-bar-label");
const copyToast       = $("copy-toast");

// Results DOM
const radialArc       = $("radial-arc");
const radialScore     = $("radial-score");
const riskTierBadge   = $("risk-tier-badge");
const tierIcon        = $("tier-icon");
const tierName        = $("tier-name");
const leakAlert       = $("leak-alert");
const leakMessage     = $("leak-message");
const summaryText     = $("summary-text");
const componentScores = $("component-scores");
const rulesList       = $("rules-list");
const ruleGrade       = $("rule-grade");
const entropyMetrics  = $("entropy-metrics");
const patternFindings = $("pattern-findings");
const attacksList     = $("attacks-list");
const attackRisk      = $("attack-risk");
const mlResult        = $("ml-result");
const mlProbs         = $("ml-probs");
const suggestionsGrid = $("suggestions-grid");
const refreshBtn      = $("refresh-suggestions");

// State
let lastAnalysis = null;

// ─────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────

function escapeHtml(str) {
  const div = document.createElement("div");
  div.appendChild(document.createTextNode(str));
  return div.innerHTML;
}

function clamp(v, min, max) {
  return Math.min(Math.max(v, min), max);
}

function showToast(msg = "✓ Copied!") {
  copyToast.textContent = msg;
  copyToast.classList.remove("hidden", "fade-out");
  copyToast.classList.add("fade-in");
  setTimeout(() => {
    copyToast.classList.replace("fade-in", "fade-out");
    setTimeout(() => copyToast.classList.add("hidden"), 300);
  }, 2000);
}

async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    showToast("✓ Copied to clipboard!");
  } catch {
    // Fallback
    const el = document.createElement("textarea");
    el.value = text;
    document.body.appendChild(el);
    el.select();
    document.execCommand("copy");
    document.body.removeChild(el);
    showToast("✓ Copied!");
  }
}

// ─────────────────────────────────────────────
// Real-time Mini Strength Bar (heuristic, instant)
// ─────────────────────────────────────────────

function quickHeuristicScore(pwd) {
  if (!pwd) return { score: 0, label: "Start typing..." };
  let score = 0;
  if (pwd.length >= 8)  score += 15;
  if (pwd.length >= 12) score += 15;
  if (pwd.length >= 16) score += 10;
  if (/[a-z]/.test(pwd)) score += 10;
  if (/[A-Z]/.test(pwd)) score += 10;
  if (/[0-9]/.test(pwd)) score += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) score += 20;
  if (!/(.)\1{2,}/.test(pwd)) score += 10;

  let label, color;
  if (score >= 75) { label = "Very Strong"; color = "#10b981"; }
  else if (score >= 60) { label = "Strong";      color = "#34d399"; }
  else if (score >= 45) { label = "Moderate";    color = "#f59e0b"; }
  else if (score >= 25) { label = "Weak";        color = "#f87171"; }
  else                  { label = "Very Weak";   color = "#ef4444"; }

  return { score, label, color };
}

passwordInput.addEventListener("input", () => {
  const pwd = passwordInput.value;
  const { score, label, color } = quickHeuristicScore(pwd);
  miniBarFill.style.width = `${clamp(score, 0, 100)}%`;
  miniBarFill.style.background = color || "#475569";
  miniBarLabel.textContent = label;
  miniBarLabel.style.color = color || "#475569";
});

// ─────────────────────────────────────────────
// Toggle Password Visibility
// ─────────────────────────────────────────────

toggleVisBtn.addEventListener("click", () => {
  const isPassword = passwordInput.type === "password";
  passwordInput.type = isPassword ? "text" : "password";
  toggleVisBtn.querySelector(".eye-open").classList.toggle("hidden", isPassword);
  toggleVisBtn.querySelector(".eye-closed").classList.toggle("hidden", !isPassword);
});

// ─────────────────────────────────────────────
// Analyse Button + Enter Key
// ─────────────────────────────────────────────

analyseBtn.addEventListener("click", runAnalysis);
passwordInput.addEventListener("keypress", e => {
  if (e.key === "Enter") runAnalysis();
});

async function runAnalysis() {
  const pwd = passwordInput.value.trim();
  if (!pwd) {
    passwordInput.focus();
    passwordInput.style.borderColor = "#ef4444";
    setTimeout(() => { passwordInput.style.borderColor = ""; }, 1000);
    return;
  }

  // Loading state
  analyseBtn.classList.add("loading");
  analyseBtn.querySelector(".btn-text").classList.add("hidden");
  analyseBtn.querySelector(".btn-loader").classList.remove("hidden");

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: pwd }),
    });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || "Analysis failed");
    }

    const data = await response.json();
    lastAnalysis = data;
    renderResults(data);

  } catch (err) {
    console.error(err);
    showToast(`❌ Error: ${err.message}`);
  } finally {
    analyseBtn.classList.remove("loading");
    analyseBtn.querySelector(".btn-text").classList.remove("hidden");
    analyseBtn.querySelector(".btn-loader").classList.add("hidden");
  }
}

// ─────────────────────────────────────────────
// Render Full Results
// ─────────────────────────────────────────────

function renderResults(data) {
  resultsSection.style.display = "block";
  resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });

  renderCompositeScore(data.final_score);
  renderLeakAlert(data.leak);
  renderSummary(data.final_score, data.rule_analysis);
  renderComponentScores(data.final_score.component_scores);
  renderRules(data.rule_analysis);
  renderEntropy(data.entropy);
  renderAttacks(data.attack_simulation);
  renderML(data.ml_classification);
  renderSuggestions(data.suggestions);
}

// ─────────────────────────────────────────────
// Composite Score + Radial Arc
// ─────────────────────────────────────────────

function renderCompositeScore(score) {
  const value    = Math.round(score.composite_score);
  const tier     = score.risk_tier;
  const color    = score.color;

  // Radial arc: strokeDashoffset maps score% to arc length
  const circumference = 502.6; // 2π × 80
  const offset = circumference * (1 - value / 100);

  setTimeout(() => {
    radialArc.style.strokeDashoffset = offset;
  }, 50);

  radialScore.textContent = value;

  // Update gradient to match tier
  const tierColors = {
    "Very Strong": ["#00e676", "#69f0ae"],
    "Strong":      ["#10b981", "#34d399"],
    "Moderate":    ["#f59e0b", "#fbbf24"],
    "Weak":        ["#ef4444", "#f87171"],
    "Critical":    ["#dc2626", "#ef4444"],
  };
  const [c1, c2] = tierColors[tier] || ["#7c3aed", "#06b6d4"];
  document.getElementById("grad-stop1").setAttribute("stop-color", c1);
  document.getElementById("grad-stop2").setAttribute("stop-color", c2);

  // Tier badge
  riskTierBadge.style.color = color;
  riskTierBadge.style.borderColor = color + "55";
  riskTierBadge.style.background  = color + "18";
  tierIcon.textContent = score.icon;
  tierName.textContent = tier;
}

// ─────────────────────────────────────────────
// Leak Alert
// ─────────────────────────────────────────────

function renderLeakAlert(leak) {
  if (leak.is_leaked) {
    leakAlert.classList.remove("hidden");
    leakMessage.textContent = leak.message;
  } else {
    leakAlert.classList.add("hidden");
  }
}

// ─────────────────────────────────────────────
// Summary Text
// ─────────────────────────────────────────────

function renderSummary(final, rule) {
  summaryText.innerHTML = `
    <p>${escapeHtml(final.summary)}</p>
    <p style="margin-top:10px; font-size:12px; color:var(--text-muted);">
      Rule Grade: <strong style="color:var(--purple-light)">${rule.grade}</strong> — ${escapeHtml(rule.category)}
      &nbsp;|&nbsp; Length: <strong>${rule.password_length}</strong> characters
    </p>
    ${rule.improvement_tips.length ? `
    <ul style="margin-top:10px; padding-left:16px; font-size:13px; color:#f87171;">
      ${rule.improvement_tips.slice(0,3).map(t => `<li>${escapeHtml(t)}</li>`).join("")}
    </ul>` : ""}
  `;
}

// ─────────────────────────────────────────────
// Component Score Pills
// ─────────────────────────────────────────────

function renderComponentScores(scores) {
  const labels = { rule_score: "Rules", entropy_score: "Entropy", leak_score: "Leak", ml_score: "ML" };
  componentScores.innerHTML = Object.entries(scores).map(([k, v]) => `
    <div class="comp-score-item">
      <div class="comp-score-value">${Math.round(v)}</div>
      <div class="comp-score-name">${labels[k] || k}</div>
    </div>
  `).join("");
}

// ─────────────────────────────────────────────
// Rules List
// ─────────────────────────────────────────────

function renderRules(rule) {
  ruleGrade.textContent = `${rule.grade} (${rule.percentage}%)`;
  rulesList.innerHTML = rule.rules.map(r => `
    <div class="rule-item ${r.passed ? "pass" : "fail"}">
      <span class="rule-check">${r.passed ? "✅" : "❌"}</span>
      <span class="rule-text">${escapeHtml(r.feedback)}</span>
      <span class="rule-score-val">${r.score}/${r.max_score}</span>
    </div>
  `).join("");
}

// ─────────────────────────────────────────────
// Entropy Metrics
// ─────────────────────────────────────────────

function renderEntropy(entropy) {
  const shannon = entropy.shannon_entropy;
  const charsetBits = entropy.charset_entropy.entropy || 0;
  const pool    = entropy.charset_entropy.pool_size || 0;
  const charsets = entropy.charset_entropy.charsets || [];
  const score   = entropy.entropy_score;

  entropyMetrics.innerHTML = `
    <div class="entropy-item">
      <div class="entropy-label">
        <span>Shannon Entropy</span>
        <span>${shannon.toFixed(3)} bits/char</span>
      </div>
      <div class="entropy-bar-track">
        <div class="entropy-bar-fill" style="width:${clamp((shannon/4)*100,0,100)}%"></div>
      </div>
    </div>
    <div class="entropy-item">
      <div class="entropy-label">
        <span>Charset Entropy</span>
        <span>${charsetBits.toFixed(1)} bits</span>
      </div>
      <div class="entropy-bar-track">
        <div class="entropy-bar-fill" style="width:${clamp((charsetBits/200)*100,0,100)}%"></div>
      </div>
    </div>
    <div class="entropy-item">
      <div class="entropy-label">
        <span>Entropy Score</span>
        <span>${score.toFixed(1)} / 100</span>
      </div>
      <div class="entropy-bar-track">
        <div class="entropy-bar-fill" style="width:${clamp(score,0,100)}%"></div>
      </div>
    </div>
    <div class="entropy-item">
      <div class="entropy-label">
        <span>Charset Pool</span>
        <span>${pool} characters</span>
      </div>
    </div>
    <div class="charset-pills">
      ${charsets.map(c => `<span class="charset-pill">${c}</span>`).join("")}
    </div>
  `;

  const findings = entropy.patterns?.findings || [];
  if (findings.length === 0) {
    patternFindings.innerHTML = `<div class="no-patterns">✓ No common weak patterns detected</div>`;
  } else {
    patternFindings.innerHTML = findings.map(f => `
      <div class="pattern-item">
        <span>⚠</span>
        <span>${escapeHtml(f.description)}</span>
      </div>
    `).join("");
  }
}

// ─────────────────────────────────────────────
// Attack Simulation
// ─────────────────────────────────────────────

function renderAttacks(sim) {
  attackRisk.textContent = sim.overall_risk;
  const riskMap = {
    "Critical": "risk-Critical",
    "High":     "risk-High",
    "Medium":   "risk-Medium",
    "Low":      "risk-Low",
  };

  attacksList.innerHTML = Object.values(sim.simulations).map(s => `
    <div class="attack-item">
      <span class="attack-name">${escapeHtml(s.attack_type)}</span>
      <span class="attack-time">${escapeHtml(s.human_time)}</span>
      <span class="attack-risk-pill ${riskMap[s.risk_category] || ""}">${s.risk_category}</span>
    </div>
  `).join("");
}

// ─────────────────────────────────────────────
// ML Classification
// ─────────────────────────────────────────────

function renderML(ml) {
  const mlColors = {
    "Strong":   { bg: "rgba(16,185,129,.15)",  color: "#6ee7b7" },
    "Moderate": { bg: "rgba(245,158,11,.15)",  color: "#fcd34d" },
    "Weak":     { bg: "rgba(239,68,68,.15)",   color: "#fca5a5" },
    "Critical": { bg: "rgba(220,38,38,.2)",    color: "#f87171" },
  };
  const style = mlColors[ml.label] || { bg: "rgba(99,102,241,.15)", color: "#a5b4fc" };

  mlResult.innerHTML = `
    <div class="ml-label-badge" style="background:${style.bg}; color:${style.color}; border: 1px solid ${style.color}40">
      ${escapeHtml(ml.label)}
    </div>
    <div class="ml-confidence">Confidence: ${(ml.confidence * 100).toFixed(1)}% &nbsp;|&nbsp; ${ml.available ? "ML Active" : "ML Unavailable"}</div>
  `;

  mlProbs.innerHTML = Object.entries(ml.probabilities || {}).map(([label, prob]) => `
    <div class="ml-prob-item">
      <span class="ml-prob-name">${label}</span>
      <div class="ml-prob-bar">
        <div class="ml-prob-fill" style="width:${(prob*100).toFixed(1)}%"></div>
      </div>
      <span class="ml-prob-val">${(prob*100).toFixed(1)}%</span>
    </div>
  `).join("");
}

// ─────────────────────────────────────────────
// Suggestions
// ─────────────────────────────────────────────

function renderSuggestions(suggestions) {
  suggestionsGrid.innerHTML = suggestions.map(s => `
    <div class="suggestion-card" data-password="${escapeHtml(s.password)}" title="Click to copy">
      <div class="suggestion-strategy">${escapeHtml(s.strategy)}</div>
      <div class="suggestion-password">${escapeHtml(s.password)}</div>
      <div class="suggestion-meta">
        <span>${s.length} characters</span>
        <span class="copy-hint">📋 Click to copy</span>
      </div>
      <div style="font-size:11px; color:var(--text-muted); margin-top:4px;">${escapeHtml(s.description)}</div>
    </div>
  `).join("");

  // Click to copy
  suggestionsGrid.querySelectorAll(".suggestion-card").forEach(card => {
    card.addEventListener("click", () => {
      copyToClipboard(card.dataset.password);
    });
  });
}

// Refresh suggestions
refreshBtn.addEventListener("click", async () => {
  if (!lastAnalysis) return;
  refreshBtn.textContent = "↻ Refreshing...";
  try {
    const resp = await fetch("/api/suggestions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        password:   passwordInput.value,
        risk_tier:  lastAnalysis.final_score.risk_tier,
        count:      5,
      }),
    });
    const data = await resp.json();
    renderSuggestions(data.suggestions);
  } catch (e) {
    showToast("❌ Could not refresh suggestions");
  } finally {
    refreshBtn.textContent = "↻ Refresh";
  }
});

// ─────────────────────────────────────────────
// Health check on load
// ─────────────────────────────────────────────

(async () => {
  try {
    const r = await fetch("/api/health");
    if (!r.ok) throw new Error();
    $("status-dot").title = "System Online ✓";
  } catch {
    $("status-dot").style.background = "#ef4444";
    $("status-dot").style.boxShadow = "0 0 8px #ef4444";
    $("status-dot").title = "System Offline";
  }
})();
