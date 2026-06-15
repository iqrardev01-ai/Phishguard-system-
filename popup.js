// popup.js – DarkNet Shield v4.3 (CINEMATIC SOUND EDITION)

// UI References
const scanBtn = document.getElementById("scan-btn");
const protectionToggle = document.getElementById("protection-toggle");
const statusPill = document.getElementById("status-pill");
const statusText = document.getElementById("status-text");
const urlText = document.getElementById("url-text");
const verdictText = document.getElementById("verdict-text");
const scoreText = document.getElementById("score-text");
const reasonText = document.getElementById("reason-text");
const cdTotalEvents = document.getElementById("cd-total-events");
const cdSuspiciousEvents = document.getElementById("cd-suspicious-events");
const cdBlockedAttempts = document.getElementById("cd-blocked-attempts");
const cdMaxChain = document.getElementById("cd-max-chain");
const cdLastBlocked = document.getElementById("cd-last-blocked");

// ---- SOUND SYSTEM ----
function playSfx(name) {
  const audio = new Audio(`../assets/${name}`);
  audio.volume = 0.75;
  audio.play().catch(() => {});
}

// ---- STATUS DISPLAY ----
function setStatus(verdict) {
  statusPill.classList.remove(
    "status-pill--idle",
    "status-pill--safe",
    "status-pill--suspicious",
    "status-pill--phishing"
  );

  switch (verdict) {
    case "safe":
      statusPill.classList.add("status-pill--safe");
      statusText.textContent = "SAFE";
      break;
    case "suspicious":
      statusPill.classList.add("status-pill--suspicious");
      statusText.textContent = "SUSPICIOUS";
      break;
    case "phishing":
      statusPill.classList.add("status-pill--phishing");
      statusText.textContent = "PHISHING";
      break;
    default:
      statusPill.classList.add("status-pill--idle");
      statusText.textContent = "Idle";
  }
}

// ---- LAST SCAN ----
function applyLastScan(data) {
  if (!data) {
    urlText.textContent = "No scan yet.";
    verdictText.textContent = "Verdict: —";
    scoreText.textContent = "Score: —";
    reasonText.textContent = "Reason: —";
    setStatus("idle");
    return;
  }

  urlText.textContent = data.url || "Unknown URL";
  verdictText.textContent = "Verdict: " + (data.verdict || "—");
  scoreText.textContent =
    "Score: " + (typeof data.score === "number" ? data.score.toFixed(2) : "—");
  reasonText.textContent = "Reason: " + (data.reason || "—");

  const reasons = data.explanation?.top_reasons || [];
  const confidence = data.explanation?.confidence || "";
  const layers = data.layers || null;

  if (reasons.length || confidence || layers) {
    const explainParts = [];
    if (confidence) explainParts.push(`Confidence: ${confidence.toUpperCase()}`);
    if (layers) {
      const u = typeof layers.url_model === "number" ? layers.url_model.toFixed(2) : "—";
      const r = typeof layers.reputation === "number" ? layers.reputation.toFixed(2) : "—";
      const c = typeof layers.content === "number" ? layers.content.toFixed(2) : "—";
      explainParts.push(`Layers U/R/C: ${u} / ${r} / ${c}`);
    }
    if (reasons.length) explainParts.push("Why: " + reasons.slice(0, 2).join(" | "));
    reasonText.textContent += " • " + explainParts.join(" • ");
  }

  // Play cinematic scan complete
  playSfx("scan_complete.wav");

  setStatus(data.verdict);
}

function applyCrossDomainStats(stats) {
  if (!stats) {
    cdTotalEvents.textContent = "0";
    cdSuspiciousEvents.textContent = "0";
    cdBlockedAttempts.textContent = "0";
    cdMaxChain.textContent = "0";
    cdLastBlocked.textContent = "Last blocked URL: —";
    return;
  }
  cdTotalEvents.textContent = String(stats.totalEvents ?? 0);
  cdSuspiciousEvents.textContent = String((stats.suspiciousEvents ?? 0) + (stats.phishingEvents ?? 0));
  cdBlockedAttempts.textContent = String(stats.blockedAttempts ?? 0);
  cdMaxChain.textContent = String(stats.maxRedirectChain ?? 0);
  cdLastBlocked.textContent = "Last blocked URL: " + (stats.lastBlockedUrl || "—");
}

// ---- INITIAL LOAD ----
function initPopup() {
  chrome.runtime.sendMessage({ type: "GET_LAST_SCAN" }, (res) => {
    if (res && res.ok) applyLastScan(res.lastScan);
    else applyLastScan(null);
  });

  chrome.runtime.sendMessage({ type: "GET_PROTECTION_STATE" }, (res) => {
    if (res && res.ok) protectionToggle.checked = !!res.enabled;
  });

  chrome.runtime.sendMessage({ type: "GET_CROSS_DOMAIN_STATS" }, (res) => {
    if (res && res.ok) applyCrossDomainStats(res.stats);
    else applyCrossDomainStats(null);
  });
}

// ---- BUTTON: Scan ----
scanBtn.addEventListener("click", () => {
  playSfx("click.wav");
  playSfx("scan_start.wav");

  statusText.textContent = "Scanning…";

  chrome.runtime.sendMessage({ type: "SCAN_CURRENT_TAB" }, (res) => {
    if (!res || !res.ok) {
      reasonText.textContent =
        "Error scanning: " + (res && res.error ? res.error : "Unknown");
      return;
    }
    applyLastScan(res.lastScan);
  });
});

// ---- TOGGLE SHIELD ----
protectionToggle.addEventListener("change", () => {
  const enabled = protectionToggle.checked;

  chrome.runtime.sendMessage({ type: "SET_PROTECTION_STATE", enabled });

  // Cinematic power-up/down
  playSfx(enabled ? "shield_on.wav" : "shield_off.wav");
});

document.addEventListener("DOMContentLoaded", initPopup);
