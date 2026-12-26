/**
 * Sentinel Web3 Risk Scanner - HUD controller
 *
 * Every verdict shown here comes from the bundled Sentinel plugin, which runs
 * fixed rules with no AI model. If the plugin cannot be reached, the UI says
 * so instead of showing sample results. AI is used only when the user presses
 * "Explain with AI" or asks the optional assistant.
 */

const APP_VERSION = "1.2.0";
const EXECUTA_HANDLE = "sentinel-risk-scanner";
const DEV_FALLBACK_TOOL_ID = "tool-dev-sentinel-risk-scanner";
const STATS_KEY = "sentinel.stats.v1";
const RUNTIME_TIMEOUT_MS = 4000;

function getToolId() {
  return (typeof window !== "undefined"
    && window.__ANNA_TOOL_IDS__
    && window.__ANNA_TOOL_IDS__[EXECUTA_HANDLE])
  || DEV_FALLBACK_TOOL_ID;
}

// Example inputs. They are only filled into the form; results always come from the engine.
const EXAMPLES = {
  calldata: {
    unlimited: {
      to: "0x4200000000000000000000000000000000000006",
      data: "0x095ea7b30000000000000000000000001111111111111111111111111111111111111111ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      intent: "Claim Community Airdrop & Rewards",
      note: "68 bytes · approve(spender, unlimited)"
    },
    swap: {
      to: "0x2626664c2603336E57B271c5C0b26F421741e481",
      data: "0x04e45aaf0000000000000000000000004200000000000000000000000000000000000006000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda0291300000000000000000000000000000000000000000000000000000000000001f4000000000000000000000000111111111111111111111111111111111111111100000000000000000000000000000000000000000000000002c68af0bb1400000000000000000000000000000000000000000000000000000000000023c346000000000000000000000000000000000000000000000000000000000000000000",
      intent: "Swap 0.2 WETH for USDC on Uniswap V3",
      note: "228 bytes · exactInputSingle (SwapRouter02)"
    },
    permit2: {
      to: "0x000000000022D473030F116dDEE9F6B43aC78BA3",
      data: "0x87517c45000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda029130000000000000000000000002626664c2603336e57b271c5c0b26f421741e481000000000000000000000000ffffffffffffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000000ffffffffffff",
      intent: "Swap 500 USDC on Uniswap",
      note: "132 bytes · Permit2 approve(token, spender, max, no expiry)"
    },
    nftApproveAll: {
      to: "0x1111111111111111111111111111111111111111",
      data: "0xa22cb46500000000000000000000000099999999999999999999999999999999999999990000000000000000000000000000000000000000000000000000000000000001",
      intent: "Mint Free Commemorative NFT",
      note: "68 bytes · setApprovalForAll(operator, true)"
    }
  },
  token: {
    usdc: { address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", chain: "base", bytecode: "" },
    weth: { address: "0x4200000000000000000000000000000000000006", chain: "optimism", bytecode: "" },
    sample: {
      address: "0x1111111111111111111111111111111111111111",
      chain: "base",
      // PUSH4 mint(address,uint256), PUSH4 blacklist(address), PUSH4 pause(), PUSH4 setFee(uint256), STOP
      bytecode: "0x6340c10f1963f9f92be4638456cb596369fe0e2d00"
    }
  },
  revert: {
    underflow: "0x4e487b710000000000000000000000000000000000000000000000000000000000000011",
    assert: "0x4e487b710000000000000000000000000000000000000000000000000000000000000001",
    message: "0x08c379a00000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000002b556e69737761705632526f757465723a20494e53554646494349454e545f4f55545055545f414d4f554e54000000000000000000000000000000000000000000",
    unauthorized: "0x118cdaa70000000000000000000000001111111111111111111111111111111111111111"
  }
};

let anna = null;
let lastScan = null;
const hostCaps = { llm: false };
const AI_COST_NOTE = "Estimated cost: up to 5 Energy per answer";

// --------------------------------------------------------------------------
// Runtime connection
// --------------------------------------------------------------------------

function setHostLabel(text, ok) {
  const label = document.getElementById("host-label");
  const pill = document.getElementById("host-status");
  if (label) label.textContent = text;
  if (pill) pill.classList.toggle("offline", !ok);
}

// Buttons that need a host feature are hidden when it is missing, so no button
// claims to do something it cannot do here.
function applyHostCapabilities() {
  console.assert(typeof hostCaps.llm === "boolean", "hostCaps.llm must be boolean");
  const aiSection = document.getElementById("ai-assistant-section");
  console.assert(aiSection === null || aiSection instanceof HTMLElement, "AI section lookup");
  if (aiSection) aiSection.style.display = hostCaps.llm ? "" : "none";
}

const runtimeReady = (async function initRuntime() {
  try {
    const sdkModule = await import("/static/anna-apps/_sdk/latest/index.js");
    if (sdkModule && sdkModule.AnnaAppRuntime) {
      anna = await sdkModule.AnnaAppRuntime.connect({ appId: "sentinel-risk-scanner" });
      hostCaps.llm = !!(anna && anna.llm && typeof anna.llm.complete === "function");
      applyHostCapabilities();
      setHostLabel("Engine connected", true);
      return true;
    }
  } catch (err) {
    console.warn("Anna App Runtime not available:", err);
  }
  applyHostCapabilities();
  setHostLabel("Engine not connected", false);
  return false;
})();

function withTimeout(promise, ms) {
  return Promise.race([promise, new Promise(resolve => setTimeout(() => resolve(false), ms))]);
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

function escapeHtml(s) {
  if (s === null || s === undefined) return "";
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function showSentinelToast(message, type = "info") {
  const container = document.getElementById("sentinel-toast-container");
  if (!container) return;
  const toast = document.createElement("div");
  toast.className = `sentinel-toast ${type}`;
  const iconSvg = type === "success"
    ? '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#22c55e" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>'
    : '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#3b82f6" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>';
  toast.innerHTML = `${iconSvg}<span>${escapeHtml(message)}</span>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.classList.add("sentinel-toast-out");
    setTimeout(() => toast.remove(), 250);
  }, 3200);
}

function extractPayload(res) {
  if (!res || typeof res !== "object") return res;
  if ("data" in res && res.data !== undefined) return res.data;
  return res;
}

function errorCard(title, detail) {
  return `
    <div class="threat-verdict-card warning">
      <div class="verdict-header-row">
        <div class="verdict-title-wrap"><span class="verdict-title">${escapeHtml(title)}</span></div>
        <span class="verdict-badge font-mono">NO RESULT</span>
      </div>
      <div class="verdict-desc" style="font-size: 12px; margin-top: 6px;">${escapeHtml(detail)}</div>
    </div>`;
}

// Calls the bundled engine. Returns { ok, data } or { ok: false, error }. Never returns sample data.
async function callEngine(method, args = {}) {
  const connected = await withTimeout(runtimeReady, RUNTIME_TIMEOUT_MS);
  if (!connected || !anna || !anna.tools || typeof anna.tools.invoke !== "function") {
    return { ok: false, error: "The Sentinel engine is not connected. Open Sentinel inside Anna to run checks." };
  }
  try {
    const res = await anna.tools.invoke({ tool_id: getToolId(), method, args });
    if (res && typeof res === "object" && res.success === false) {
      return { ok: false, error: res.error || "The engine rejected this input." };
    }
    const data = extractPayload(res);
    if (data && typeof data === "object") return { ok: true, data };
    return { ok: false, error: "The engine returned an empty result." };
  } catch (err) {
    console.warn("Sentinel engine call failed:", err);
    return { ok: false, error: `The engine call failed: ${err && err.message ? err.message : err}` };
  }
}

// One short, cheap completion. No retries, so a failure never costs Energy twice.
// Returns { text, used } where used is the Energy the host reports, or null.
async function callAnnaLLM(prompt, maxTokens = 400) {
  const connected = await withTimeout(runtimeReady, RUNTIME_TIMEOUT_MS);
  if (!connected || !anna || !anna.llm || typeof anna.llm.complete !== "function") return null;
  try {
    const reply = await anna.llm.complete({
      messages: [{ role: "user", content: { type: "text", text: prompt } }],
      maxTokens,
      thinking: false,
      modelPreferences: { costPriority: 1, speedPriority: 0.8, intelligencePriority: 0.3 }
    });
    const used = reply && reply._meta && typeof reply._meta.quotaConsumed === "number" ? reply._meta.quotaConsumed : null;
    if (typeof reply === "string") return { text: reply, used: null };
    if (reply && reply.content && typeof reply.content.text === "string") return { text: reply.content.text, used };
    if (reply && typeof reply.content === "string") return { text: reply.content, used };
  } catch (err) {
    console.warn("Anna LLM call failed:", err);
  }
  return null;
}

function usedEnergyNote(out) {
  if (!out || out.used === null || out.used === undefined) return "";
  return `<div style="margin-top: 6px; font-size: 10px; color: #94a3b8;">Used ${escapeHtml(Number(out.used).toFixed(2))} Energy</div>`;
}

// --------------------------------------------------------------------------
// Local stats (real counts of checks run on this device)
// --------------------------------------------------------------------------

function loadStats() {
  try {
    const raw = window.localStorage.getItem(STATS_KEY);
    const parsed = raw ? JSON.parse(raw) : null;
    if (parsed && typeof parsed === "object") return parsed;
  } catch (err) {
    console.warn("Could not read local stats:", err);
  }
  return { scans: 0, flagged: 0, tokens: 0, reverts: 0 };
}

function saveStats(stats) {
  try {
    window.localStorage.setItem(STATS_KEY, JSON.stringify(stats));
  } catch (err) {
    console.warn("Could not save local stats:", err);
  }
  renderRibbon(stats);
}

function bumpStat(key, flagged = false) {
  const stats = loadStats();
  stats[key] = (stats[key] || 0) + 1;
  if (flagged) stats.flagged = (stats.flagged || 0) + 1;
  saveStats(stats);
}

function renderRibbon(stats = loadStats()) {
  const set = (id, value) => { const el = document.getElementById(id); if (el) el.textContent = value; };
  set("ribbon-txs", String(stats.scans || 0));
  set("ribbon-threats", String(stats.flagged || 0));
  set("ribbon-gas", String(stats.tokens || 0));
  set("ribbon-coverage", "Offline rules");
}

// --------------------------------------------------------------------------
// Tabs and example buttons
// --------------------------------------------------------------------------

document.querySelectorAll(".nav-tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-tab").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".hud-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    const panel = document.getElementById(btn.getAttribute("data-tab"));
    if (panel) panel.classList.add("active");
  });
});

function setPresetActive(target) {
  const wrap = target.closest(".preset-chips-wrap");
  if (!wrap) return;
  wrap.querySelectorAll(".preset-chip").forEach(c => c.classList.remove("active"));
  target.classList.add("active");
}

function setActiveIntentChip(intentText) {
  document.querySelectorAll(".intent-chip").forEach(chip => {
    chip.classList.toggle("active", chip.getAttribute("data-intent") === intentText);
  });
}

function bindCalldataExample(buttonId, example) {
  document.getElementById(buttonId)?.addEventListener("click", (e) => {
    setPresetActive(e.currentTarget);
    document.getElementById("input-to-address").value = example.to;
    document.getElementById("input-calldata").value = example.data;
    document.getElementById("input-user-intent").value = example.intent;
    document.getElementById("calldata-byte-count").textContent = example.note;
    setActiveIntentChip(example.intent);
    triggerCalldataScan();
  });
}

bindCalldataExample("preset-unlimited-approval", EXAMPLES.calldata.unlimited);
bindCalldataExample("preset-safe-swap", EXAMPLES.calldata.swap);
bindCalldataExample("preset-permit2", EXAMPLES.calldata.permit2);
bindCalldataExample("preset-nft-approve-all", EXAMPLES.calldata.nftApproveAll);

document.querySelectorAll(".intent-chip").forEach(chip => {
  chip.addEventListener("click", () => {
    const intentText = chip.getAttribute("data-intent") || "";
    document.getElementById("input-user-intent").value = intentText;
    setActiveIntentChip(intentText);
  });
});

document.getElementById("input-calldata")?.addEventListener("input", (e) => {
  const hex = e.target.value.trim().replace(/^0x/i, "");
  const bytes = Math.floor(hex.length / 2);
  document.getElementById("calldata-byte-count").textContent = `${bytes} bytes${bytes >= 4 ? " · 4-byte selector" : ""}`;
});

function bindTokenExample(buttonId, example) {
  document.getElementById(buttonId)?.addEventListener("click", (e) => {
    setPresetActive(e.currentTarget);
    document.getElementById("input-token-address").value = example.address;
    document.getElementById("select-chain").value = example.chain;
    document.getElementById("input-token-bytecode").value = example.bytecode;
    triggerTokenAudit();
  });
}

bindTokenExample("preset-token-usdc", EXAMPLES.token.usdc);
bindTokenExample("preset-token-weth", EXAMPLES.token.weth);
bindTokenExample("preset-token-sample", EXAMPLES.token.sample);

function bindRevertExample(buttonId, data) {
  document.getElementById(buttonId)?.addEventListener("click", (e) => {
    setPresetActive(e.currentTarget);
    document.getElementById("input-error-data").value = data;
    triggerRevertDecode();
  });
}

bindRevertExample("preset-revert-underflow", EXAMPLES.revert.underflow);
bindRevertExample("preset-revert-assert", EXAMPLES.revert.assert);
bindRevertExample("preset-revert-message", EXAMPLES.revert.message);
bindRevertExample("preset-revert-unauthorized", EXAMPLES.revert.unauthorized);

// --------------------------------------------------------------------------
// Calldata check
// --------------------------------------------------------------------------

const LEVEL_STYLE = {
  CRITICAL_RISK: { card: "critical", title: "Critical risk: do not sign as is", badge: "CRITICAL" },
  HIGH_RISK: { card: "critical", title: "High risk: check before signing", badge: "HIGH" },
  WARNING: { card: "warning", title: "Check the details before signing", badge: "WARNING" },
  NO_KNOWN_RISK: { card: "safe", title: "No known risk pattern found", badge: "NO KNOWN RISK" }
};

function renderRiskList(risks) {
  if (!risks || risks.length === 0) {
    return `<div style="color: var(--status-safe); font-size: 11px;">No approval, permit or unknown-function patterns matched. This is not a guarantee the contract is safe.</div>`;
  }
  return risks.map(r => `
    <div class="risk-alert-item">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
      <span>${escapeHtml(r)}</span>
    </div>`).join("");
}

function renderIntentCard(div) {
  const score = Number(div.divergence_score || 0);
  const cls = score >= 80 ? "critical" : score >= 35 ? "warning" : "safe";
  return `
    <div class="intent-divergence-card ${cls}">
      <div class="divergence-score-row">
        <div class="divergence-meter-wrap">
          <span class="divergence-pair-label">MISMATCH:</span>
          <div class="divergence-track"><div class="divergence-bar-fill ${cls}" style="width: ${score}%;"></div></div>
          <span class="divergence-score-val font-mono">${score}</span>
        </div>
        <span class="verdict-tag ${cls}">${escapeHtml(div.verdict)}</span>
      </div>
      <div class="divergence-intent-pair">
        <div class="divergence-pair-row"><span class="divergence-pair-label">YOU SAID:</span><span style="color: var(--text-pure); font-weight: 500;">${escapeHtml(div.declared_intent)}</span></div>
        <div class="divergence-pair-row"><span class="divergence-pair-label">THE CALL:</span><span class="font-mono" style="color: #93c5fd;">${escapeHtml(div.executed_action)}</span></div>
      </div>
      <div class="divergence-narrative">${escapeHtml(div.reasoning)}</div>
    </div>`;
}

function renderCorrelationCard(corr) {
  const pills = (corr.signal_matrix || []).map(s => `
    <span class="signal-pill ${s.severity === "CRITICAL" ? "critical" : ""}">${escapeHtml(s.layer)}: ${escapeHtml(s.signal)}</span>`).join("")
    || `<span class="signal-pill">No risk signals matched</span>`;
  return `
    <div class="threat-correlation-card">
      <div class="causal-attack-title"><span>${escapeHtml(corr.attack_vector)}</span></div>
      <div class="causal-chain-text">${escapeHtml(corr.causal_chain)}</div>
      <div class="blast-radius-box"><span style="font-weight: 700; text-transform: uppercase;">At stake:</span><span>${escapeHtml(corr.blast_radius)}</span></div>
      <div class="signal-layer-pills">${pills}</div>
    </div>`;
}

function renderRemediationCard(remed) {
  const steps = (remed.remediation_steps || []).map(step => `<li>${escapeHtml(step)}</li>`).join("");
  const safe = remed.safe_calldata ? `
    <div style="margin-top: 4px;">
      <span style="font-size: 10px; font-weight: 600; color: #93c5fd; text-transform: uppercase; letter-spacing: 0.03em;">Capped approval calldata (your amount):</span>
      <div class="safe-calldata-box">
        <span class="safe-calldata-code font-mono">${escapeHtml(remed.safe_calldata)}</span>
        <button type="button" class="btn-copy-calldata" id="btn-copy-safe-calldata" data-calldata="${escapeHtml(remed.safe_calldata)}">Copy</button>
      </div>
    </div>` : "";
  return `
    <div class="context-remediation-card">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <span class="remediation-action-tag font-mono">${escapeHtml(remed.action_summary)}</span>
        <span style="font-size: 10px; color: var(--text-muted);">What to do</span>
      </div>
      <ol class="remediation-steps-list">${steps}</ol>
      ${safe}
    </div>`;
}

function renderCalldataResult(res, to) {
  const style = LEVEL_STYLE[res.threat_level] || LEVEL_STYLE.WARNING;
  const findings = res.rule_findings || {};
  return `
    <div class="threat-verdict-card ${style.card}">
      <div class="verdict-header-row">
        <div class="verdict-title-wrap"><span class="verdict-title">${escapeHtml(style.title)}</span></div>
        <span class="verdict-badge font-mono">${style.badge}</span>
      </div>
      <div class="verdict-detail-box">
        <div class="detail-line"><span class="detail-label">FUNCTION:</span><span class="detail-value font-mono" style="color: #60a5fa;">${escapeHtml(res.method)}</span></div>
        <div class="detail-line"><span class="detail-label">SELECTOR:</span><span class="detail-value font-mono">${escapeHtml(res.selector)}</span><span style="color: var(--text-muted); font-size: 10px;">(${escapeHtml(res.payload_length_bytes)} bytes)</span></div>
        <div class="detail-line"><span class="detail-label">CONTRACT:</span><span class="detail-value font-mono" style="font-size: 11px;">${escapeHtml(res.target || to)}</span></div>
        <div class="detail-line"><span class="detail-label">VALUE (WEI):</span><span class="detail-value font-mono">${escapeHtml(res.value_wei || "0")}</span></div>
      </div>
      <div style="display:flex; flex-direction:column; gap:6px; margin-top:2px;">${renderRiskList(res.risks)}</div>
      <div class="ai-reasoning-container">
        <div class="ai-section-heading-row">
          <div class="ai-section-heading"><span>Rule-based findings</span></div>
          ${hostCaps.llm ? `<button type="button" class="btn-ai-neuro-reason" id="btn-explain-with-ai" title="Optional: sends this finished result to Anna's model for a plain-language explanation. ${AI_COST_NOTE}.">
            <span>Explain with AI (optional, up to 5 Energy)</span>
          </button>` : ""}
        </div>
        <div class="ai-reasoning-grid">
          ${findings.intent_divergence ? renderIntentCard(findings.intent_divergence) : ""}
          ${findings.threat_correlation ? renderCorrelationCard(findings.threat_correlation) : ""}
          ${findings.context_remediation ? renderRemediationCard(findings.context_remediation) : ""}
        </div>
        <div id="ai-explanation-box" style="display: none; margin-top: 10px; padding: 10px; border-radius: 6px; background: rgba(0,0,0,0.35); border: 1px dashed rgba(96,165,250,0.35); font-size: 12px; line-height: 1.5; color: #cbd5e1;"></div>
      </div>
    </div>`;
}

function readApprovalInputs() {
  const amount = (document.getElementById("input-approval-amount")?.value || "").trim();
  const decimalsRaw = (document.getElementById("input-token-decimals")?.value || "").trim();
  const decimals = decimalsRaw === "" ? 18 : Number.parseInt(decimalsRaw, 10);
  return { amount, decimals: Number.isFinite(decimals) ? decimals : 18 };
}

async function triggerCalldataScan() {
  const calldata = document.getElementById("input-calldata").value.trim();
  const to = document.getElementById("input-to-address").value.trim();
  const intent = (document.getElementById("input-user-intent")?.value || "").trim();
  const value = (document.getElementById("input-value-wei")?.value || "0").trim() || "0";
  const { amount, decimals } = readApprovalInputs();
  const box = document.getElementById("calldata-result");
  const spinner = document.getElementById("calldata-spinner");

  if (spinner) spinner.style.display = "inline-block";
  box.innerHTML = `<div style="text-align:center; padding: 20px; color: var(--text-muted);">Checking calldata against Sentinel's rules...</div>`;

  const out = await callEngine("scan_calldata", {
    calldata, to_address: to, value, user_intent: intent, approval_amount: amount, token_decimals: decimals
  });
  if (spinner) spinner.style.display = "none";

  if (!out.ok) {
    lastScan = null;
    box.innerHTML = errorCard("Scan not run", out.error);
    return;
  }

  const res = out.data;
  lastScan = { res, to, intent, calldata };
  bumpStat("scans", res.threat_level === "CRITICAL_RISK" || res.threat_level === "HIGH_RISK");
  box.innerHTML = renderCalldataResult(res, to);

  document.getElementById("btn-copy-safe-calldata")?.addEventListener("click", async (e) => {
    const safeData = e.currentTarget.getAttribute("data-calldata");
    try {
      await navigator.clipboard.writeText(safeData);
      showSentinelToast("Copied capped approval calldata.", "success");
    } catch (err) {
      console.warn("Clipboard copy error:", err);
      showSentinelToast("Could not copy. Select the text and copy it by hand.", "info");
    }
  });

  document.getElementById("btn-explain-with-ai")?.addEventListener("click", explainLastScanWithAI);
}

async function explainLastScanWithAI(e) {
  const btn = e.currentTarget;
  const box = document.getElementById("ai-explanation-box");
  if (!lastScan || !box) return;
  btn.disabled = true;
  box.style.display = "block";
  box.textContent = "Asking Anna's model to explain this result...";

  const summary = JSON.stringify({
    method: lastScan.res.method,
    threat_level: lastScan.res.threat_level,
    risks: lastScan.res.risks,
    intent_check: lastScan.res.rule_findings?.intent_divergence,
    what_to_do: lastScan.res.rule_findings?.context_remediation?.remediation_steps
  });
  const prompt = `A rule-based transaction checker produced this result for an EVM call the user is about to sign:
${summary}
The user said they are trying to: "${lastScan.intent || "not stated"}".
In 3 short sentences of plain language, explain what this call would do and what the user should check. Do not change or contradict the checker's verdict, and do not claim anything that is not in the result.`;

  const out = await callAnnaLLM(prompt);
  box.innerHTML = out
    ? `<div style="font-weight: 600; color: #60a5fa; margin-bottom: 4px;">AI explanation (optional, may be imperfect)</div><div style="white-space: pre-wrap;">${escapeHtml(out.text)}</div>${usedEnergyNote(out)}`
    : `AI explanation is not available right now. The rule-based result above is complete on its own.`;
  btn.disabled = false;
}

// --------------------------------------------------------------------------
// Token contract check
// --------------------------------------------------------------------------

const TOKEN_LEVEL_TAG = { HIGH: "fail", MEDIUM: "warn", LOW: "pass", UNKNOWN: "warn" };

function renderTokenResult(res) {
  if (!res.checked) {
    return errorCard("Token not checked", res.reason || "Sentinel could not read this contract.");
  }
  const level = res.risk_level || "UNKNOWN";
  const tag = TOKEN_LEVEL_TAG[level] || "warn";
  const powers = (res.privileged_functions || []).map(f => `<span class="signal-pill">${escapeHtml(f.name)}</span>`).join("")
    || `<span class="signal-pill">None of the known owner functions found</span>`;
  const flags = (res.risk_flags || []).map(f => `<div class="risk-alert-item"><span>${escapeHtml(f)}</span></div>`).join("")
    || `<div style="color: var(--status-safe); font-size: 11px;">No owner powers from Sentinel's list were found in the code.</div>`;
  const notChecked = (res.not_checked || []).map(n => `<li>${escapeHtml(n)}</li>`).join("");
  const owner = res.owner ? `${res.owner}${res.owner_renounced ? " (renounced)" : ""}` : "Not read";
  return `
    <div class="token-audit-grid">
      <div class="token-checks-card">
        <div class="check-item-row"><span class="check-label">RISK LEVEL</span><span class="check-tag ${tag} font-mono">${escapeHtml(level)}</span></div>
        <div class="check-item-row"><span class="check-label">SOURCE</span><span class="font-mono" style="font-size: 11px;">${escapeHtml(res.source)}</span></div>
        <div class="check-item-row"><span class="check-label">UPGRADEABLE PROXY</span><span class="check-tag ${res.is_proxy ? "warn" : "pass"}">${res.is_proxy ? "YES" : "NO"}</span></div>
        ${res.implementation ? `<div class="check-item-row"><span class="check-label">IMPLEMENTATION</span><span class="font-mono" style="font-size: 11px;">${escapeHtml(res.implementation)}</span></div>` : ""}
        <div class="check-item-row"><span class="check-label">OWNER</span><span class="font-mono" style="font-size: 11px;">${escapeHtml(owner)}</span></div>
        ${res.known_token ? `<div class="check-item-row"><span class="check-label">KNOWN TOKEN</span><span style="font-size: 11px;">${escapeHtml(res.known_token)}</span></div>` : ""}
      </div>
      <div class="token-checks-card">
        <div class="check-label" style="margin-bottom: 6px;">OWNER FUNCTIONS FOUND</div>
        <div class="signal-layer-pills">${powers}</div>
        <div style="display:flex; flex-direction:column; gap:6px; margin-top: 8px;">${flags}</div>
        ${notChecked ? `<div style="margin-top: 8px; font-size: 11px; color: var(--text-muted);"><strong>Not checked:</strong><ul style="margin: 4px 0 0 16px;">${notChecked}</ul></div>` : ""}
      </div>
    </div>`;
}

async function triggerTokenAudit() {
  const token = document.getElementById("input-token-address").value.trim();
  const chain = document.getElementById("select-chain").value;
  const bytecode = (document.getElementById("input-token-bytecode")?.value || "").trim();
  const box = document.getElementById("token-result");
  const spinner = document.getElementById("token-spinner");

  if (spinner) spinner.style.display = "inline-block";
  box.innerHTML = `<div style="text-align:center; padding: 20px; color: var(--text-muted);">${bytecode ? "Checking the pasted bytecode..." : `Reading contract code on ${escapeHtml(chain)}...`}</div>`;

  const out = await callEngine("audit_token_safety", { token_address: token, chain, bytecode });
  if (spinner) spinner.style.display = "none";
  if (!out.ok) {
    box.innerHTML = errorCard("Token not checked", out.error);
    return;
  }
  if (out.data.checked) bumpStat("tokens", out.data.risk_level === "HIGH");
  box.innerHTML = renderTokenResult(out.data);
}

// --------------------------------------------------------------------------
// Revert decoder
// --------------------------------------------------------------------------

async function triggerRevertDecode() {
  const errorData = document.getElementById("input-error-data").value.trim();
  const box = document.getElementById("revert-result");
  const spinner = document.getElementById("revert-spinner");

  if (spinner) spinner.style.display = "inline-block";
  box.innerHTML = `<div style="text-align:center; padding: 20px; color: var(--text-muted);">Decoding revert data...</div>`;

  const out = await callEngine("explain_revert", { error_data: errorData });
  if (spinner) spinner.style.display = "none";
  if (!out.ok) {
    box.innerHTML = errorCard("Revert not decoded", out.error);
    return;
  }

  const res = out.data;
  bumpStat("reverts");
  const badge = res.panic_code ? `PANIC ${res.panic_code}` : res.error_type === "RevertString" ? "REVERT MESSAGE"
    : res.error_type === "UnknownRevert" ? "UNKNOWN ERROR" : "CUSTOM ERROR";
  box.innerHTML = `
    <div class="threat-verdict-card warning">
      <div class="verdict-header-row">
        <div class="verdict-title-wrap"><span class="verdict-title font-mono">${escapeHtml(res.error_name || res.error_type)}</span></div>
        <span class="verdict-badge font-mono">${escapeHtml(badge)}</span>
      </div>
      <div class="verdict-detail-box">
        <div class="detail-line"><span class="detail-label">REASON:</span><span class="detail-value" style="color: #ffccd5; font-size: 12px; font-weight: 600;">${escapeHtml(res.description)}</span></div>
        <div class="detail-line"><span class="detail-label">SELECTOR:</span><span class="detail-value font-mono">${escapeHtml(res.selector)}</span></div>
      </div>
      <div class="action-advice-box"><span class="advice-label">WHAT TO TRY:</span><span style="font-size:11px;">${escapeHtml(res.remediation)}</span></div>
    </div>`;
}

// --------------------------------------------------------------------------
// Engine status
// --------------------------------------------------------------------------

async function renderTelemetry() {
  const content = document.getElementById("telemetry-content");
  const stats = loadStats();
  const out = await callEngine("get_security_telemetry");
  if (!out.ok) {
    content.innerHTML = errorCard("Engine status unavailable", out.error);
    return;
  }
  const d = out.data;
  const session = d.session || {};
  content.innerHTML = `
    <div class="telemetry-stat-box">
      <span class="telemetry-title">ENGINE</span>
      <span class="telemetry-num font-mono" style="color: var(--neon-emerald);">v${escapeHtml(d.engine_version)}</span>
      <span class="telemetry-desc">Rule-based, ${d.ai_required ? "needs AI" : "no AI needed"}</span>
    </div>
    <div class="telemetry-stat-box">
      <span class="telemetry-title">RULE COVERAGE</span>
      <span class="telemetry-num font-mono">${escapeHtml(d.known_function_selectors)} functions</span>
      <span class="telemetry-desc">${escapeHtml(d.known_error_selectors)} error types &middot; ${escapeHtml(d.panic_codes)} panic codes &middot; ${escapeHtml(d.token_permission_rules)} token owner functions</span>
    </div>
    <div class="telemetry-stat-box">
      <span class="telemetry-title">TOKEN CHECK NETWORKS</span>
      <span class="telemetry-num font-mono">${escapeHtml((d.supported_chains || []).length)}</span>
      <span class="telemetry-desc">${escapeHtml((d.supported_chains || []).join(", "))}</span>
    </div>
    <div class="telemetry-stat-box">
      <span class="telemetry-title">CHECKS ON THIS DEVICE</span>
      <span class="telemetry-num font-mono">${stats.scans || 0} scans</span>
      <span class="telemetry-desc">${stats.flagged || 0} flagged &middot; ${stats.tokens || 0} tokens &middot; ${stats.reverts || 0} reverts &middot; this engine session: ${escapeHtml(session.calldata_scans || 0)} scans</span>
    </div>`;
}

// --------------------------------------------------------------------------
// Optional assistant and Anna Chat
// --------------------------------------------------------------------------

async function askAssistant() {
  const input = document.getElementById("input-ai-prompt");
  const output = document.getElementById("ai-copilot-output");
  const spinner = document.getElementById("ask-ai-spinner");
  const query = input?.value?.trim();
  if (!output) return;
  if (!query) {
    output.style.display = "block";
    output.textContent = "Type a question first, or tap one of the suggestions.";
    input?.focus();
    return;
  }

  if (spinner) spinner.style.display = "inline-block";
  output.style.display = "block";
  output.textContent = "Asking Anna's model...";

  const context = lastScan ? `\nThe user's last Sentinel result was: ${lastScan.res.method}, ${lastScan.res.threat_level}.` : "";
  const out = await callAnnaLLM(`Answer this wallet-safety question briefly and plainly. Say so if you are unsure.${context}\n\nQuestion: ${query}`);
  if (spinner) spinner.style.display = "none";
  output.innerHTML = out
    ? `<div style="margin-bottom: 6px; font-weight: 600; color: #60a5fa;">AI answer (optional, may be imperfect)</div><div style="white-space: pre-wrap;">${escapeHtml(out.text)}</div>${usedEnergyNote(out)}`
    : `The AI assistant is not available right now. Sentinel's checks above work without it.`;
}

function buildChatReport() {
  if (!lastScan) return null;
  const { res, to, intent } = lastScan;
  const findings = res.rule_findings || {};
  const div = findings.intent_divergence || {};
  const remed = findings.context_remediation || {};
  const lines = [
    "**Sentinel check result**",
    "",
    `- **Contract:** \`${to}\``,
    `- **Function:** \`${res.method}\``,
    `- **Result:** ${res.threat_level}`,
    `- **Your stated intent:** ${intent ? `"${intent}"` : "not given"} (${div.verdict || "NO_INTENT_GIVEN"})`
  ];
  (res.risks || []).forEach(r => lines.push(`- ${r}`));
  if (remed.remediation_steps && remed.remediation_steps.length) {
    lines.push("", "**What to do:**");
    remed.remediation_steps.forEach((s, i) => lines.push(`${i + 1}. ${s}`));
  }
  if (remed.safe_calldata) lines.push("", `Capped approval calldata: \`${remed.safe_calldata}\``);
  lines.push("", `_Rule-based check by Sentinel Web3 Risk Scanner v${APP_VERSION}_`);
  return lines.join("\n");
}

// Anna's chat write API is deprecated and nothing displays it, so the report
// is copied instead; the user can paste it into Anna chat or anywhere else.
async function copyReport() {
  const report = buildChatReport();
  console.assert(report === null || typeof report === "string", "report must be text");
  if (!report) {
    showSentinelToast("Run a calldata scan first, then copy its report.", "info");
    return;
  }
  try {
    await navigator.clipboard.writeText(report);
    showSentinelToast("Copied the last scan report. Paste it into Anna chat to ask a follow-up.", "success");
  } catch (err) {
    console.warn("Clipboard write failed:", err);
    showSentinelToast("Could not copy. Your browser blocked clipboard access.", "info");
  }
}

// --------------------------------------------------------------------------
// Wiring
// --------------------------------------------------------------------------

document.getElementById("btn-scan-calldata")?.addEventListener("click", triggerCalldataScan);
document.getElementById("btn-audit-token")?.addEventListener("click", triggerTokenAudit);
document.getElementById("btn-explain-revert")?.addEventListener("click", triggerRevertDecode);
document.getElementById("btn-refresh-telemetry")?.addEventListener("click", renderTelemetry);
document.getElementById("btn-ask-ai")?.addEventListener("click", askAssistant);
document.getElementById("btn-copy-report")?.addEventListener("click", copyReport);

document.querySelectorAll(".ai-prompt-chip").forEach(chip => {
  chip.addEventListener("click", () => {
    const input = document.getElementById("input-ai-prompt");
    if (input) input.value = chip.getAttribute("data-prompt") || "";
  });
});

function startUp() {
  renderRibbon();
  triggerCalldataScan();
  triggerRevertDecode();
  renderTelemetry();
}

if (document.readyState === "loading") {
  window.addEventListener("DOMContentLoaded", startUp);
} else {
  startUp();
}
