'use strict';

// ==========================================================
// CONFIGURE YOUR REAL PAYMENT LINKS & EMAIL HERE (2 MINUTES)
// ==========================================================
const COMPANY_CONFIG = {
  brand: 'ShipShield Studio',
  contactEmail: 'yehlofin5@gmail.com',
  // Set live Stripe Payment Links (https://buy.stripe.com/...) once Live Mode is connected.
  // When null, bookings route cleanly to direct email + invoice fulfillment with zero broken links.
  checkoutLinks: {
    'CLI Pro License': null,
    'Quick Check': null,
    'Pre-Launch Audit': null,
    'Launch-Ready Sprint': null,
  },
};

const SAMPLE_VULNERABLE_LUAU = `-- Sample Roblox Shop & DataStore Script (Intentionally Vulnerable)
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local DataStoreService = game:GetService("DataStoreService")
local MarketplaceService = game:GetService("MarketplaceService")
local RunService = game:GetService("RunService")

local playerStore = DataStoreService:GetDataStore("PlayerData_v1")
local BuyItem = ReplicatedStorage:WaitForChild("BuyItem")
local WEBHOOK = "https://discord.com/api/webhooks/123456789/supersecrettoken123456"

BuyItem.OnServerEvent:Connect(function(player, itemName, price, amount)
    local coins = player.leaderstats.Coins
    coins.Value -= price * amount
    playerStore:SetAsync("u_" .. player.UserId, coins.Value)
end)

MarketplaceService.ProcessReceipt = function(receiptInfo)
    local player = game.Players:GetPlayerByUserId(receiptInfo.PlayerId)
    if player then
        player.leaderstats.Coins.Value += 500
    end
    return Enum.ProductPurchaseDecision.PurchaseGranted
end

RunService.Heartbeat:Connect(function()
    for _, obj in ipairs(workspace:GetDescendants()) do
        if obj.Name == "Coin" then
            wait(0.1)
        end
    end
end)
`;

let lastScanResult = null;
let uploadedFiles = [];

function esc(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function renderScanResult(result) {
  lastScanResult = result;
  const pane = document.getElementById('scanResults');
  const dlBtn = document.getElementById('downloadReportBtn');
  const dlHtmlBtn = document.getElementById('downloadHtmlBtn');
  if (dlBtn) dlBtn.disabled = false;
  if (dlHtmlBtn) dlHtmlBtn.disabled = false;

  const color = result.score >= 80 ? '#22c55e' : result.score >= 55 ? '#f59e0b' : '#ef4444';

  const findingsHtml =
    result.findings.length === 0
      ? `<div class="finding-card low"><strong>Clean automated pass!</strong><p>No high-risk static patterns triggered across ${result.fileCount} file(s). Book a manual Pre-Launch Audit to review custom economy and gameplay logic.</p></div>`
      : result.findings
          .map(
            (f, i) => `
          <div class="finding-card ${f.severity.toLowerCase()}">
            <div>
              <span class="sev-pill ${f.severity.toLowerCase()}">${esc(f.severity)}</span>
              <strong>F-${String(i + 1).padStart(2, '0')} · ${esc(f.title)}</strong>
              <span style="float:right;color:#7dd3fc;font-size:0.78rem;font-family:monospace;">${esc(f.file)}:${f.line}</span>
            </div>
            ${f.snippet ? `<code>${esc(f.snippet)}</code>` : ''}
            <p><strong>Impact:</strong> ${esc(f.impact)}</p>
            <p><strong>Fix:</strong> ${esc(f.fix)}</p>
          </div>`
          )
          .join('');

  pane.innerHTML = `
    <div class="score-bar">
      <div>
        <div style="font-size:0.78rem;color:#94a3b8;text-transform:uppercase;letter-spacing:0.05em;">Launch Readiness (${result.fileCount} file${result.fileCount === 1 ? '' : 's'} · ${result.totalLines} lines)</div>
        <div style="font-weight:700;color:${color};">${esc(result.readiness)}</div>
      </div>
      <div class="score-num" style="color:${color};">${result.score}/100</div>
    </div>
    <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px;font-size:0.82rem;color:#cbd5e1;">
      <span>🔴 Critical: <b>${result.counts.CRITICAL}</b></span>
      <span>🟠 High: <b>${result.counts.HIGH}</b></span>
      <span>🟡 Medium: <b>${result.counts.MEDIUM}</b></span>
      <span>🔵 Low: <b>${result.counts.LOW}</b></span>
    </div>
    ${findingsHtml}
  `;
}

async function scanFileBatch(files) {
  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ files }),
    });
    if (res.ok) {
      const data = await res.json();
      renderScanResult(data);
      return;
    }
  } catch {
    // Static host mode — use browser engine
  }

  const localResult = window.ShipShieldScanner.scanFiles(files);
  renderScanResult(localResult);
}

async function runLiveScan() {
  if (uploadedFiles.length > 0) {
    return scanFileBatch(uploadedFiles);
  }
  const code = document.getElementById('codeInput').value;
  if (!code.trim()) {
    document.getElementById('scanResults').innerHTML =
      '<p style="color:#94a3b8;">Paste a Roblox Luau script on the left, upload .luau files, or click "Load Vulnerable Sample".</p>';
    return;
  }
  return scanFileBatch([{ name: 'PastedScript.luau', content: code }]);
}

async function handleFileUpload(fileList) {
  const badge = document.getElementById('uploadStatus');
  if (!fileList || fileList.length === 0) return;

  const loaded = [];
  for (const file of Array.from(fileList)) {
    const text = await file.text();
    loaded.push({ name: file.name, content: text });
  }
  uploadedFiles = loaded;
  if (badge) {
    badge.textContent = `Loaded ${loaded.length} file(s): ${loaded.map((f) => f.name).slice(0, 3).join(', ')}${loaded.length > 3 ? '...' : ''}`;
  }
  const codeInput = document.getElementById('codeInput');
  if (codeInput && loaded.length === 1) {
    codeInput.value = loaded[0].content;
  }
  await scanFileBatch(loaded);
}

function triggerDownload(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function downloadMarkdownReport() {
  if (!lastScanResult) return;
  const md = window.ShipShieldScanner.toMarkdown(lastScanResult, {
    client: 'Prospect Preview',
    game: 'Scanned Luau Project',
  });
  triggerDownload(md, 'shipshield-audit-report.md', 'text/markdown;charset=utf-8');
}

function downloadHtmlReport() {
  if (!lastScanResult) return;
  const html = window.ShipShieldScanner.toHtml(lastScanResult, {
    client: 'Prospect Preview',
    game: 'Scanned Luau Project',
  });
  triggerDownload(html, 'shipshield-audit-report.html', 'text/html;charset=utf-8');
}

function selectPackage(pkgName) {
  const sel = document.getElementById('intakePackage');
  if (sel) sel.value = pkgName;
  document.getElementById('book').scrollIntoView({ behavior: 'smooth' });
}

async function handleIntakeSubmit(e) {
  e.preventDefault();
  const statusEl = document.getElementById('intakeStatus');
  statusEl.className = 'notice';

  const payload = {
    name: document.getElementById('intakeName').value.trim(),
    contact: document.getElementById('intakeContact').value.trim(),
    game: document.getElementById('intakeGame').value.trim(),
    package: document.getElementById('intakePackage').value,
    worry: document.getElementById('intakeWorry').value.trim(),
  };

  let savedToServer = false;
  try {
    const res = await fetch('/api/intake', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.ok) savedToServer = true;
  } catch {
    // Static deployment fallback
  }

  const payUrl = COMPANY_CONFIG.checkoutLinks[payload.package];
  const mailSubject = encodeURIComponent(`[ShipShield] ${payload.package} — ${payload.game}`);
  const mailBody = encodeURIComponent(
    `Hi ShipShield Studio,\n\nI'd like to book: ${payload.package}\nName: ${payload.name}\nContact: ${payload.contact}\nExperience: ${payload.game}\nMain concern: ${payload.worry || 'General pre-launch review'}\n\nPlease reply with my invoice / payment link and upload instructions.`
  );
  const mailto = `mailto:${COMPANY_CONFIG.contactEmail}?subject=${mailSubject}&body=${mailBody}`;

  statusEl.className = 'notice ok';
  if (payUrl) {
    statusEl.innerHTML = savedToServer
      ? `<strong>Slot request saved!</strong> Complete checkout via <a href="${payUrl}" target="_blank" rel="noopener" style="text-decoration:underline;font-weight:700;">Stripe Checkout (${esc(payload.package)})</a> or <a href="${mailto}" style="text-decoration:underline;">email your scripts now</a>.`
      : `<strong>Slot ready!</strong> Proceed to <a href="${payUrl}" target="_blank" rel="noopener" style="text-decoration:underline;font-weight:700;">Stripe Checkout (${esc(payload.package)})</a>, then <a href="${mailto}" style="text-decoration:underline;">email your scripts to ${esc(COMPANY_CONFIG.contactEmail)}</a>.`;
  } else {
    statusEl.innerHTML = savedToServer
      ? `<strong>Slot request saved!</strong> Click <a href="${mailto}" style="text-decoration:underline;font-weight:700;">send booking email to ${esc(COMPANY_CONFIG.contactEmail)}</a> — we'll reply within 1 hour with your flat-fee invoice link and secure file handoff.`
      : `<strong>Booking pre-filled!</strong> Click <a href="${mailto}" style="text-decoration:underline;font-weight:700;">send booking email to ${esc(COMPANY_CONFIG.contactEmail)}</a> (or email us directly) — we'll reply within 1 hour with your flat-fee Stripe invoice link and start your turnaround.`;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const codeInput = document.getElementById('codeInput');
  const fileUpload = document.getElementById('fileUpload');
  const uploadStatus = document.getElementById('uploadStatus');

  document.getElementById('loadSampleBtn').addEventListener('click', () => {
    uploadedFiles = [];
    if (uploadStatus) uploadStatus.textContent = '';
    codeInput.value = SAMPLE_VULNERABLE_LUAU;
    runLiveScan();
  });
  codeInput.addEventListener('input', () => {
    if (uploadedFiles.length > 0) {
      uploadedFiles = [];
      if (uploadStatus) uploadStatus.textContent = '';
    }
  });
  if (fileUpload) {
    fileUpload.addEventListener('change', (e) => handleFileUpload(e.target.files));
  }
  document.getElementById('runScanBtn').addEventListener('click', runLiveScan);
  document.getElementById('downloadReportBtn').addEventListener('click', downloadMarkdownReport);
  const dlHtmlBtn = document.getElementById('downloadHtmlBtn');
  if (dlHtmlBtn) dlHtmlBtn.addEventListener('click', downloadHtmlReport);
  document.getElementById('intakeForm').addEventListener('submit', handleIntakeSubmit);

  document.querySelectorAll('[data-select-package]').forEach((btn) => {
    btn.addEventListener('click', () => selectPackage(btn.getAttribute('data-select-package')));
  });

  // Auto-run sample on load so visitors immediately see real value
  codeInput.value = SAMPLE_VULNERABLE_LUAU;
  runLiveScan();
});
