/* ShipShield Browser Scanner — 100% client-side mirror so static deployments work with zero backend */
(function (global) {
  'use strict';

  const SEVERITY_WEIGHT = { CRITICAL: 25, HIGH: 12, MEDIUM: 6, LOW: 2 };
  const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

  function getLineNumber(content, index) {
    let line = 1;
    for (let i = 0; i < index; i++) {
      if (content.charCodeAt(i) === 10) line++;
    }
    return line;
  }

  function findFirstLine(lines, regex) {
    for (let i = 0; i < lines.length; i++) {
      if (regex.test(lines[i])) return i + 1;
    }
    return 1;
  }

  function redactSecret(line) {
    return line.replace(/(webhooks\/\d+\/)[^\s"']+/gi, '$1[REDACTED]');
  }

  function makeFinding(rule, file, line, snippet, detail) {
    return {
      id: rule.id,
      severity: rule.severity,
      category: rule.category,
      title: rule.title,
      file,
      line,
      snippet: (snippet || '').trim().slice(0, 140),
      summary: detail ? `${rule.summary} ${detail}` : rule.summary,
      impact: rule.impact,
      fix: rule.fix,
    };
  }

  const RULES = [
    {
      id: 'SS-REM-001',
      severity: 'CRITICAL',
      category: 'Remotes & Trust Boundary',
      title: 'Client-supplied sensitive value trusted in OnServerEvent',
      summary: 'RemoteEvent handler accepts price/cost/amount/currency/damage/reward from the client without visible server validation.',
      impact: 'Exploiters can fire negative prices, huge currency amounts, or zero-cost purchases.',
      fix: 'Send only itemId from client, look up price on server, and validate typeof() and finite bounds.',
      check(content, lines, filename) {
        const out = [];
        const re = /\.OnServerEvent:Connect\s*\(\s*function\s*\(([^)]*)\)/g;
        let m;
        while ((m = re.exec(content)) !== null) {
          const risky = /\b(price|cost|amount|coins|cash|money|gems|gold|currency|damage|dmg|reward|xp|exp|level|admin)\b/i.exec(m[1]);
          if (risky) {
            const ln = getLineNumber(content, m.index);
            const block = lines.slice(ln - 1, Math.min(lines.length, ln + 14)).join('\n');
            if (!/\btypeof\s*\(|\bmath\.clamp\b|priceTable|Catalog\[|ShopItems\[/i.test(block)) {
              out.push(makeFinding(this, filename, ln, lines[ln - 1], `Risky parameter "${risky[1]}" accepted from client.`));
            }
          }
        }
        return out;
      },
    },
    {
      id: 'SS-REM-002',
      severity: 'HIGH',
      category: 'Remotes & Trust Boundary',
      title: 'OnServerEvent missing visible rate limit or cooldown',
      summary: 'RemoteEvent listener has no visible per-player cooldown or rate limiter.',
      impact: 'Exploiters can spam the remote to trigger race conditions or lag the server.',
      fix: 'Track per-player os.clock() cooldowns and clean up entries on PlayerRemoving.',
      check(content, lines, filename) {
        const out = [];
        const hasGuard = /\b(cooldown|debounce|rateLimit|lastCall|lastFired|os\.clock\(\)|tick\(\))/i.test(content);
        const re = /\.OnServerEvent:Connect\s*\(/g;
        let m;
        while ((m = re.exec(content)) !== null) {
          if (!hasGuard) {
            const ln = getLineNumber(content, m.index);
            out.push(makeFinding(this, filename, ln, lines[ln - 1]));
          }
        }
        return out;
      },
    },
    {
      id: 'SS-REM-003',
      severity: 'CRITICAL',
      category: 'Code Execution & Supply Chain',
      title: 'Dangerous loadstring() or dynamic numeric require()',
      summary: 'Detected loadstring() or require(assetId) which can run untrusted third-party code on your server.',
      impact: 'External modules can inject backdoors or compromise server authority.',
      fix: 'Remove loadstring() and replace numeric require() with audited local ModuleScripts.',
      check(content, lines, filename) {
        const out = [];
        lines.forEach((line, idx) => {
          if (/^\s*--/.test(line)) return;
          if (/\bloadstring\s*\(/.test(line) || /\brequire\s*\(\s*\d{5,}\s*\)/.test(line)) {
            out.push(makeFinding(this, filename, idx + 1, line));
          }
        });
        return out;
      },
    },
    {
      id: 'SS-REM-004',
      severity: 'HIGH',
      category: 'Remotes & Trust Boundary',
      title: 'Server calling InvokeClient() on a RemoteFunction',
      summary: 'InvokeClient() allows a modified or disconnected client to yield server threads indefinitely.',
      impact: 'Exploiters can hang server coroutines and cause memory leaks.',
      fix: 'Replace InvokeClient with one-way RemoteEvents and server-side timeouts.',
      check(content, lines, filename) {
        const out = [];
        lines.forEach((line, idx) => {
          if (/^\s*--/.test(line)) return;
          if (/:InvokeClient\s*\(/.test(line)) out.push(makeFinding(this, filename, idx + 1, line));
        });
        return out;
      },
    },
    {
      id: 'SS-DS-001',
      severity: 'CRITICAL',
      category: 'DataStore Safety',
      title: 'DataStore network call not wrapped in pcall()',
      summary: 'GetAsync/SetAsync/UpdateAsync/RemoveAsync called without pcall/xpcall nearby.',
      impact: 'Roblox service hiccups throw errors and can abort saves or wipe player data.',
      fix: 'Wrap all DataStore calls in pcall() with bounded retries and never overwrite failed loads.',
      check(content, lines, filename) {
        const out = [];
        lines.forEach((line, idx) => {
          if (/^\s*--/.test(line)) return;
          if (/:(GetAsync|SetAsync|UpdateAsync|RemoveAsync)\s*\(/.test(line)) {
            const ctx = lines.slice(Math.max(0, idx - 4), idx + 1).join('\n');
            if (!/\b(pcall|xpcall)\s*\(/.test(ctx)) out.push(makeFinding(this, filename, idx + 1, line));
          }
        });
        return out;
      },
    },
    {
      id: 'SS-DS-002',
      severity: 'HIGH',
      category: 'DataStore Safety',
      title: 'SetAsync() used for player state saving',
      summary: 'SetAsync blindly overwrites saved data without reading the latest stored state.',
      impact: 'Server hops or concurrent sessions can overwrite purchases or duplicate items.',
      fix: 'Use UpdateAsync() with session locking or version checks.',
      check(content, lines, filename) {
        const out = [];
        lines.forEach((line, idx) => {
          if (/^\s*--/.test(line)) return;
          if (/:SetAsync\s*\(/.test(line)) out.push(makeFinding(this, filename, idx + 1, line));
        });
        return out;
      },
    },
    {
      id: 'SS-DS-003',
      severity: 'HIGH',
      category: 'DataStore Safety',
      title: 'DataStore script missing game:BindToClose() shutdown save',
      summary: 'DataStoreService is used without a game:BindToClose() shutdown hook.',
      impact: 'Server shutdowns or updates can cut off PlayerRemoving saves mid-flight.',
      fix: 'Register game:BindToClose() to flush active player saves safely on shutdown.',
      check(content, lines, filename) {
        if (/\bGetDataStore\s*\(|\bDataStoreService\b/.test(content) && !/\bBindToClose\s*\(/.test(content)) {
          const ln = findFirstLine(lines, /\bGetDataStore\s*\(|\bDataStoreService\b/);
          return [makeFinding(this, filename, ln, lines[ln - 1] || '')];
        }
        return [];
      },
    },
    {
      id: 'SS-ECO-001',
      severity: 'CRITICAL',
      category: 'Economy & Monetization',
      title: 'ProcessReceipt missing PurchaseId idempotency tracking',
      summary: 'MarketplaceService.ProcessReceipt does not visibly check or store receiptInfo.PurchaseId.',
      impact: 'Duplicate ProcessReceipt callbacks can grant duplicate paid products or lose purchases.',
      fix: 'Deduplicate receiptInfo.PurchaseId in DataStore atomically before returning PurchaseGranted.',
      check(content, lines, filename) {
        if (/\.ProcessReceipt\s*=/.test(content) && !/\bPurchaseId\b/.test(content)) {
          const ln = findFirstLine(lines, /\.ProcessReceipt\s*=/);
          return [makeFinding(this, filename, ln, lines[ln - 1] || '')];
        }
        return [];
      },
    },
    {
      id: 'SS-SEC-001',
      severity: 'CRITICAL',
      category: 'Secrets & Exposure',
      title: 'Hardcoded Discord webhook URL or secret token',
      summary: 'A raw webhook URL or API key literal is embedded directly in script source.',
      impact: 'Leaked webhooks get spammed/banned and leaked tokens expose external services.',
      fix: 'Use HttpService:GetSecret or an authenticated proxy and rotate the credential.',
      check(content, lines, filename) {
        const out = [];
        const re = /(https?:\/\/(?:discord\.com|discordapp\.com)\/api\/webhooks\/[^\s"']+|(?:api[_-]?key|secret[_-]?key|bearer)\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["'])/i;
        lines.forEach((line, idx) => {
          if (re.test(line)) out.push(makeFinding(this, filename, idx + 1, redactSecret(line)));
        });
        return out;
      },
    },
    {
      id: 'SS-PERF-001',
      severity: 'MEDIUM',
      category: 'Performance & Reliability',
      title: 'Legacy wait() / spawn() / delay() global used',
      summary: 'Deprecated 30Hz legacy globals throttle unpredictably under server load.',
      impact: 'Causes choppy timers and delayed combat or UI responses.',
      fix: 'Replace with task.wait(), task.spawn(), and task.delay().',
      check(content, lines, filename) {
        const out = [];
        lines.forEach((line, idx) => {
          if (/^\s*--/.test(line)) return;
          if (/(?<![.\w:])(wait|spawn|delay)\s*\(/.test(line)) out.push(makeFinding(this, filename, idx + 1, line));
        });
        return out;
      },
    },
    {
      id: 'SS-PERF-002',
      severity: 'HIGH',
      category: 'Performance & Reliability',
      title: 'Expensive hierarchy scan inside per-frame RunService loop',
      summary: 'GetDescendants() or GetChildren() called inside RenderStepped/Heartbeat/Stepped.',
      impact: 'Causes major FPS drops on mobile devices every frame.',
      fix: 'Cache targets with CollectionService tags or ChildAdded/ChildRemoved events.',
      check(content, lines, filename) {
        const out = [];
        const re = /\.(RenderStepped|Heartbeat|Stepped):Connect\s*\(/g;
        let m;
        while ((m = re.exec(content)) !== null) {
          const ln = getLineNumber(content, m.index);
          const block = lines.slice(ln - 1, Math.min(lines.length, ln + 18)).join('\n');
          if (/:GetDescendants\s*\(|:GetChildren\s*\(/.test(block)) {
            out.push(makeFinding(this, filename, ln, lines[ln - 1]));
          }
        }
        return out;
      },
    },
    {
      id: 'SS-PERF-003',
      severity: 'LOW',
      category: 'Performance & Reliability',
      title: 'Instance.new() called with parent argument',
      summary: 'Passing parent as 2nd argument replicates properties repeatedly on each assignment.',
      impact: 'Unnecessary network replication and physics overhead.',
      fix: 'Configure all properties first, then set instance.Parent last.',
      check(content, lines, filename) {
        const out = [];
        lines.forEach((line, idx) => {
          if (/^\s*--/.test(line)) return;
          if (/Instance\.new\s*\(\s*["'][^"']+["']\s*,/.test(line)) out.push(makeFinding(this, filename, idx + 1, line));
        });
        return out;
      },
    },
    {
      id: 'SS-PERF-004',
      severity: 'MEDIUM',
      category: 'Performance & Reliability',
      title: 'Unthrottled .Touched listener without debounce',
      summary: '.Touched handler has no visible debounce guard.',
      impact: 'Character limbs fire .Touched rapidly, causing duplicate pickups/damage.',
      fix: 'Add a per-player cooldown timestamp before granting rewards or dealing damage.',
      check(content, lines, filename) {
        const out = [];
        const re = /\.Touched:Connect\s*\(/g;
        let m;
        while ((m = re.exec(content)) !== null) {
          const ln = getLineNumber(content, m.index);
          const block = lines.slice(Math.max(0, ln - 3), Math.min(lines.length, ln + 15)).join('\n');
          if (!/\b(debounce|cooldown|touched|canTouch|lastHit|os\.clock\(\)|tick\(\))/i.test(block.replace(/\.Touched:Connect/i, ''))) {
            out.push(makeFinding(this, filename, ln, lines[ln - 1]));
          }
        }
        return out;
      },
    },
  ];

  function scanFiles(files) {
    const allFindings = [];
    let totalLines = 0;

    for (const file of files) {
      const normalized = String(file.content || '').replace(/\r\n/g, '\n');
      const lines = normalized ? normalized.split('\n') : [];
      totalLines += lines.length;
      for (const rule of RULES) {
        allFindings.push(...rule.check(normalized, lines, file.name || 'Script.luau'));
      }
    }

    allFindings.sort(
      (a, b) =>
        (SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]) ||
        a.file.localeCompare(b.file) ||
        (a.line - b.line)
    );

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    let penalty = 0;
    for (const f of allFindings) {
      counts[f.severity]++;
      penalty += SEVERITY_WEIGHT[f.severity] || 2;
    }
    const score = Math.max(0, Math.min(100, 100 - penalty));
    let readiness = 'READY';
    if (counts.CRITICAL > 0 || score < 55) readiness = 'HIGH RISK — FIX BEFORE LAUNCH';
    else if (counts.HIGH > 0 || score < 80) readiness = 'FIX RECOMMENDED';

    return {
      scannedAt: new Date().toISOString(),
      fileCount: files.length,
      totalLines,
      score,
      readiness,
      counts,
      totalFindings: allFindings.length,
      findings: allFindings,
    };
  }

  function scanSource(content, filename) {
    return scanFiles([{ name: filename || 'Script.luau', content: String(content || '') }]);
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function toHtml(result, meta) {
    const m = meta || {};
    const game = escapeHtml(m.game || 'Roblox Experience');
    const client = escapeHtml(m.client || 'Authorized Owner');
    const date = escapeHtml((result.scannedAt || new Date().toISOString()).slice(0, 10));
    const badgeColor = result.score >= 80 ? '#22c55e' : result.score >= 55 ? '#f59e0b' : '#ef4444';

    const rows = result.findings
      .map(
        (f, i) => `
      <div class="finding sev-${f.severity.toLowerCase()}">
        <div class="f-head">
          <span class="pill ${f.severity.toLowerCase()}">${escapeHtml(f.severity)}</span>
          <strong>F-${String(i + 1).padStart(2, '0')} · ${escapeHtml(f.title)}</strong>
          <span class="loc">${escapeHtml(f.file)}:${f.line}</span>
        </div>
        ${f.snippet ? `<pre><code>${escapeHtml(f.snippet)}</code></pre>` : ''}
        <p><strong>Risk:</strong> ${escapeHtml(f.summary)}</p>
        <p><strong>Impact:</strong> ${escapeHtml(f.impact)}</p>
        <p><strong>Fix:</strong> ${escapeHtml(f.fix)}</p>
      </div>`
      )
      .join('\n');

    return `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>ShipShield Audit Report — ${game}</title>
<style>
  body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;background:#0b0e14;color:#eef2ff;margin:0;padding:36px 18px;line-height:1.55}
  .wrap{max-width:920px;margin:0 auto}.header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;border-bottom:1px solid #252f44;padding-bottom:20px;margin-bottom:24px}
  .score{background:#131823;border:2px solid ${badgeColor};border-radius:14px;padding:14px 22px;text-align:center}.score .num{font-size:2rem;font-weight:800;color:${badgeColor}}
  .meta{color:#98a2b3;font-size:.92rem}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:28px}
  .stat{background:#131823;border:1px solid #252f44;border-radius:10px;padding:14px;text-align:center}.stat b{font-size:1.4rem;display:block}
  .finding{background:#131823;border:1px solid #252f44;border-left:4px solid #38bdf8;border-radius:12px;padding:18px;margin-bottom:14px}
  .finding.sev-critical{border-left-color:#ef4444}.finding.sev-high{border-left-color:#f97316}.finding.sev-medium{border-left-color:#eab308}
  .f-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px}.loc{margin-left:auto;font-family:monospace;color:#7dd3fc;font-size:.86rem}
  .pill{font-size:.72rem;font-weight:800;padding:3px 8px;border-radius:999px;text-transform:uppercase}
  .pill.critical{background:rgba(239,68,68,.2);color:#fca5a5}.pill.high{background:rgba(249,115,22,.2);color:#fdba74}.pill.medium{background:rgba(234,179,8,.2);color:#fde047}.pill.low{background:rgba(56,189,248,.2);color:#7dd3fc}
  pre{background:#090c12;border:1px solid #1e2638;border-radius:8px;padding:10px 12px;overflow-x:auto;font-size:.86rem;color:#cbd5e1}
  p{margin:6px 0;color:#d0d7e6;font-size:.93rem}footer{margin-top:32px;color:#64748b;font-size:.82rem;text-align:center}
</style></head><body><div class="wrap">
  <div class="header"><div><h1 style="margin:0 0 6px;">ShipShield Defensive Audit Report</h1>
  <div class="meta">Experience: <strong>${game}</strong> · Client: ${client} · Files: ${result.fileCount} (${result.totalLines} lines) · Date: ${date}</div></div>
  <div class="score"><div class="num">${result.score}/100</div><div style="font-size:.78rem;color:#cbd5e1;">${escapeHtml(result.readiness)}</div></div></div>
  <div class="stats">
    <div class="stat"><b style="color:#f87171;">${result.counts.CRITICAL}</b>Critical</div>
    <div class="stat"><b style="color:#fb923c;">${result.counts.HIGH}</b>High</div>
    <div class="stat"><b style="color:#facc15;">${result.counts.MEDIUM}</b>Medium</div>
    <div class="stat"><b style="color:#38bdf8;">${result.counts.LOW}</b>Low</div>
  </div>
  ${rows || '<div class="finding"><p>No automated issues triggered in the scanned scripts.</p></div>'}
  <footer>ShipShield Studio · Defensive audit prepared for authorized owner · Test all fixes in Studio before publishing live.</footer>
</div></body></html>`;
  }

  function toMarkdown(result, meta) {
    const m = meta || {};
    const out = [
      '# ShipShield Pre-Launch Defensive Audit Report',
      '',
      `- **Client:** ${m.client || 'Authorized Owner'}`,
      `- **Experience:** ${m.game || 'Roblox Experience'}`,
      `- **Date:** ${result.scannedAt.slice(0, 10)}`,
      `- **Files Scanned:** ${result.fileCount} (${result.totalLines} lines)`,
      `- **Launch Readiness Score:** **${result.score}/100** (${result.readiness})`,
      `- **Summary:** ${result.counts.CRITICAL} Critical | ${result.counts.HIGH} High | ${result.counts.MEDIUM} Medium | ${result.counts.LOW} Low`,
      '',
    ];
    result.findings.forEach((f, i) => {
      out.push(`### [F-${String(i + 1).padStart(2, '0')}] ${f.title} (${f.severity} · ${f.id})`);
      out.push(`- **Location:** \`${f.file}:${f.line}\``);
      if (f.snippet) out.push(`- **Code:** \`${f.snippet.replace(/`/g, "'")}\``);
      out.push(`- **Risk:** ${f.summary}`);
      out.push(`- **Impact:** ${f.impact}`);
      out.push(`- **Fix:** ${f.fix}`);
      out.push('');
    });
    return out.join('\n');
  }

  global.ShipShieldScanner = { scanSource, scanFiles, toMarkdown, toHtml };
})(window);
