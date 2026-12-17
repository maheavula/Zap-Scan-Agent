'use strict';

const { spawnSync } = require('child_process');
const config = require('./config');
const { resolveZapBin } = require('./utils/zap-launch');
const { detectBrowser } = require('./utils/zap-addons');
const { isAiCliAvailable } = require('./utils/claude-cli');
const { renderBanner, box, c } = require('./utils/terminal-ui');

/**
 * Pre-flight environment checker with cyber-styled diagnostics.
 * Rule: only check and report; never install or modify anything.
 */

function checkCommand(bin, args = ['--version']) {
  const res = spawnSync(bin, args, {
    encoding: 'utf8',
    timeout: 5000,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe']
  });
  if (res.error) {
    return { ok: false, detail: res.error.message };
  }
  const combined = ((res.stdout || '') + '\n' + (res.stderr || '')).trim().split(/\r?\n/)[0] || '';
  if (res.status === 0) {
    return { ok: true, detail: combined || 'available' };
  }
  return { ok: false, detail: combined || `exit code ${res.status}` };
}

function runChecks() {
  console.log(renderBanner({ subtitle: 'PRE-FLIGHT ENVIRONMENT DIAGNOSTICS', aiEngine: config.ai.cliBin }));

  const results = [];

  results.push({ name: 'Node.js', required: true, ok: true, detail: process.version });

  const py = checkCommand(config.ai.pythonBin, ['--version']);
  results.push({ name: 'Python', required: true, ok: py.ok, detail: py.detail });

  const java = checkCommand('java', ['-version']);
  results.push({ name: 'Java', required: true, ok: java.ok, detail: java.detail });

  const zapBin = resolveZapBin();
  results.push({
    name: 'OWASP ZAP',
    required: true,
    ok: Boolean(zapBin),
    detail: zapBin || 'Not found (set ZAP_PATH in .env)'
  });

  const browser = detectBrowser();
  results.push({
    name: 'Browser (optional)',
    required: false,
    ok: Boolean(browser.path),
    detail: browser.path ? `${browser.id} (${browser.path})` : 'No Chrome/Edge/Firefox detected (will use htmlunit)'
  });

  const aiOk = isAiCliAvailable();
  results.push({
    name: `AI CLI (${config.ai.cliBin})`,
    required: false,
    ok: aiOk,
    detail: aiOk
      ? 'Ready for sandboxed AI triage'
      : 'Not found on PATH (deterministic triage fallback active)'
  });

  let failedRequired = false;
  const rows = [];
  for (const r of results) {
    const tag = r.ok ? c('brightGreen', '[OK]  ') : r.required ? c('brightRed', '[MISS]') : c('amber', '[WARN]');
    if (!r.ok && r.required) failedRequired = true;
    rows.push(`${tag} ${c('bold', r.name.padEnd(20))} ${r.detail}`);
  }

  console.log('\n' + box('SYSTEM READINESS CHECK', rows, failedRequired ? 'red' : 'brightCyan'));
  return { ok: !failedRequired, results };
}

if (require.main === module) {
  const { ok } = runChecks();
  process.exit(ok ? 0 : 1);
}

module.exports = {
  runChecks
};
