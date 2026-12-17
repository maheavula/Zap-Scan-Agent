'use strict';

const path = require('path');
const readline = require('readline/promises');
const { spawn } = require('child_process');
const config = require('./config');
const { validateScanTarget, registerSecret, maskSecrets } = require('./utils/guard');
const { OrchestratorAgent } = require('./agents/orchestrator');
const { TerminalFlowUI, c } = require('./utils/terminal-ui');
const { runChecks } = require('./check-config');

/**
 * Interactive scan setup wizard.
 * Uses a single sequential readline/promises reader (no competing stdin listeners),
 * re-prompts on empty target URL, exits cleanly on EOF, summarizes once, and confirms start.
 */

const ui = new TerminalFlowUI({ aiEngine: config.ai.cliBin });

function ok(msg) {
  ui.ok(msg);
}
function warn(msg) {
  ui.warn(msg);
}
function fail(msg) {
  ui.fail(msg);
}
function spin(msg) {
  ui.info(msg);
}

class PromptReader {
  constructor() {
    this.isTty = Boolean(process.stdin && process.stdin.isTTY);
    this.closed = false;
    this.lineQueue = [];
    this.lineWaiters = [];
    this.rl = null;
    this._initInterface();
  }

  _initInterface() {
    if (this.isTty) {
      this.rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout,
        terminal: true
      });
      this.rl.on('close', () => {
        // Only mark closed if stdin itself ended (not manual close before askSecret)
        if (!this._restarting) {
          this.closed = true;
        }
      });
      return;
    }

    // Non-TTY / piped stdin: buffer lines once so sequential questions never lose lines
    const rawRl = require('readline').createInterface({
      input: process.stdin,
      output: process.stdout,
      terminal: false
    });
    this.rl = rawRl;
    rawRl.on('line', (line) => {
      if (this.lineWaiters.length > 0) {
        const resolve = this.lineWaiters.shift();
        resolve({ eof: false, value: line });
      } else {
        this.lineQueue.push(line);
      }
    });
    rawRl.on('close', () => {
      this.closed = true;
      while (this.lineWaiters.length > 0) {
        const resolve = this.lineWaiters.shift();
        resolve({ eof: true, value: '' });
      }
    });
  }

  async ask(promptText) {
    if (this.isTty) {
      if (this.closed || !this.rl) {
        return { eof: true, value: '' };
      }
      try {
        const ans = await this.rl.question(promptText);
        return { eof: false, value: String(ans || '').trim() };
      } catch {
        return { eof: true, value: '' };
      }
    }

    process.stdout.write(promptText);
    if (this.lineQueue.length > 0) {
      const line = this.lineQueue.shift();
      process.stdout.write('\n');
      return { eof: false, value: String(line || '').trim() };
    }
    if (this.closed) {
      process.stdout.write('\n');
      return { eof: true, value: '' };
    }
    const res = await new Promise((resolve) => this.lineWaiters.push(resolve));
    process.stdout.write('\n');
    return { eof: res.eof, value: String(res.value || '').trim() };
  }

  async askSecret(promptText) {
    if (!this.isTty) {
      return this.ask(promptText);
    }

    // Close readline cleanly before raw mode so rl's buffer cannot bleed into the next prompt
    this._restarting = true;
    try {
      if (this.rl) this.rl.close();
    } finally {
      this.rl = null;
      this._restarting = false;
    }

    const secret = await new Promise((resolve) => {
      process.stdout.write(promptText);
      const stdin = process.stdin;
      const wasRaw = stdin.isRaw;
      stdin.setRawMode(true);
      stdin.resume();

      let buf = '';
      const onData = (ch) => {
        const s = ch.toString('utf8');
        for (const char of s) {
          if (char === '\r' || char === '\n') {
            stdin.setRawMode(Boolean(wasRaw));
            stdin.pause();
            stdin.removeListener('data', onData);
            process.stdout.write('\n');
            resolve(buf);
            return;
          } else if (char === '\u0003') {
            process.exit(130);
          } else if (char === '\u007f' || char === '\b') {
            buf = buf.slice(0, -1);
          } else {
            buf += char;
          }
        }
      };
      stdin.on('data', onData);
    });

    this._initInterface();
    return { eof: false, value: secret };
  }

  close() {
    this.closed = true;
    if (this.rl) {
      try {
        this.rl.close();
      } catch {
        // Ignore
      }
      this.rl = null;
    }
  }
}

async function collectBasic(reader) {
  const userRes = await reader.ask(`  ${c('brightCyan', '3)')} Username / Email: `);
  const passRes = await reader.askSecret(`     Password (hidden): `);
  registerSecret(passRes.value);
  return { username: userRes.value, password: passRes.value };
}

async function collectForm(reader, targetUrl) {
  const loginRes = await reader.ask(
    `  ${c('brightCyan', '2)')} Login URL (Enter = no auth, "same" = target URL): `
  );
  if (!loginRes.value) return null;
  const loginUrl = /^same$/i.test(loginRes.value) ? targetUrl : loginRes.value;
  const creds = await collectBasic(reader);
  return { loginUrl, ...creds };
}

function buildAuthConfig(kind, details = {}) {
  const normalized = String(kind || 'none').toLowerCase();
  if (normalized === 'none') return { type: 'none', method: 'none' };
  return {
    type: normalized,
    method: normalized,
    ...details
  };
}

function openReportInBrowser(htmlPath) {
  const resolved = path.resolve(htmlPath);
  if (process.platform === 'win32') {
    spawn('cmd.exe', ['/c', 'start', '', resolved], { detached: true, stdio: 'ignore', shell: false }).unref();
  } else if (process.platform === 'darwin') {
    spawn('open', [resolved], { detached: true, stdio: 'ignore', shell: false }).unref();
  } else {
    spawn('xdg-open', [resolved], { detached: true, stdio: 'ignore', shell: false }).unref();
  }
}

async function runChat({ skipPreflight = false } = {}) {
  if (!skipPreflight) {
    const check = runChecks();
    if (!check.ok) {
      fail('Pre-flight check failed. Fix the missing required dependency above before scanning.');
      return 1;
    }
  } else {
    ui.printBanner();
  }

  const reader = new PromptReader();
  try {
    console.log('');
    ui.question('Scan Setup — answer each prompt in order:');

    // 1) Target URL (re-prompt cleanly if empty; stop cleanly on EOF)
    let targetUrl = '';
    let allowPrivateTargets = config.allowPrivateTargets;
    let validated = null;

    while (!validated) {
      const res = await reader.ask(`  ${c('brightCyan', '1)')} Target URL (e.g. https://example.com): `);
      if (res.eof) {
        fail('Interactive input stream closed. Run in an interactive terminal or pass --target <url>.');
        return 1;
      }
      targetUrl = res.value;
      if (!targetUrl) {
        warn('Target URL cannot be empty. Please enter a valid http:// or https:// URL.');
        continue;
      }

      try {
        validated = validateScanTarget(targetUrl, { allowPrivateTargets });
      } catch (err) {
        if (/Private\/reserved IP/i.test(err.message)) {
          const allow = await reader.ask(
            `  ${c('amber', '[!]')} Private LAN IP detected. Confirm you own this lab? (yes / no): `
          );
          if (/^y(es)?$/i.test(allow.value)) {
            allowPrivateTargets = true;
            validated = validateScanTarget(targetUrl, { allowPrivateTargets: true });
          } else {
            fail('Target refused.');
            return 2;
          }
        } else {
          warn(`Invalid target (${err.message}). Please re-enter.`);
        }
      }
    }

    // 2) Login URL (optional)
    const loginAns = await reader.ask(
      `  ${c('brightCyan', '2)')} Login URL (Enter = no auth, "same" = target URL): `
    );

    let username = '';
    let password = '';
    let loginUrl = '';
    if (loginAns.value) {
      loginUrl = /^same$/i.test(loginAns.value) ? validated.normalizedUrl : loginAns.value;
      // 3) Username / Email + Password (hidden)
      const userAns = await reader.ask(`  ${c('brightCyan', '3)')} Username / Email: `);
      const passAns = await reader.askSecret(`     Password (hidden): `);
      username = userAns.value;
      password = passAns.value;
      registerSecret(password);
    }

    // 4) Scope path (optional)
    const scopeAns = await reader.ask(
      `  ${c('brightCyan', '4)')} Scope path (Enter = full site, e.g. /api/v1/*): `
    );
    const scopePath = scopeAns.value;

    // 5) Scan depth (quick / deep)
    const depthAns = await reader.ask(
      `  ${c('brightCyan', '5)')} Scan depth [quick / deep] (Enter = deep): `
    );
    const depthInput = depthAns.value.toLowerCase();
    const scanMode = depthInput === 'quick' ? 'quick' : 'deep';

    const hasAuth = Boolean(loginUrl);
    const authConfig = hasAuth
      ? buildAuthConfig('auto', { loginUrl, username, password })
      : buildAuthConfig('none');
    const scopeDisplay = scopePath || 'full site';

    console.log('');
    ui.info('Scan Summary');
    const authLabel = hasAuth ? `auto (${username}) via ${loginUrl}` : 'none (unauthenticated)';
    const depthLabel =
      scanMode === 'quick'
        ? 'quick (basic crawl and active scan)'
        : 'deep (JS crawl + active scan)';
    ui.table(
      ['Setting', 'Value'],
      [
        ['Target', validated.normalizedUrl],
        ['Auth', authLabel],
        ['Scope', scopeDisplay],
        ['Depth', depthLabel]
      ]
    );

    // 6) Start scan?
    console.log('');
    const confirmAns = await reader.ask(`  ${c('brightCyan', '6)')} Start scan? (yes / no): `);
    if (!/^y(es)?$/i.test(confirmAns.value)) {
      warn('Scan cancelled.');
      return 1;
    }

    const includePatterns = [];
    if (scopePath) {
      const escaped = scopePath.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      includePatterns.push(
        `${validated.origin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}${escaped.startsWith('/') ? '' : '/'}${escaped}`
      );
    }

    const orchestrator = new OrchestratorAgent({ allowPrivateTargets });
    const res = await orchestrator.run({
      targetUrl: validated.normalizedUrl,
      scanMode,
      allowPrivateTargets,
      authConfig,
      auth: authConfig,
      scope: { includePatterns, excludePatterns: [] }
    });

    if (res && res.reports && res.reports.htmlPath) {
      console.log('');
      const openAns = await reader.ask(`  ${c('brightCyan', '[?]')} Open the HTML report now? (yes / no): `);
      if (/^y(es)?$/i.test(openAns.value)) {
        openReportInBrowser(res.reports.htmlPath);
        ok('Opened HTML report in default browser.');
      }
    }

    return 0;
  } catch (err) {
    fail(maskSecrets(err.message));
    return 1;
  } finally {
    reader.close();
  }
}

if (require.main === module) {
  runChat().then((code) => process.exit(code));
}

module.exports = {
  ok,
  warn,
  fail,
  spin,
  PromptReader,
  collectBasic,
  collectForm,
  buildAuthConfig,
  runChat
};
