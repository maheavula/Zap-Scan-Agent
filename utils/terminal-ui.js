'use strict';

/**
 * Hacker-style CyberSec Terminal UI matching the 4-phase DAST + AI Triage flow:
 * - [?] prompts, ➜ user arrow, [+] success, [*] status, ━━ [1/4] PHASE ━━ headers
 * - Unicode box tables (┌─┬─┐), ▕█████░░░░░░░░░░░▏ progress bars, verdict & VULN tables
 * - Automatic clean fallback when NO_COLOR is set or stdout is not a TTY
 */

const { maskSecrets } = require('./guard/masking');

const isTty = Boolean(process.stdout && process.stdout.isTTY);
const useColor = isTty && !process.env.NO_COLOR;

const ANSI = {
  reset: useColor ? '\x1b[0m' : '',
  bold: useColor ? '\x1b[1m' : '',
  dim: useColor ? '\x1b[2m' : '',
  cyan: useColor ? '\x1b[36m' : '',
  brightCyan: useColor ? '\x1b[96m' : '',
  green: useColor ? '\x1b[32m' : '',
  brightGreen: useColor ? '\x1b[92m' : '',
  yellow: useColor ? '\x1b[33m' : '',
  amber: useColor ? '\x1b[93m' : '',
  red: useColor ? '\x1b[31m' : '',
  brightRed: useColor ? '\x1b[91m' : '',
  magenta: useColor ? '\x1b[35m' : '',
  gray: useColor ? '\x1b[90m' : ''
};

const BANNER_ART = String.raw`
 ███████╗ █████╗ ██████╗      █████╗  ██████╗ ███████╗███╗   ██╗████████╗
 ╚══███╔╝██╔══██╗██╔══██╗    ██╔══██╗██╔════╝ ██╔════╝████╗  ██║╚══██╔══╝
   ███╔╝ ███████║██████╔╝    ███████║██║  ███╗█████╗  ██╔██╗ ██║   ██║   
  ███╔╝  ██╔══██║██╔═══╝     ██╔══██║██║   ██║██╔══╝  ██║╚██╗██║   ██║   
 ███████╗██║  ██║██║         ██║  ██║╚██████╔╝███████╗██║ ╚████║   ██║   
 ╚══════╝╚═╝  ╚═╝╚═╝         ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝   `;

const PHASES = [
  { id: 1, key: 'auth', label: 'AUTHENTICATE' },
  { id: 2, key: 'scan', label: 'SCAN' },
  { id: 3, key: 'validate', label: 'VALIDATE' },
  { id: 4, key: 'report', label: 'REPORT' }
];

const CYBER_FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

function c(color, text) {
  return `${ANSI[color] || ''}${text}${ANSI.reset}`;
}

function stripAnsi(str) {
  return String(str || '').replace(/\x1b\[[0-9;]*m/g, '');
}

function padRight(str, width) {
  const len = stripAnsi(str).length;
  return str + ' '.repeat(Math.max(0, width - len));
}

function padLeft(str, width) {
  const len = stripAnsi(str).length;
  return ' '.repeat(Math.max(0, width - len)) + str;
}

function truncate(str, maxLen) {
  const s = String(str || '');
  if (s.length <= maxLen) return s;
  return s.slice(0, Math.max(1, maxLen - 1)) + '…';
}

function formatDuration(seconds) {
  const total = Math.max(0, Math.round(Number(seconds) || 0));
  const mins = Math.floor(total / 60);
  const secs = total % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function renderBanner({ subtitle = 'AUTONOMOUS DAST + ANTIGRAVITY AI TRIAGE', aiEngine = 'agy' } = {}) {
  return [
    c('brightCyan', BANNER_ART),
    c('dim', '  ──────────────────────────────────────────────────────────────'),
    `  ${c('brightGreen', '>>')} ${c('bold', subtitle)}  ${c('gray', '|')}  AI: ${c('magenta', aiEngine.toUpperCase())}`,
    c('dim', '  ──────────────────────────────────────────────────────────────')
  ].join('\n');
}

function progressBar(ratioOrPct, width = 16, isZeroOne = false) {
  const pct = isZeroOne ? (Number(ratioOrPct) || 0) * 100 : Number(ratioOrPct) || 0;
  const clamped = Math.max(0, Math.min(100, pct));
  const filled = Math.round((clamped / 100) * width);
  const empty = Math.max(0, width - filled);
  return `▕${c('brightGreen', '█'.repeat(filled))}${c('gray', '░'.repeat(empty))}▏`;
}

function renderTable(headers = [], rows = [], alignments = []) {
  const safeHeaders = headers.map((h) => maskSecrets(String(h ?? '')));
  const safeRows = rows.map((r) => r.map((cell) => maskSecrets(String(cell ?? ''))));
  const widths = safeHeaders.map((h, i) =>
    Math.max(stripAnsi(h).length, ...safeRows.map((r) => stripAnsi(r[i] ?? '').length))
  );
  const line = (left, mid, right, fill = '─') =>
    '  ' + c('gray', left + widths.map((w) => fill.repeat(w + 2)).join(mid) + right);
  const rowStr = (cells, isHeader = false) =>
    '  ' +
    c('gray', '│') +
    cells
      .map((cell, i) => {
        const val = String(cell ?? '');
        const padded = alignments[i] === 'right' ? padLeft(val, widths[i]) : padRight(val, widths[i]);
        return ' ' + (isHeader ? c('bold', padded) : padded) + ' ';
      })
      .join(c('gray', '│')) +
    c('gray', '│');

  return [
    line('┌', '┬', '┐'),
    rowStr(safeHeaders, true),
    line('├', '┼', '┤'),
    ...safeRows.map((r) => rowStr(r, false)),
    line('└', '┴', '┘')
  ].join('\n');
}

function renderPhaseHeader(phaseNum, total, title) {
  const label = `  ━━ [${phaseNum}/${total}] ${title} `;
  const fill = '━'.repeat(Math.max(4, 68 - label.length));
  return '\n' + c('brightCyan', c('bold', label + fill)) + '\n';
}

function renderFlowStepper(activePhaseId, completedIds = new Set()) {
  const nodes = PHASES.map((p) => {
    if (completedIds.has(p.id)) return `${c('brightGreen', '✔')} ${c('green', `${p.id}.${p.label}`)}`;
    if (p.id === activePhaseId) return `${c('brightCyan', '▶')} ${c('bold', c('brightCyan', `${p.id}.${p.label}`))}`;
    return `${c('gray', `○ ${p.id}.${p.label}`)}`;
  });
  return `  ${nodes.join(c('gray', ' ──▶ '))}`;
}

function box(title, rows = [], accent = 'cyan') {
  const safeRows = rows.map((r) => maskSecrets(String(r)));
  const maxLen = Math.max(stripAnsi(title).length + 4, ...safeRows.map((r) => stripAnsi(r).length), 48);
  const top = `  ┌─ ${c('bold', c(accent, title))} ${'─'.repeat(Math.max(1, maxLen - stripAnsi(title).length - 2))}┐`;
  const bottom = `  └${'─'.repeat(maxLen + 2)}┘`;
  const body = safeRows.map((r) => `  │ ${padRight(r, maxLen)} │`);
  return [c(accent, top), ...body, c(accent, bottom)].join('\n');
}

class TerminalFlowUI {
  constructor(options = {}) {
    this.quiet = Boolean(options.quiet);
    this.aiEngine = options.aiEngine || 'agy';
    this.completedPhases = new Set();
    this._spinnerTimer = null;
    this._frameIdx = 0;
    this._spinnerLabel = '';
  }

  _write(msg) {
    if (this.quiet) return;
    console.log(maskSecrets(msg));
  }

  printBanner() {
    this._write(renderBanner({ aiEngine: this.aiEngine }));
  }

  divider() {
    this._write('\n  ' + c('gray', '─'.repeat(62)) + '\n');
  }

  question(text) {
    this._write(`  ${c('brightCyan', '[?]')} ${c('bold', text)}`);
  }

  hint(text) {
    this._write(`      ${c('dim', text)}`);
  }

  ok(msg) {
    this._write(`  ${c('brightGreen', '[+]')} ${msg}`);
  }

  info(msg) {
    this._write(`  ${c('brightCyan', '[*]')} ${msg}`);
  }

  detail(msg) {
    this._write(`      ${c('dim', msg)}`);
  }

  warn(msg) {
    this._write(`  ${c('amber', '[!]')} ${msg}`);
  }

  fail(msg) {
    this._write(`  ${c('brightRed', '[✖]')} ${c('red', msg)}`);
  }

  startPhase(phaseNum, title = null) {
    this.stopSpinner();
    const p = PHASES.find((x) => x.id === phaseNum) || { id: phaseNum, label: title || 'PHASE' };
    this._write(renderPhaseHeader(p.id, PHASES.length, title || p.label));
  }

  completePhase(phaseNum, detailMsg = '') {
    this.stopSpinner();
    this.completedPhases.add(phaseNum);
    if (detailMsg) this.ok(detailMsg);
  }

  failPhase(phaseNum, detailMsg = '') {
    this.stopSpinner();
    this.fail(`Phase ${phaseNum} failed: ${detailMsg}`);
  }

  startSpinner(label) {
    if (this.quiet) return;
    this._spinnerLabel = maskSecrets(label);
    if (!isTty) {
      this.detail(this._spinnerLabel);
      return;
    }
    this._spinnerTimer = setInterval(() => {
      const f = CYBER_FRAMES[this._frameIdx % CYBER_FRAMES.length];
      this._frameIdx += 1;
      process.stdout.write(`\r      ${c('brightCyan', f)} ${this._spinnerLabel}   `);
    }, 100);
    this._spinnerTimer.unref();
  }

  stopSpinner() {
    if (this._spinnerTimer) {
      clearInterval(this._spinnerTimer);
      this._spinnerTimer = null;
      if (isTty && !this.quiet) {
        process.stdout.write('\r' + ' '.repeat(Math.min(100, this._spinnerLabel.length + 14)) + '\r');
      }
    }
  }

  table(headers, rows, alignments = []) {
    this._write('\n' + renderTable(headers, rows, alignments));
  }

  summaryBox(title, rows, accent = 'brightGreen') {
    this._write('\n' + box(title, rows, accent));
  }
}

module.exports = {
  ANSI,
  PHASES,
  c,
  truncate,
  formatDuration,
  renderBanner,
  progressBar,
  renderTable,
  renderPhaseHeader,
  renderFlowStepper,
  box,
  TerminalFlowUI
};
