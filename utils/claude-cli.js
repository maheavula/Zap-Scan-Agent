'use strict';

const fs = require('fs');
const path = require('path');
const config = require('../config');
const { safeSpawn } = require('./guard/safe-spawn');
const { createError } = require('./error-handler');

/**
 * Hardened AI CLI wrapper supporting Antigravity CLI ("agy") and Claude CLI ("claude").
 * Rule: shell: false, strict time limit, output size cap, sandboxed execution, minimal env.
 */

const MAX_WINDOWS_ARG_CHARS = 24000;

function isAgyBin(bin) {
  const base = path.basename(String(bin || '')).toLowerCase();
  return base === 'agy' || base === 'agy.exe';
}

function isCopilotBin(bin) {
  const base = path.basename(String(bin || '')).toLowerCase();
  return base === 'copilot' || base === 'copilot.exe' || base === 'copilot.cmd';
}

function _spawnClaude(customBin = '') {
  const candidate = (customBin || config.ai.cliBin || 'agy').trim();
  if (!candidate) {
    throw createError('CONFIG_ERROR', 'AI CLI binary is not configured');
  }
  if (/[&|<>^%!;`$]/.test(candidate)) {
    throw createError('CONFIG_ERROR', 'Unsafe characters in AI_CLI_BIN');
  }
  return candidate;
}

function buildAiArgs(bin, prompt, timeoutMs, options = {}) {
  if (Array.isArray(options.args)) {
    return { args: options.args, stdinData: String(prompt || '') };
  }

  if (isAgyBin(bin)) {
    const safePrompt = String(prompt || '').slice(0, MAX_WINDOWS_ARG_CHARS);
    const timeoutSec = Math.max(5, Math.ceil((timeoutMs || config.ai.timeoutMs) / 1000));
    const args = ['--disable-slash-commands', '--output-format', 'text', '--print-timeout', `${timeoutSec}s`];

    const useSandbox = options.sandbox !== undefined ? Boolean(options.sandbox) : config.ai.agySandbox;
    if (useSandbox) args.push('--sandbox');

    const effort = options.effort || config.ai.agyEffort;
    if (effort) args.push('--effort', effort);

    const model = options.model || config.ai.agyModel;
    if (model) args.push('--model', model);

    // Use -p=<prompt> so agy never misreads flags or '-' as stdin
    args.push(`-p=${safePrompt}`);
    return { args, stdinData: null };
  }

  if (isCopilotBin(bin)) {
    const safePrompt = String(prompt || '').slice(0, MAX_WINDOWS_ARG_CHARS);
    return { args: ['-p', safePrompt, '--silent'], stdinData: null };
  }

  return { args: ['-p'], stdinData: String(prompt || '') };
}

async function callAiCLI(prompt, timeoutMs = config.ai.timeoutMs, options = {}) {
  if (!config.ai.enabled && !options.force) {
    throw createError('AI_FAILED', 'AI analysis is disabled by configuration (AI_ENABLED=false)');
  }

  if (typeof options.mockCli === 'function') {
    const out = await options.mockCli(prompt, timeoutMs);
    return String(out || '').slice(0, config.ai.maxOutputBytes);
  }

  const bin = _spawnClaude(options.cliBin);
  const extraEnv = {};
  for (const key of ['ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'GITHUB_TOKEN', 'GH_TOKEN', 'COPILOT_GITHUB_TOKEN']) {
    if (process.env[key]) extraEnv[key] = process.env[key];
  }

  const { args, stdinData } = buildAiArgs(bin, prompt, timeoutMs, options);

  try {
    const res = await safeSpawn(bin, args, {
      stdinData,
      timeoutMs,
      maxOutputBytes: options.maxOutputBytes || config.ai.maxOutputBytes,
      extraEnv,
      killSwitch: options.killSwitch || null
    });

    if (res.code !== 0) {
      throw createError('AI_FAILED', `AI CLI (${path.basename(bin)}) exited with code ${res.code}`);
    }
    return res.stdout || '';
  } catch (err) {
    if (err.code === 'ETIMEDOUT') {
      throw createError('AI_TIMEOUT', `AI CLI timed out after ${timeoutMs}ms`);
    }
    if (err.name === 'ScanError') throw err;
    throw createError('AI_FAILED', `AI CLI invocation failed: ${err.message}`);
  }
}

function isAiCliAvailable(customBin = '') {
  const bin = (customBin || config.ai.cliBin || 'agy').trim();
  if (!bin) return false;
  if (path.isAbsolute(bin)) return fs.existsSync(bin);
  const pathDirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  for (const dir of pathDirs) {
    for (const ext of exts) {
      const full = path.join(dir, bin.endsWith(ext) ? bin : bin + ext);
      if (fs.existsSync(full)) return true;
    }
  }
  return false;
}

module.exports = {
  isAgyBin,
  isCopilotBin,
  buildAiArgs,
  _spawnClaude,
  callAiCLI,
  callAntigravityCLI: callAiCLI,
  callClaudeCLI: callAiCLI,
  isAiCliAvailable,
  isClaudeAvailable: isAiCliAvailable
};
