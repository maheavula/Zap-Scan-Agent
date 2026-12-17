'use strict';

const fs = require('fs');
const config = require('../config');
const { safeSpawn } = require('./guard/safe-spawn');
const { buildCommand } = require('./zap-launch');

/**
 * ZAP add-on verifier/installer & browser detector.
 * Rule: run once per scan, log what was added, continue with warning if one fails.
 */

const WANTED_ADDONS = Object.freeze([
  'automation',
  'spiderAjax',
  'selenium',
  'authhelper',
  'replacer'
]);

const BROWSER_CANDIDATES =
  process.platform === 'win32'
    ? [
        { id: 'chrome-headless', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' },
        { id: 'chrome-headless', path: 'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe' },
        { id: 'edge-headless', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' },
        { id: 'firefox-headless', path: 'C:\\Program Files\\Mozilla Firefox\\firefox.exe' }
      ]
    : [
        { id: 'chrome-headless', path: '/usr/bin/google-chrome' },
        { id: 'chrome-headless', path: '/usr/bin/chromium' },
        { id: 'chrome-headless', path: '/usr/bin/chromium-browser' },
        { id: 'firefox-headless', path: '/usr/bin/firefox' }
      ];

function detectBrowser() {
  for (const candidate of BROWSER_CANDIDATES) {
    if (fs.existsSync(candidate.path)) {
      return candidate;
    }
  }
  return { id: 'htmlunit', path: null };
}

function parseInstalledAddons(output) {
  const installed = new Set();
  for (const line of String(output || '').split(/\r?\n/)) {
    const m = line.match(/^\s*([a-zA-Z0-9_-]+)\s+v?[\d.]+/);
    if (m) installed.add(m[1]);
  }
  return installed;
}

async function ensureAddons(zapBin, wanted = WANTED_ADDONS, options = {}) {
  const result = {
    checked: false,
    installed: [],
    added: [],
    warnings: []
  };

  if (!zapBin) {
    result.warnings.push('ZAP binary not provided; skipping add-on check');
    return result;
  }

  const timeoutMs = options.timeoutMs || config.zap.addonTimeoutMs;
  const runner = options.spawnFn || safeSpawn;

  try {
    const listCmd = buildCommand(zapBin, ['-cmd', '-addonlist']);
    const listRes = await runner(listCmd.command, listCmd.args, { cwd: listCmd.cwd, timeoutMs });
    result.checked = true;
    const installedSet = parseInstalledAddons(listRes.stdout);
    result.installed = Array.from(installedSet);

    const missing = wanted.filter((w) => !installedSet.has(w));
    if (missing.length === 0) {
      return result;
    }

    for (const addon of missing) {
      if (!/^[a-zA-Z0-9_-]+$/.test(addon)) continue;
      try {
        const installCmd = buildCommand(zapBin, ['-cmd', '-addoninstall', addon]);
        const res = await runner(installCmd.command, installCmd.args, { cwd: installCmd.cwd, timeoutMs });
        if (res.code === 0) {
          result.added.push(addon);
        } else {
          result.warnings.push(`Failed to install ZAP add-on ${addon} (exit ${res.code})`);
        }
      } catch (err) {
        result.warnings.push(`Error installing ZAP add-on ${addon}: ${err.message}`);
      }
    }
  } catch (err) {
    result.warnings.push(`Could not list ZAP add-ons: ${err.message}`);
  }

  return result;
}

module.exports = {
  WANTED_ADDONS,
  detectBrowser,
  parseInstalledAddons,
  ensureAddons
};
