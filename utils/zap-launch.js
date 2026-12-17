'use strict';

const fs = require('fs');
const net = require('net');
const path = require('path');
const config = require('../config');

/**
 * ZAP executable resolution, safe argument-array building, and port selection.
 * Rule: build argument arrays, never one joined command string.
 */

const DEFAULT_WINDOWS_ZAP_PATHS = [
  'C:\\Program Files\\ZAP\\Zed Attack Proxy\\zap.bat',
  'C:\\Program Files\\OWASP\\Zed Attack Proxy\\zap.bat',
  'C:\\Program Files (x86)\\OWASP\\Zed Attack Proxy\\zap.bat'
];

const DEFAULT_UNIX_ZAP_PATHS = [
  '/usr/share/zaproxy/zap.sh',
  '/opt/zaproxy/zap.sh',
  '/Applications/ZAP.app/Contents/Java/zap.sh',
  '/usr/local/bin/zap.sh'
];

function resolveZapBin(customPath = '') {
  const candidates = [];
  if (customPath && String(customPath).trim()) {
    candidates.push(String(customPath).trim());
  }
  if (config.zap.path) {
    candidates.push(config.zap.path);
  }
  const defaults = process.platform === 'win32' ? DEFAULT_WINDOWS_ZAP_PATHS : DEFAULT_UNIX_ZAP_PATHS;
  candidates.push(...defaults);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return path.resolve(candidate);
    }
  }
  return null;
}

function resolveZapJarNear(binPath) {
  try {
    const absBin = path.resolve(binPath);
    const dir = path.dirname(absBin);
    if (!fs.existsSync(dir)) return null;

    // 1. Prefer the exact jar referenced inside zap.bat / zap.cmd
    if (fs.existsSync(absBin)) {
      const content = fs.readFileSync(absBin, 'utf8');
      const m = content.match(/-jar\s+"?([^"\s\r\n]+zap[^"\s\r\n]*\.jar)"?/i);
      if (m) {
        const refPath = path.isAbsolute(m[1]) ? m[1] : path.join(dir, m[1]);
        if (fs.existsSync(refPath)) return refPath;
      }
    }

    // 2. Fallback: pick highest versioned zap-*.jar
    const entries = fs
      .readdirSync(dir)
      .filter((f) => /^zap-[\d.]+\.jar$/i.test(f) || /^zap\.jar$/i.test(f))
      .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
    return entries.length > 0 ? path.join(dir, entries[0]) : null;
  } catch {
    return null;
  }
}

/**
 * Build an executable + argument array (never a concatenated shell string).
 * Prefers direct `java -jar zap-*.jar` with shell:false instead of Windows .bat wrapper
 * so URLs, cookies, and -config flags never trigger cmd.exe metacharacter issues.
 */
function buildCommand(bin, args = []) {
  if (!bin || typeof bin !== 'string') {
    throw new Error('ZAP binary path is required');
  }
  if (!Array.isArray(args)) {
    throw new Error('ZAP arguments must be an array');
  }
  const cleanArgs = args.map((a) => String(a));
  if (/\.jar$/i.test(bin)) {
    return {
      command: 'java',
      args: ['-Xmx1024m', '-jar', bin, ...cleanArgs],
      cwd: path.dirname(path.resolve(bin))
    };
  }
  if (/\.(bat|cmd)$/i.test(bin)) {
    const jarPath = resolveZapJarNear(bin);
    if (jarPath) {
      return {
        command: 'java',
        args: ['-Xmx1024m', '-jar', jarPath, ...cleanArgs],
        cwd: path.dirname(jarPath)
      };
    }
  }
  return {
    command: bin,
    args: cleanArgs,
    cwd: undefined
  };
}

function buildQuickArgs({ targetUrl, reportPath, port, zapHomeDir }) {
  const args = [
    '-cmd',
    '-port',
    String(port),
    '-config',
    `connection.timeoutInSecs=${config.zap.requestTimeoutSec}`,
    '-config',
    `spider.maxDuration=${config.zap.spiderMaxMinutes}`,
    '-config',
    `scanner.maxScanDurationInMins=${config.zap.activeScanMaxMinutes}`,
    '-config',
    `scanner.maxRuleDurationInMins=${config.zap.ruleMaxMinutes}`,
    '-config',
    `scanner.threadPerHost=${config.zap.threadsPerHost}`
  ];
  if (zapHomeDir) {
    args.push('-dir', String(zapHomeDir));
  }
  args.push('-quickurl', String(targetUrl), '-quickout', String(reportPath), '-quickprogress');
  return args;
}

function buildDeepArgs({ planPath, port, zapHomeDir }) {
  const args = [
    '-cmd',
    '-port',
    String(port),
    '-config',
    `connection.timeoutInSecs=${config.zap.requestTimeoutSec}`
  ];
  if (zapHomeDir) {
    args.push('-dir', String(zapHomeDir));
  }
  args.push('-autorun', String(planPath));
  return args;
}

function isPortFree(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.unref();
    server.on('error', () => resolve(false));
    server.listen({ port, host, exclusive: true }, () => {
      server.close(() => resolve(true));
    });
  });
}

async function pickZapPort(
  primary = config.zap.port,
  fallbackStart = config.zap.portFallbackStart,
  fallbackEnd = config.zap.portFallbackEnd
) {
  if (await isPortFree(primary)) {
    return primary;
  }
  for (let p = fallbackStart; p <= fallbackEnd; p++) {
    if (await isPortFree(p)) {
      return p;
    }
  }
  throw new Error(`No free ZAP port found (checked ${primary} and ${fallbackStart}-${fallbackEnd})`);
}

module.exports = {
  resolveZapBin,
  buildCommand,
  buildQuickArgs,
  buildDeepArgs,
  isPortFree,
  pickZapPort
};
