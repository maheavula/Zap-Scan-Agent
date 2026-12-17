'use strict';

const fs = require('fs');
const path = require('path');

/**
 * Minimal, safe .env file loader (no variable expansion, no shell execution).
 * Only populates process.env keys not already defined in the environment.
 */
function loadDotEnv(envPath) {
  if (!fs.existsSync(envPath)) return;
  const raw = fs.readFileSync(envPath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    if (!/^[A-Z0-9_]+$/i.test(key)) continue;
    let val = trimmed.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

loadDotEnv(path.resolve(__dirname, '.env'));

function intEnv(name, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    throw new Error(`Invalid integer for environment variable ${name}: "${trimmed}"`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`Out-of-range integer for environment variable ${name}: ${parsed} (allowed ${min}..${max})`);
  }
  return parsed;
}

function pickEnv(name, allowed, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const normalized = raw.trim();
  if (!allowed.includes(normalized)) {
    throw new Error(
      `Invalid value for environment variable ${name}: "${normalized}". Allowed: ${allowed.join(', ')}`
    );
  }
  return normalized;
}

function boolEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const normalized = raw.trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(normalized)) return true;
  if (['false', '0', 'no', 'off'].includes(normalized)) return false;
  throw new Error(`Invalid boolean for environment variable ${name}: "${raw}"`);
}

function resolvePathEnv(name, fallbackRel) {
  const raw = process.env[name];
  const val = raw && raw.trim() ? raw.trim() : fallbackRel;
  return path.isAbsolute(val) ? val : path.resolve(__dirname, val);
}

const config = Object.freeze({
  rootDir: __dirname,
  allowPrivateTargets: boolEnv('ZAP_AGENT_ALLOW_PRIVATE_TARGETS', false),
  logDir: resolvePathEnv('ZAP_AGENT_LOG_DIR', './logs/scans'),

  zap: Object.freeze({
    path: (process.env.ZAP_PATH || '').trim(),
    port: intEnv('ZAP_PORT', 8080, { min: 1024, max: 65535 }),
    portFallbackStart: intEnv('ZAP_PORT_FALLBACK_START', 8090, { min: 1024, max: 65535 }),
    portFallbackEnd: intEnv('ZAP_PORT_FALLBACK_END', 8199, { min: 1024, max: 65535 }),
    installAddons: boolEnv('ZAP_INSTALL_ADDONS', true),
    addonTimeoutMs: intEnv('ZAP_ADDON_TIMEOUT_MS', 120000, { min: 5000, max: 600000 }),
    scanMode: pickEnv('ZAP_SCAN_MODE', ['quick', 'deep'], 'quick'),
    spiderMaxMinutes: intEnv('ZAP_SPIDER_MAX_MIN', 5, { min: 1, max: 60 }),
    ajaxSpiderMaxMinutes: intEnv('ZAP_AJAX_SPIDER_MAX_MIN', 8, { min: 1, max: 60 }),
    passiveWaitMaxMinutes: intEnv('ZAP_PASSIVE_WAIT_MAX_MIN', 3, { min: 1, max: 30 }),
    activeScanMaxMinutes: intEnv('ZAP_ACTIVE_SCAN_MAX_MIN', 20, { min: 1, max: 120 }),
    ruleMaxMinutes: intEnv('ZAP_RULE_MAX_MIN', 3, { min: 1, max: 30 }),
    threadsPerHost: intEnv('ZAP_THREADS_PER_HOST', 2, { min: 1, max: 10 }),
    requestTimeoutSec: intEnv('ZAP_REQUEST_TIMEOUT_SEC', 60, { min: 5, max: 300 }),
    pollIntervalMs: intEnv('ZAP_POLL_INTERVAL_MS', 10000, { min: 500, max: 60000 }),
    heartbeatIntervalMs: intEnv('ZAP_HEARTBEAT_INTERVAL_MS', 45000, { min: 1000, max: 120000 })
  }),

  auth: Object.freeze({
    timeoutMs: intEnv('ZAP_AUTH_TIMEOUT_MS', 30000, { min: 1000, max: 300000 }),
    maxAttempts: intEnv('ZAP_AUTH_MAX_ATTEMPTS', 3, { min: 1, max: 5 }),
    sessionCacheEnabled: boolEnv('ZAP_SESSION_CACHE_ENABLED', false),
    sessionDir: resolvePathEnv('ZAP_SESSION_DIR', './.sessions'),
    sessionTtlSec: intEnv('ZAP_SESSION_TTL_SEC', 1800, { min: 60, max: 86400 })
  }),

  ai: Object.freeze({
    enabled: boolEnv('AI_ENABLED', true),
    cliBin: (process.env.AI_CLI_BIN || 'agy').trim(),
    agySandbox: boolEnv('AI_AGY_SANDBOX', true),
    agyEffort: pickEnv('AI_AGY_EFFORT', ['low', 'medium', 'high', 'xhigh', 'max'], 'medium'),
    agyModel: (process.env.AI_AGY_MODEL || '').trim(),
    timeoutMs: intEnv('AI_CLI_TIMEOUT_MS', 300000, { min: 5000, max: 600000 }),
    pass2TimeoutMs: intEnv('AI_PASS2_TIMEOUT_MS', 180000, { min: 5000, max: 600000 }),
    batchSize: intEnv('AI_BATCH_SIZE', 4, { min: 1, max: 10 }),
    batchPauseMs: intEnv('AI_BATCH_PAUSE_MS', 2000, { min: 0, max: 30000 }),
    maxOutputBytes: intEnv('AI_MAX_OUTPUT_BYTES', 524288, { min: 4096, max: 5242880 }),
    maxHtmlBytes: intEnv('AI_MAX_HTML_BYTES', 16384, { min: 1024, max: 131072 }),
    pythonBin: (process.env.PYTHON_BIN || 'python').trim()
  }),

  http: Object.freeze({
    timeoutMs: intEnv('HTTP_TIMEOUT_MS', 15000, { min: 1000, max: 120000 }),
    userAgent: (process.env.HTTP_USER_AGENT || 'ZAP-Scan-Agent/1.0').trim(),
    allowInsecureTestTls: boolEnv('HTTP_ALLOW_INSECURE_TEST_TLS', false)
  }),

  retry: Object.freeze({
    maxAttempts: intEnv('RETRY_MAX_ATTEMPTS', 3, { min: 1, max: 10 }),
    baseDelayMs: intEnv('RETRY_BASE_DELAY_MS', 1000, { min: 50, max: 30000 }),
    backoffMultiplier: intEnv('RETRY_BACKOFF_MULTIPLIER', 2, { min: 1, max: 5 })
  }),

  limits: Object.freeze({
    maxInstancesPerFinding: intEnv('ZAP_MAX_INSTANCES_PER_FINDING', 10, { min: 1, max: 100 }),
    maxFindings: intEnv('ZAP_MAX_FINDINGS', 500, { min: 1, max: 5000 }),
    resultCacheEnabled: boolEnv('RESULT_CACHE_ENABLED', false)
  }),

  intEnv,
  pickEnv,
  boolEnv
});

module.exports = config;
